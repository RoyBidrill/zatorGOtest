<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { applySetting, autorotation } from '../api/endpoints'
import type {
  AutorotationAutoEvent,
  AutorotationBlockItem,
  AutorotationLockItem,
  AutorotationPayload,
  AutorotationProbeEntry,
} from '../api/types'
import Icon from '../components/ui/Icon.vue'
import { busyActive, withBusy } from '../stores/busy'
import { confirmDialog } from '../stores/confirm'
import { refreshModeSetting } from '../stores/settings'
import { refreshAll } from '../stores/status'
import { announceRestart, restartSuffix, showToast } from '../stores/toast'

type LockTab = 'bypass' | 'direct' | 'all'

const PROFILE_NAMES: Record<number, string> = {
  1: 'YouTube (TLS)',
  2: 'Googlevideo',
  3: 'RKN / Custom',
  4: 'Discord TCP',
  9: 'HTTP 80',
}

const REASON_LABELS: Record<string, string> = {
  rst: 'TCP RST',
  rst_drop: 'обрыв RST',
  retrans: 'повтор TCP',
  tls_abort: 'обрыв TLS',
  stall: 'зависание',
  tls_alert: 'TLS Alert',
  h2_err: 'ошибка HTTP/2',
  block_page: 'заглушка DPI',
  dpi_stub: 'заглушка провайдера',
  default_page: 'страница-заглушка',
  probe_fail: 'HTTPS-проверка не прошла',
  timeout: 'таймаут',
  quality: 'качество',
  direct: 'прямой ответ',
  blocked: 'заблокирована пользователем',
}

const payload = ref<AutorotationPayload | null>(null)
const initialLoading = ref(true)
const refreshing = ref(false)
const loadError = ref('')
const paused = ref(false)
const search = ref('')
const profileFilter = ref<number>(0)
const onlyFailures = ref(false)
const lockTab = ref<LockTab>('bypass')
const togglingDirect = ref(false)
const togglingBgProbe = ref(false)
const resettingHost = ref('')

let pollTimer: number | null = null
let activeController: AbortController | null = null

const directCheck = computed(() => payload.value?.direct_check !== false)
const bgProbeEnabled = computed(() => payload.value?.bg_probe_enabled !== false)
const bgProbe = computed(() => payload.value?.bg_probe ?? null)
const autoModeOn = computed(() => Boolean(payload.value?.auto_mode))
const isReady = computed(() => Boolean(payload.value?.ready))

const profileOptions = computed(() => {
  const ids = new Set<number>([1, 2, 3, 4, 9])
  for (const id of payload.value?.active_profiles || []) ids.add(id)
  for (const l of payload.value?.locks || []) if (l.profile > 0) ids.add(l.profile)
  for (const e of payload.value?.auto_events || []) if (e.profile > 0) ids.add(e.profile)
  for (const p of payload.value?.probes || []) if (p.profile > 0) ids.add(p.profile)
  return [...ids].sort((a, b) => a - b)
})

function profileLabel(id: number): string {
  return PROFILE_NAMES[id] ? `P${id} · ${PROFILE_NAMES[id]}` : `P${id}`
}

function matchesQuery(host: string, profile: number): boolean {
  if (profileFilter.value > 0 && profile !== profileFilter.value) return false
  const q = search.value.trim().toLowerCase()
  if (!q) return true
  return host.toLowerCase().includes(q)
}

const allLocks = computed<AutorotationLockItem[]>(() => {
  const list = payload.value?.locks || []
  return [...list].sort((a, b) => a.profile - b.profile || a.host.localeCompare(b.host))
})

const allBlocked = computed<AutorotationBlockItem[]>(() => {
  const list = payload.value?.blocked || []
  return [...list].sort(
    (a, b) => a.profile - b.profile || a.host.localeCompare(b.host) || a.strategy - b.strategy,
  )
})

const filteredBlocked = computed<AutorotationBlockItem[]>(() =>
  allBlocked.value.filter((b) => matchesQuery(b.host, b.profile)),
)

const blockedByRowKey = computed<Record<string, number[]>>(() => {
  const map: Record<string, number[]> = {}
  for (const b of allBlocked.value) {
    const key = `${b.askey}:${b.scope}:${b.host}`
    if (!map[key]) map[key] = []
    map[key].push(b.strategy)
  }
  return map
})

function blockedForRow(lock: AutorotationLockItem): number[] {
  return blockedByRowKey.value[lockRowKey(lock)] || []
}

const totalBypassCount = computed(() => allLocks.value.filter((l) => l.strategy > 0).length)
const totalDirectCount = computed(() => allLocks.value.filter((l) => l.strategy === 0).length)

const matchedLocks = computed<AutorotationLockItem[]>(() =>
  allLocks.value.filter((l) => matchesQuery(l.host, l.profile)),
)
const matchedBypassCount = computed(() => matchedLocks.value.filter((l) => l.strategy > 0).length)
const matchedDirectCount = computed(() => matchedLocks.value.filter((l) => l.strategy === 0).length)

const filteredLocks = computed<AutorotationLockItem[]>(() => {
  if (lockTab.value === 'bypass') return matchedLocks.value.filter((l) => l.strategy > 0)
  if (lockTab.value === 'direct') return matchedLocks.value.filter((l) => l.strategy === 0)
  return matchedLocks.value
})

function isFailureOrSwitchEvent(ev: AutorotationAutoEvent): boolean {
  return (
    ev.event === 'fail'
    || ev.event === 'rotate'
    || ev.event === 'unlock'
    || ev.event === 'blocked_skip'
    || ev.event === 'validate_fail'
    || ev.event === 'validate_timeout'
    || ev.event === 'validate_err'
  )
}

const allEvents = computed<AutorotationAutoEvent[]>(() => payload.value?.auto_events || [])

const failEventsCount = computed(
  () => allEvents.value.filter(
    (ev) => ev.event === 'fail' || ev.event === 'unlock' || ev.event === 'validate_fail' || ev.event === 'validate_timeout',
  ).length,
)
const lockEventsCount = computed(
  () => allEvents.value.filter((ev) => ev.event === 'lock' || ev.event === 'validate_ok').length,
)

const filteredEvents = computed<AutorotationAutoEvent[]>(() =>
  allEvents.value.filter((ev) => {
    if (!matchesQuery(ev.host, ev.profile)) return false
    if (onlyFailures.value && !isFailureOrSwitchEvent(ev)) return false
    return true
  }),
)

const allProbes = computed<AutorotationProbeEntry[]>(() => payload.value?.probes || [])
const validatorOkCount = computed(() => allProbes.value.filter((p) => p.status === 'OK').length)
const validatorFailCount = computed(() => allProbes.value.filter((p) => p.status !== 'OK').length)

const filteredProbes = computed<AutorotationProbeEntry[]>(() =>
  allProbes.value.filter((p) => {
    if (!matchesQuery(p.host || p.hostkey, p.profile)) return false
    if (onlyFailures.value && p.status === 'OK') return false
    return true
  }),
)

const readinessHints = computed(() => {
  const d = payload.value
  if (!d) return []
  const out: string[] = []
  if (!d.auto_mode) out.push('Авторотация стратегий сейчас выключена')
  if (d.metrics_mode !== 'full') out.push(`Режим мониторинга: ${d.metrics_mode || 'off'} (нужен full)`)
  if (!d.lua_ready) out.push('Lua telemetry tap не инициализирован')
  if (!d.zapret2_running) out.push('Служба zapret2 не запущена')
  return out
})

function formatTime(ts?: number): string {
  if (!ts || ts <= 0) return '—'
  const ms = ts > 1e12 ? ts : ts * 1000
  const d = new Date(ms)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleTimeString('ru-RU', { hour12: false })
}

function formatReason(reason?: string): string {
  if (!reason) return ''
  return REASON_LABELS[reason] || reason
}

function eventMessage(ev: AutorotationAutoEvent): string {
  const reason = formatReason(ev.reason)
  const reasonSuffix = reason ? ` (${reason})` : ''
  const next = ev.next_strategy && ev.next_strategy > 0 ? `#${ev.next_strategy}` : ''

  if (ev.strategy === 0) {
    if (ev.event === 'lock') return 'Прямой доступ подтверждён (#0) — обход не требуется'
    if (ev.event === 'unlock') {
      return `Прямой доступ (#0) перестал отвечать${reasonSuffix} — переходим к подбору${next ? ` (${next})` : ''}`
    }
    if (ev.event === 'fail' || ev.event === 'rotate') {
      return next
        ? `Прямой доступ (#0) не прошёл${reasonSuffix} — пробуем стратегию ${next}`
        : `Прямой доступ (#0) не прошёл${reasonSuffix}`
    }
  }

  switch (ev.event) {
    case 'lock':
      return `Зафиксирована стратегия #${ev.strategy}${reasonSuffix}`
    case 'validate_start':
      return `Запущена фоновая HTTPS-проверка стратегии #${ev.strategy}`
    case 'validate_ok':
      return `HTTPS-проверка подтвердила стратегию #${ev.strategy} — зафиксирована`
    case 'validate_fail':
      return next
        ? `HTTPS-проверка #${ev.strategy} не прошла — пробуем ${next}`
        : `HTTPS-проверка стратегии #${ev.strategy} не прошла`
    case 'validate_timeout':
      return `Таймаут фоновой HTTPS-проверки стратегии #${ev.strategy}`
    case 'validate_err':
      return `Ошибка фоновой HTTPS-проверки стратегии #${ev.strategy} — повтор`
    case 'rotate':
      if (ev.next_strategy === 0) {
        return `Стратегия #${ev.strategy} не прошла${reasonSuffix} — проверяем прямой доступ (#0)`
      }
      return next
        ? `Стратегия #${ev.strategy} не прошла${reasonSuffix} — пробуем ${next}`
        : `Сбой на стратегии #${ev.strategy}${reasonSuffix}`
    case 'fail':
      return `Сбой на стратегии #${ev.strategy}${reasonSuffix}`
    case 'unlock':
      return `Автолок #${ev.strategy} снят${reasonSuffix} — пробуем ${next || '#1'}`
    case 'blocked_skip':
      return `Стратегия #${ev.strategy} исключена — переход на ${next || '#1'}`
    case 'bg_probe_queued':
      return `Отправлен в фоновый подбор (стратегия ${next || '#1'})`
    default:
      return `${ev.event} · #${ev.strategy}${next ? ` → ${next}` : ''}${reasonSuffix}`
  }
}

function eventTone(ev: AutorotationAutoEvent): 'ok' | 'warn' | 'danger' | '' {
  if (ev.event === 'lock' || ev.event === 'validate_ok') return 'ok'
  if (ev.event === 'unlock' || ev.event === 'blocked_skip' || ev.event === 'validate_timeout' || ev.event === 'validate_err') return 'warn'
  if (ev.event === 'fail' || ev.event === 'rotate' || ev.event === 'validate_fail') return 'danger'
  return ''
}

function lockRowKey(l: AutorotationLockItem): string {
  return `${l.askey}:${l.scope}:${l.host}`
}

async function fetchStatus(touch = true) {
  if (activeController) activeController.abort()
  activeController = new AbortController()
  refreshing.value = true
  try {
    const res = await autorotation.status(touch, activeController.signal)
    payload.value = res
    loadError.value = ''
  } catch (e) {
    const err = e as Error
    if (err.name === 'AbortError') return
    loadError.value = err.message || 'Не удалось загрузить статус автоподбора'
  } finally {
    initialLoading.value = false
    refreshing.value = false
  }
}

function togglePause() {
  paused.value = !paused.value
  if (!paused.value) void fetchStatus(true)
}

async function toggleDirectCheck() {
  const next = !directCheck.value
  togglingDirect.value = true
  try {
    await withBusy('ar-direct', async () => {
      if (autoModeOn.value) announceRestart()
      const res = await applySetting.auto_mode_direct(next)
      showToast(`Проверка прямого доступа (#0): ${next ? 'включена' : 'выключена'}.${restartSuffix(res)}`)
      await Promise.all([refreshModeSetting('auto_mode'), refreshAll(), fetchStatus(false)])
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  } finally {
    togglingDirect.value = false
  }
}

async function toggleBgProbe() {
  const next = !bgProbeEnabled.value
  togglingBgProbe.value = true
  try {
    await withBusy('ar-bgprobe', async () => {
      await autorotation.setBgProbe(next)
      showToast(`Фоновый подбор стратегий: ${next ? 'включён' : 'выключен'}`)
      await fetchStatus(false)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  } finally {
    togglingBgProbe.value = false
  }
}

async function resetSingleLock(lock: AutorotationLockItem) {
  const key = lockRowKey(lock)
  resettingHost.value = key
  try {
    await withBusy(`ar-rm-${key}`, async () => {
      await autorotation.removeLock(lock.askey, lock.scope, lock.host)
      showToast(`Автолок для ${lock.host} (P${lock.profile}) сброшен`)
      await fetchStatus(false)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  } finally {
    resettingHost.value = ''
  }
}

async function blockAndRetryLock(lock: AutorotationLockItem) {
  const key = lockRowKey(lock)
  resettingHost.value = key
  try {
    await withBusy(`ar-blk-${key}`, async () => {
      await autorotation.blockStrategy(lock.askey, lock.host, lock.strategy, lock.scope)
      showToast(`Стратегия #${lock.strategy} для ${lock.host} (P${lock.profile}) исключена — подбираем другую`)
      await fetchStatus(false)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  } finally {
    resettingHost.value = ''
  }
}

async function clearSingleBlock(b: AutorotationBlockItem) {
  const key = `${b.askey}:${b.scope}:${b.host}:${b.strategy}`
  resettingHost.value = key
  try {
    await withBusy(`ar-ublk-${key}`, async () => {
      await autorotation.clearBlocks(b.askey, b.scope, b.host, b.strategy)
      showToast(`Исключение #${b.strategy} для ${b.host} (P${b.profile}) снято`)
      await fetchStatus(false)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  } finally {
    resettingHost.value = ''
  }
}

async function clearAllBlocks() {
  const prof = profileFilter.value > 0 ? String(profileFilter.value) : ''
  const ok = await confirmDialog({
    title: 'Очистить исключения стратегий?',
    message: prof
      ? `Снять все пользовательские исключения для профиля ${PROFILE_NAMES[profileFilter.value] || prof}?`
      : 'Снять все пользовательские исключения стратегий для всех профилей?',
    confirmText: 'Очистить',
    cancelText: 'Отмена',
    danger: true,
  })
  if (!ok) return
  try {
    await withBusy('ar-clear-blk', async () => {
      const res = await autorotation.clearBlocks(prof)
      showToast(`Снято исключений: ${res.removed}`)
      await fetchStatus(false)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function resetAllLocks() {
  const askey = profileFilter.value > 0 ? String(profileFilter.value) : ''
  const targetDesc = profileFilter.value > 0 ? `профиля P${profileFilter.value}` : 'всех профилей'
  const ok = await confirmDialog({
    title: 'Сбросить автолоки?',
    message: [
      `Будут удалены зафиксированные стратегии для ${targetDesc} из /tmp/auto_locked.tsv и резервной копии на flash.`,
      'nfqws2 обновит таблицу на лету без перезапуска сервиса.',
    ],
    confirmText: 'Сбросить',
    danger: true,
  })
  if (!ok) return
  try {
    await withBusy('ar-clear', async () => {
      const res = await autorotation.clearLocks(askey)
      showToast(`Сброшено записей: ${res.removed ?? 0}`)
      await fetchStatus(false)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

onMounted(() => {
  void fetchStatus(true)
  pollTimer = window.setInterval(() => {
    if (!paused.value && !document.hidden) {
      void fetchStatus(true)
    }
  }, 3000)
})

onBeforeUnmount(() => {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer)
    pollTimer = null
  }
  if (activeController) {
    activeController.abort()
    activeController = null
  }
})
</script>

<template>
  <section class="page-stack ar-page">
    <section class="panel ar-hero-panel">
      <div class="panel-h">
        <div class="ar-title-block">
          <h1>Автоподбор стратегий</h1>
          <p class="panel-sub">
            Фиксации доменов (<span class="mono">/tmp/auto_locked.tsv</span>), перебор <span class="mono">circular_quality</span> и фоновые HTTPS-проверки.
          </p>
        </div>

        <div class="ar-head-actions">
          <span class="chip" :class="{ on: autoModeOn }">
            Авторотация:
            {{ (payload?.active_profiles?.length || 0) > 0 ? payload!.active_profiles.map((id) => `P${id}`).join(', ') : 'выкл' }}
          </span>
          <span class="chip" :class="{ on: Boolean(payload?.validator_running) }">
            Валидатор: {{ payload?.validator_running ? 'работает' : 'остановлен' }}
          </span>
          <button
            type="button"
            class="chip ar-chip-btn"
            :class="{ on: directCheck }"
            :disabled="busyActive || togglingDirect"
            title="Быстро включить или выключить проверку прямого доступа (стратегия #0) перед перебором обхода для P3 и P9"
            @click="toggleDirectCheck"
          >
            Проверка #0: {{ directCheck ? 'вкл' : 'выкл' }}
          </button>
          <button
            type="button"
            class="chip ar-chip-btn"
            :class="{ on: bgProbeEnabled }"
            :disabled="busyActive || togglingBgProbe"
            title="Фоновый активный подбор рабочей TLS-стратегии для P1/P3/P4 без повторных обновлений страницы"
            @click="toggleBgProbe"
          >
            Фоновый подбор: {{ bgProbeEnabled ? 'вкл' : 'выкл' }}
          </button>
          <span v-if="bgProbe?.active" class="chip on">
            Подбор: {{ bgProbe.active.host }} (#{{ bgProbe.active.strategy }}, {{ bgProbe.active.attempt }}/{{ bgProbe.active.total }}<template v-if="bgProbe.queue_len > 0"> +{{ bgProbe.queue_len }}</template>)
          </span>
          <button
            type="button"
            class="ghost compact-btn"
            :disabled="initialLoading"
            @click="togglePause"
          >
            <Icon :name="paused ? 'play' : 'pause'" class="icon-sm" />
            <span>{{ paused ? 'Продолжить' : 'Пауза' }}</span>
          </button>
          <button
            type="button"
            class="ghost compact-btn"
            :disabled="refreshing"
            @click="fetchStatus(true)"
          >
            <Icon name="refresh" class="icon-sm" />
            <span>Обновить</span>
          </button>
        </div>
      </div>

      <div v-if="loadError" class="notice-banner ar-banner">
        <Icon name="warning" class="icon-sm" />
        <span>{{ loadError }}</span>
      </div>

      <div v-else-if="payload && !isReady" class="notice-banner ar-banner">
        <Icon name="info" class="icon-sm" />
        <div class="ar-banner-copy">
          <strong>Живая телеметрия автоподбора не активна:</strong>
          <span>{{ readinessHints.join(' · ') || 'требуются авторотация и полный мониторинг' }}.</span>
          <span class="ar-banner-note">
            Сохраняется на flash база из {{ allLocks.length }} {{ allLocks.length === 1 ? 'домена' : 'доменов' }}.
            <router-link to="/settings#sec-modes" class="ar-inline-link">Включить в настройках</router-link>
          </span>
        </div>
      </div>
    </section>

    <section v-if="initialLoading && !payload" class="panel">
      <div class="skeleton-list">
        <div class="skeleton-row" />
        <div class="skeleton-row" />
        <div class="skeleton-row" />
      </div>
    </section>

    <template v-else>
      <section class="ar-kpi-grid" aria-label="Сводка автоподбора">
        <article class="ar-kpi-card">
          <div class="ar-kpi-label">С обходом (#1+)</div>
          <div class="ar-kpi-val">{{ totalBypassCount }}</div>
          <div class="ar-kpi-meta">Сохраняется на flash · из {{ allLocks.length }} всего</div>
        </article>

        <article class="ar-kpi-card">
          <div class="ar-kpi-label">Прямой доступ (#0)</div>
          <div class="ar-kpi-val">{{ totalDirectCount }}</div>
          <div class="ar-kpi-meta">
            {{ directCheck ? 'Проверка #0 активна (P3, P9)' : 'Проверка #0 выключена' }}
          </div>
        </article>

        <article class="ar-kpi-card">
          <div class="ar-kpi-label">События перебора</div>
          <div class="ar-kpi-val">{{ allEvents.length }}</div>
          <div class="ar-kpi-meta">сбои: {{ failEventsCount }} · фиксации: {{ lockEventsCount }}</div>
        </article>

        <article class="ar-kpi-card">
          <div class="ar-kpi-label">HTTPS-валидатор</div>
          <div class="ar-kpi-val">{{ validatorOkCount }} OK · {{ validatorFailCount }} сбоев</div>
          <div class="ar-kpi-meta">
            <span class="ar-dot" :class="{ on: Boolean(payload?.validator_running) }" />
            {{ payload?.validator_running ? 'Активен' : 'Остановлен' }} · снимок {{ formatTime(payload?.updated_at) }}
          </div>
        </article>
      </section>

      <section class="panel ar-toolbar-panel">
        <div class="ar-toolbar">
          <label class="ar-search-box">
            <Icon name="search" class="icon-sm ar-search-ico" />
            <input
              v-model="search"
              type="search"
              placeholder="Фильтр по домену (github.com, googlevideo, discord...)"
              aria-label="Поиск домена"
            >
          </label>

          <select v-model.number="profileFilter" class="ar-select" aria-label="Фильтр по профилю">
            <option :value="0">Все профили</option>
            <option v-for="id in profileOptions" :key="id" :value="id">
              {{ profileLabel(id) }}
            </option>
          </select>

          <button
            type="button"
            class="ghost compact-btn ar-filter-toggle"
            :class="{ active: onlyFailures }"
            :aria-pressed="onlyFailures"
            @click="onlyFailures = !onlyFailures"
          >
            <span class="ar-dot" :class="{ warn: onlyFailures }" />
            <span>Только сбои и смены</span>
          </button>
        </div>
      </section>

      <section class="panel">
        <div class="panel-h">
          <div>
            <h2>Зафиксированные домены</h2>
            <p class="panel-sub">
              Сброс удаляет запись из <span class="mono">/tmp/auto_locked.tsv</span> и резервной копии на flash и обновляет <span class="mono">nfqws2</span> на лету.
            </p>
          </div>

          <div class="ar-locks-controls">
            <div class="seg-group seg-sm" role="tablist" aria-label="Режим стратегий">
              <button
                type="button"
                role="tab"
                :aria-selected="lockTab === 'bypass'"
                :class="{ active: lockTab === 'bypass' }"
                @click="lockTab = 'bypass'"
              >
                С обходом ({{ matchedBypassCount }})
              </button>
              <button
                type="button"
                role="tab"
                :aria-selected="lockTab === 'direct'"
                :class="{ active: lockTab === 'direct' }"
                @click="lockTab = 'direct'"
              >
                Прямой доступ #0 ({{ matchedDirectCount }})
              </button>
              <button
                type="button"
                role="tab"
                :aria-selected="lockTab === 'all'"
                :class="{ active: lockTab === 'all' }"
                @click="lockTab = 'all'"
              >
                Все ({{ matchedLocks.length }})
              </button>
            </div>

            <button
              type="button"
              class="ghost compact-btn ar-danger-hover"
              :disabled="busyActive || matchedLocks.length === 0"
              @click="resetAllLocks"
            >
              <Icon name="trash" class="icon-sm" />
              <span>{{ profileFilter > 0 ? `Сбросить P${profileFilter}` : 'Сбросить все' }}</span>
            </button>
          </div>
        </div>

        <div v-if="filteredLocks.length === 0" class="empty-state">
          <template v-if="allLocks.length === 0">
            Пока нет зафиксированных доменов. Они появятся после успешного подбора или проверки прямого доступа.
          </template>
          <template v-else-if="lockTab === 'direct'">
            Нет доменов с прямым доступом (#0){{ search || profileFilter ? ' по текущему фильтру' : '' }}.
          </template>
          <template v-else-if="lockTab === 'bypass'">
            Нет доменов с обходом (#1+){{ search || profileFilter ? ' по текущему фильтру' : '' }}.
          </template>
          <template v-else>
            По текущему фильтру записей не найдено.
          </template>
        </div>

        <div v-else class="list-stack ar-locks-list">
          <div
            v-for="lock in filteredLocks"
            :key="lockRowKey(lock)"
            class="list-row ar-lock-row"
          >
            <div class="ar-lock-main">
              <span class="prof-id">P{{ lock.profile || lock.askey }}</span>
              <div class="ar-lock-text">
                <span class="ar-host mono">{{ lock.host }}</span>
                <span class="ar-meta">
                  {{ PROFILE_NAMES[lock.profile] || `Профиль ${lock.askey}` }}
                  <template v-if="lock.scope && lock.scope !== 'default'"> · {{ lock.scope }}</template>
                </span>
              </div>
            </div>

            <div class="ar-lock-side">
              <span v-if="lock.source === 'pop'" class="chip">POP</span>
              <span v-else-if="lock.source === 'manual'" class="chip">вручную</span>
              <span
                v-if="blockedForRow(lock).length"
                class="chip mono ar-blocked-chip"
                :title="`Исключённые стратегии: ${blockedForRow(lock).map((s) => '#' + s).join(', ')}`"
              >
                искл: {{ blockedForRow(lock).map((s) => `#${s}`).join(', ') }}
              </span>

              <span
                class="chip mono"
                :class="lock.strategy === 0 ? 'ar-strat-direct' : 'on'"
                :title="lock.strategy === 0 ? 'Открывается напрямую без модификации трафика' : `Подобранная стратегия обхода #${lock.strategy}`"
              >
                {{ lock.strategy === 0 ? 'Прямой #0' : `#${lock.strategy}` }}
              </span>

              <button
                v-if="lock.source !== 'manual'"
                type="button"
                class="ghost compact-btn"
                title="Исключить текущую стратегию и сразу подобрать другую без перезапуска"
                :disabled="busyActive || resettingHost === lockRowKey(lock)"
                @click="blockAndRetryLock(lock)"
              >
                <Icon name="refresh" class="icon-sm" />
                <span>Подобрать другую</span>
              </button>

              <button
                type="button"
                class="ghost compact-btn ar-danger-hover"
                :disabled="busyActive || resettingHost === lockRowKey(lock)"
                @click="resetSingleLock(lock)"
              >
                <Icon name="cross" class="icon-sm" />
                <span>Сбросить</span>
              </button>
            </div>
          </div>
        </div>

        <div v-if="filteredBlocked.length" class="ar-blocked-bar">
          <div class="ar-blocked-head">
            <span class="ar-blocked-title">
              Исключённые стратегии ({{ filteredBlocked.length }})
            </span>
            <button
              type="button"
              class="ghost compact-btn ar-danger-hover"
              :disabled="busyActive"
              @click="clearAllBlocks"
            >
              <Icon name="trash" class="icon-sm" />
              <span>Очистить все</span>
            </button>
          </div>
          <div class="ar-blocked-chips">
            <span
              v-for="b in filteredBlocked"
              :key="`${b.askey}:${b.scope}:${b.host}:${b.strategy}`"
              class="chip mono ar-blocked-item"
            >
              <span>P{{ b.profile }} · {{ b.host }} · #{{ b.strategy }}</span>
              <button
                type="button"
                class="ar-blocked-x"
                title="Снять исключение"
                :disabled="busyActive"
                @click="clearSingleBlock(b)"
              >
                <Icon name="cross" class="icon-sm" />
              </button>
            </span>
          </div>
        </div>
      </section>

      <div class="ar-split-grid">
        <section class="panel">
          <div class="panel-h">
            <div>
              <h2>Лента перебора</h2>
              <p class="panel-sub">Смены стратегий, ошибки доступа и фиксации из Lua</p>
            </div>
            <span class="chip mono">{{ filteredEvents.length }}</span>
          </div>

          <div v-if="filteredEvents.length === 0" class="empty-state">
            {{ allEvents.length === 0 ? 'Событий перебора в текущем окне ещё не поступало.' : 'По фильтру событий не найдено.' }}
          </div>

          <div v-else class="list-stack ar-scroll-list">
            <div
              v-for="(ev, idx) in filteredEvents"
              :key="`${ev.ts}-${ev.host}-${ev.strategy}-${idx}`"
              class="list-row ar-event-row"
            >
              <div class="ar-event-head">
                <span class="ar-ts mono">{{ formatTime(ev.ts) }}</span>
                <span class="prof-id">P{{ ev.profile }}</span>
                <span class="ar-host mono">{{ ev.host }}</span>
                <span v-if="ev.count && ev.count > 1" class="chip mono">×{{ ev.count }}</span>
              </div>
              <div class="ar-event-msg">
                <span class="ar-ev-badge" :class="eventTone(ev)">
                  {{ ev.strategy === 0 ? '#0' : `#${ev.strategy}` }}
                </span>
                <span>{{ eventMessage(ev) }}</span>
              </div>
            </div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-h">
            <div>
              <h2>Фоновые HTTPS-проверки</h2>
              <p class="panel-sub">Журнал <span class="mono">strategy-validator</span></p>
            </div>
            <span class="chip mono">{{ filteredProbes.length }}</span>
          </div>

          <div v-if="filteredProbes.length === 0" class="empty-state">
            {{ allProbes.length === 0 ? 'Фоновых HTTPS-проверок пока нет.' : 'По фильтру проверок не найдено.' }}
          </div>

          <div v-else class="list-stack ar-scroll-list">
            <div
              v-for="(probe, idx) in filteredProbes"
              :key="`${probe.ts}-${probe.hostkey}-${probe.strategy}-${idx}`"
              class="list-row ar-probe-row"
            >
              <div class="ar-event-head">
                <span class="ar-ts mono">{{ formatTime(probe.ts) }}</span>
                <span class="prof-id">P{{ probe.profile || probe.askey }}</span>
                <span class="ar-host mono">{{ probe.host || probe.hostkey }}</span>
              </div>
              <div class="ar-probe-meta">
                <span class="chip mono" :class="probe.status === 'OK' ? 'on' : 'ar-chip-err'">
                  {{ probe.status }}
                </span>
                <span class="chip mono">#{{ probe.strategy }}</span>
                <span v-if="probe.duration_ms > 0" class="ar-meta mono">{{ probe.duration_ms }} мс</span>
                <span v-if="probe.error" class="ar-probe-err">{{ probe.error }}</span>
              </div>
            </div>
          </div>
        </section>
      </div>
    </template>
  </section>
</template>

<style scoped>
.ar-page {
  display: grid;
  gap: 10px;
}

.ar-page .panel {
  padding: 0.72rem 0.92rem;
}

.ar-page .panel-h {
  margin-bottom: 0.45rem;
  gap: 0.35rem 0.65rem;
}

.ar-page .panel-h h2 {
  font-size: 0.94rem;
}

.ar-page .panel-sub {
  font-size: 0.76rem;
  margin-top: 0.1rem;
}

.ar-hero-panel .panel-h {
  margin-bottom: 0;
}

.ar-title-block {
  min-width: 0;
}

.ar-title-block h1 {
  margin: 0;
  font-size: 1.08rem;
  font-weight: 700;
  letter-spacing: -0.02em;
}

.ar-head-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.ar-page .prof-id {
  width: 1.5rem;
  height: 1.5rem;
  font-size: 0.73rem;
}

.ar-page .chip {
  padding: 0.14rem 0.48rem;
  font-size: 0.73rem;
}

.ar-page .compact-btn {
  padding: 0.28rem 0.58rem;
  font-size: 0.78rem;
}

.ar-page .list-stack {
  gap: 4px;
}

.ar-page .empty-state {
  padding: 0.65rem 0.8rem;
  font-size: 0.82rem;
}

.ar-chip-btn {
  cursor: pointer;
  transition: border-color var(--ease), background var(--ease), color var(--ease);
}

.ar-chip-btn:hover:not(:disabled) {
  border-color: var(--line-strong);
  color: var(--ink);
}

.ar-banner {
  margin-top: 8px;
}

.ar-banner-copy {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 8px;
}

.ar-banner-note {
  color: var(--muted);
}

.ar-inline-link {
  color: var(--accent);
  text-decoration: underline;
  text-underline-offset: 2px;
  margin-left: 6px;
}

.ar-kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
}

.ar-kpi-card {
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: var(--radius-md);
  padding: 8px 12px;
  box-shadow: var(--shadow-sm);
  display: grid;
  gap: 2px;
  align-content: start;
}

.ar-kpi-label {
  font-size: 0.73rem;
  font-weight: 600;
  color: var(--muted);
}

.ar-kpi-val {
  font-size: 1.15rem;
  font-weight: 700;
  line-height: 1.15;
  letter-spacing: -0.02em;
  font-variant-numeric: tabular-nums;
  color: var(--ink);
}

.ar-kpi-meta {
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 0.72rem;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}

.ar-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--muted);
  flex: 0 0 auto;
}

.ar-dot.on {
  background: var(--ok);
}

.ar-dot.warn {
  background: var(--warn);
}

.ar-page .ar-toolbar-panel {
  padding: 7px 10px;
}

.ar-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.ar-search-box {
  position: relative;
  flex: 1 1 240px;
  min-width: 200px;
  display: flex;
  align-items: center;
}

.ar-search-ico {
  position: absolute;
  left: 9px;
  color: var(--muted);
  pointer-events: none;
}

.ar-search-box input {
  width: 100%;
  padding: 0.32rem 0.65rem 0.32rem 30px;
  font-size: 0.82rem;
}

.ar-select {
  width: 185px;
  max-width: 100%;
  padding-top: 0.32rem;
  padding-bottom: 0.32rem;
  font-size: 0.82rem;
}

.ar-filter-toggle {
  white-space: nowrap;
}

.ar-filter-toggle.active {
  border-color: color-mix(in srgb, var(--warn) 50%, var(--line-strong));
  background: color-mix(in srgb, var(--warn) 10%, var(--surface));
  color: var(--ink);
}

.ar-locks-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.ar-locks-list {
  max-height: 320px;
  overflow-y: auto;
}

.ar-lock-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  padding: 0.38rem 0.65rem;
  gap: 6px 10px;
}

.ar-lock-main {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex: 1 1 260px;
}

.ar-lock-text {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 1px 8px;
  min-width: 0;
}

.ar-host {
  font-size: 0.84rem;
  font-weight: 600;
  color: var(--ink);
  word-break: break-all;
}

.ar-meta {
  font-size: 0.74rem;
  color: var(--muted);
}

.ar-lock-side {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.ar-strat-direct {
  color: var(--accent);
  border-color: color-mix(in srgb, var(--accent) 42%, transparent);
  background: color-mix(in srgb, var(--accent) 11%, transparent);
}

.ar-danger-hover:hover:not(:disabled),
.ar-danger-hover:focus-visible:not(:disabled) {
  color: var(--danger);
  border-color: color-mix(in srgb, var(--danger) 48%, transparent);
  background: color-mix(in srgb, var(--danger) 10%, transparent);
}

.ar-split-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr);
  gap: 10px;
  align-items: start;
}

.ar-scroll-list {
  max-height: 360px;
  overflow-y: auto;
}

.ar-event-row,
.ar-probe-row {
  display: grid;
  gap: 3px;
  padding: 0.4rem 0.65rem;
}

.ar-event-head,
.ar-event-msg,
.ar-probe-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 6px;
}

.ar-ts {
  font-size: 0.72rem;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}

.ar-event-msg {
  font-size: 0.8rem;
  line-height: 1.32;
  color: var(--ink-2);
}

.ar-ev-badge {
  display: inline-flex;
  align-items: center;
  padding: 0 5px;
  border-radius: var(--radius-xs);
  border: 1px solid var(--line);
  background: var(--surface-2);
  font-family: var(--font-mono);
  font-size: 0.72rem;
  color: var(--ink);
}

.ar-ev-badge.ok {
  color: var(--ok);
  border-color: color-mix(in srgb, var(--ok) 40%, transparent);
  background: color-mix(in srgb, var(--ok) 10%, transparent);
}

.ar-ev-badge.warn {
  color: var(--warn);
  border-color: color-mix(in srgb, var(--warn) 42%, transparent);
  background: color-mix(in srgb, var(--warn) 10%, transparent);
}

.ar-ev-badge.danger {
  color: var(--danger);
  border-color: color-mix(in srgb, var(--danger) 42%, transparent);
  background: color-mix(in srgb, var(--danger) 10%, transparent);
}

.ar-chip-err {
  color: var(--danger);
  border-color: color-mix(in srgb, var(--danger) 42%, transparent);
  background: color-mix(in srgb, var(--danger) 10%, transparent);
}

.ar-probe-err {
  font-size: 0.74rem;
  color: var(--danger);
}

.ar-blocked-chip {
  color: var(--warn);
  border-color: color-mix(in srgb, var(--warn) 38%, transparent);
  background: color-mix(in srgb, var(--warn) 10%, transparent);
}

.ar-blocked-bar {
  margin-top: 10px;
  padding-top: 10px;
  border-top: 1px dashed var(--line);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.ar-blocked-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.ar-blocked-title {
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--muted);
}

.ar-blocked-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.ar-blocked-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding-right: 4px;
}

.ar-blocked-x {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 2px;
  border: none;
  background: transparent;
  color: var(--muted);
  cursor: pointer;
  border-radius: var(--radius-xs);
}

.ar-blocked-x:hover:not(:disabled) {
  color: var(--danger);
  background: color-mix(in srgb, var(--danger) 12%, transparent);
}

@media (max-width: 1024px) {
  .ar-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .ar-split-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

@media (max-width: 640px) {
  .ar-kpi-grid {
    grid-template-columns: minmax(0, 1fr);
  }

  .ar-select {
    width: 100%;
  }
}
</style>
