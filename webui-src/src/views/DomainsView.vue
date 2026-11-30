<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { domains } from '../api/endpoints'
import type { DomainItem, GooglevideoAutoLock } from '../api/types'
import { busyActive, busyButton, withBusy } from '../stores/busy'
import {
  DOMAIN_LISTS, DOMAIN_META, MAIN_DOMAIN_LISTS, domainChecks, domainLists, domainsLoaded,
  refreshDomainList, refreshDomains, type DomainListName,
} from '../stores/domains'
import { modeSettings } from '../stores/settings'
import { scope, scopes } from '../stores/status'
import { confirmDialog } from '../stores/confirm'
import { showToast } from '../stores/toast'
import Icon from '../components/ui/Icon.vue'

const route = useRoute()
const router = useRouter()

const input = ref('')
const bulk = ref('')
const importOpen = ref(false)
const searchInput = ref('')
const searchTerm = ref('')
const page = ref(1)
const strategyDraft = ref<Record<string, string>>({})
const udpDraft = ref<Record<string, string>>({})
const renaming = ref('')
const renameValue = ref('')
let searchTimer: number | undefined

const labels: Record<DomainListName, string> = {
  netrogat: 'Исключения',
  custom_rkn: 'Свои домены',
  substring: 'Подстроки RKN',
  netrogat_substring: 'Искл. подстрок',
  googlevideo: 'Googlevideo',
}

const active = computed<DomainListName>(() => {
  const p = String(route.params.list || 'netrogat')
  return (DOMAIN_LISTS as readonly string[]).includes(p) ? p as DomainListName : 'netrogat'
})
const isGooglevideo = computed(() => active.value === 'googlevideo')
const list = computed(() => domainLists[active.value])
const meta = computed(() => DOMAIN_META[active.value])
const hostlistAuto = computed(() => !!modeSettings.hostlist?.auto)
const autoLocked = computed(() => hostlistAuto.value && (active.value === 'custom_rkn' || active.value === 'substring'))
const scopeOptions = computed(() => scopes.value.scopes || ['default'])
const maxTlsStrategy = computed(() => list.value?.max_strategy || 0)
const maxUdpStrategy = computed(() => list.value?.max_udp_strategy || 32)
const autoLocksEnabled = computed(() => list.value?.auto_locks_enabled !== false)

function tlsLocked(item: DomainItem): boolean {
  return item.strategy != null && item.strategy > 0
}
const popLockByKey = computed(() => {
  const map = new Map<string, GooglevideoAutoLock>()
  const locks = list.value?.auto_locks || []
  for (const lock of locks) {
    const prev = map.get(lock.host)
    if (!prev) {
      map.set(lock.host, lock)
      continue
    }
    const lockConfirmed = lock.source !== 'seed'
    const prevConfirmed = prev.source !== 'seed'
    const lockScope = lock.scope === scope.value
    const prevScope = prev.scope === scope.value
    if ((lockConfirmed && !prevConfirmed) || (lockConfirmed === prevConfirmed && lockScope && !prevScope)) {
      map.set(lock.host, lock)
    }
  }
  return map
})

const pageSize = 100
const filteredItems = computed(() => {
  const needle = searchTerm.value.trim().toLocaleLowerCase()
  const items = list.value?.items || []
  return needle ? items.filter((item) => item.value.toLocaleLowerCase().includes(needle)) : items
})
const pageCount = computed(() => Math.max(1, Math.ceil(filteredItems.value.length / pageSize)))
const visibleItems = computed(() => filteredItems.value.slice((page.value - 1) * pageSize, page.value * pageSize))

onMounted(() => {
  if (!domainsLoaded.value) void refreshDomains()
})
onUnmounted(() => {
  if (searchTimer !== undefined) window.clearTimeout(searchTimer)
})

watch(active, (name) => {
  page.value = 1
  renaming.value = ''
  importOpen.value = false
  if (!domainLists[name]) void refreshDomainList(name)
})
watch(searchInput, (value) => {
  if (searchTimer !== undefined) window.clearTimeout(searchTimer)
  searchTimer = window.setTimeout(() => {
    searchTerm.value = value
    page.value = 1
  }, 160)
})
watch(pageCount, (count) => { if (page.value > count) page.value = count })
watch(scope, () => {
  void refreshDomainList('custom_rkn')
  if (isGooglevideo.value) void refreshDomainList('googlevideo')
})

watch(list, (payload) => {
  if (!payload?.items) return
  const next: Record<string, string> = { ...strategyDraft.value }
  const nextUdp: Record<string, string> = { ...udpDraft.value }
  const alive = new Set(payload.items.map((i) => i.value))
  for (const key of Object.keys(next)) {
    if (!alive.has(key)) delete next[key]
  }
  for (const key of Object.keys(nextUdp)) {
    if (!alive.has(key)) delete nextUdp[key]
  }
  for (const item of payload.items) {
    const tlsStr = tlsLocked(item) ? String(item.strategy) : ''
    if (next[item.value] === undefined || (!String(next[item.value] ?? '').trim() && tlsStr)) {
      next[item.value] = tlsStr
    } else if (!tlsStr && next[item.value] === '0') {
      next[item.value] = ''
    }
    const udpStr = item.udp_strategy != null ? String(item.udp_strategy) : ''
    if (nextUdp[item.value] === undefined || (!String(nextUdp[item.value] ?? '').trim() && udpStr !== '')) {
      nextUdp[item.value] = udpStr
    }
  }
  strategyDraft.value = next
  udpDraft.value = nextUdp
}, { deep: true, immediate: true })

function listCount(name: DomainListName): number {
  return domainLists[name]?.items?.length ?? 0
}

function rowPopLock(host: string): GooglevideoAutoLock | undefined {
  const m = /^rr\d+---(sn-[a-z0-9-]+)\.googlevideo\.com$/i.exec(host)
  return m ? popLockByKey.value.get(m[1].toLowerCase()) : undefined
}

function formatRelativeTime(ts?: number): string {
  if (!ts || ts <= 0) return ''
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts)
  if (diff < 60) return 'только что'
  const mins = Math.floor(diff / 60)
  if (mins < 60) return `${mins} мин назад`
  const hours = Math.floor(mins / 60)
  if (hours < 24) return `${hours} ч назад`
  const days = Math.floor(hours / 24)
  return `${days} дн назад`
}

function go(name: DomainListName) {
  void router.push({ path: `/domains/${name}`, query: route.query })
}

function changeScope(v: string) {
  scope.value = v || 'default'
  void router.replace({ query: { ...route.query, scope: scope.value } })
}

function strategyDirty(item: DomainItem): boolean {
  const cur = tlsLocked(item) ? String(item.strategy) : ''
  const raw = String(strategyDraft.value[item.value] ?? '').trim()
  return raw !== cur
}

function udpDirty(item: DomainItem): boolean {
  const cur = item.udp_strategy != null ? String(item.udp_strategy) : ''
  const raw = String(udpDraft.value[item.value] ?? '').trim()
  return raw !== cur
}

function resetTlsDraft(item: DomainItem) {
  strategyDraft.value[item.value] = tlsLocked(item) ? String(item.strategy) : ''
}

function resetUdpDraft(item: DomainItem) {
  udpDraft.value[item.value] = item.udp_strategy != null ? String(item.udp_strategy) : ''
}

function sweepDomain(domain: string) {
  void router.push({
    path: '/sweep',
    query: {
      mode: 'quick',
      domain_only: '1',
      profile: '3',
      domain,
    },
  })
}

function beginRename(domain: string) {
  renaming.value = domain
  renameValue.value = domain
}

async function rename(domain: string) {
  const value = renameValue.value.trim()
  if (!value || value === domain) {
    renaming.value = ''
    return
  }
  try {
    await withBusy(`domain-rename-${domain}`, async () => {
      await domains.rename(active.value, domain, value, scope.value)
      renaming.value = ''
      await refreshDomainList(active.value)
    })
    showToast('Запись переименована')
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function add() {
  const d = input.value.trim()
  if (!d) return
  try {
    await withBusy('domain-add', async () => {
      await domains.add(active.value, d, scope.value)
      input.value = ''
      await refreshDomainList(active.value)
    })
    showToast('Добавлено')
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function remove(domain: string) {
  if (autoLocked.value) return
  const ok = await confirmDialog({
    title: 'Удалить запись?',
    message: `Удалить «${domain}» из списка?`,
    danger: true,
    confirmText: 'Удалить',
  })
  if (!ok) return
  try {
    await withBusy('domain-rm', async () => {
      const res = await domains.remove(active.value, domain, scope.value)
      delete strategyDraft.value[domain]
      delete udpDraft.value[domain]
      await refreshDomainList(active.value)
      const warn = String((res as { warning?: string }).warning || '')
      if (warn) showToast(warn, 'warning')
      else showToast('Удалено')
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function importList() {
  if (!bulk.value.trim()) return
  try {
    await withBusy('domain-import', async () => {
      const res = await domains.import(active.value, bulk.value, scope.value)
      bulk.value = ''
      importOpen.value = false
      await refreshDomainList(active.value)
      showToast(`Импорт: +${res.added || 0}`)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function refreshLists() {
  try {
    await withBusy('domains-refresh', async () => {
      if (isGooglevideo.value) {
        await domains.refresh('googlevideo', scope.value)
        await refreshDomainList('googlevideo')
      } else {
        await refreshDomains()
      }
    })
    if (isGooglevideo.value) showToast('Список googlevideo обновлён')
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function setStrategy(domain: string) {
  const raw = String(strategyDraft.value[domain] ?? '').trim()
  if (raw && (!/^\d+$/.test(raw) || Number(raw) < 0)) {
    showToast('Некорректный номер стратегии', 'error')
    return
  }
  if (raw && raw !== '0' && maxTlsStrategy.value > 0 && Number(raw) > maxTlsStrategy.value) {
    showToast(`TLS-стратегия должна быть от 1 до ${maxTlsStrategy.value}`, 'error')
    return
  }
  try {
    await withBusy(`domain-st-${domain}`, async () => {
      if (!raw || raw === '0') {
        await domains.clear_strategy(domain, scope.value)
        strategyDraft.value[domain] = ''
      } else {
        await domains.set_strategy(domain, raw, scope.value)
        strategyDraft.value[domain] = raw
      }
      await refreshDomainList(active.value)
      showToast((!raw || raw === '0') ? `Стратегия снята с ${domain}` : `Стратегия #${raw} для ${domain}`)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function clearStrategy(domain: string) {
  try {
    await withBusy(`domain-st-clear-${domain}`, async () => {
      await domains.clear_strategy(domain, scope.value)
      strategyDraft.value[domain] = ''
      await refreshDomainList(active.value)
      showToast(`Стратегия снята с ${domain}`)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function setUdpStrategy(domain: string) {
  const raw = String(udpDraft.value[domain] ?? '').trim()
  if (raw && (!/^\d+$/.test(raw) || Number(raw) < 0 || Number(raw) > maxUdpStrategy.value)) {
    showToast(`QUIC-стратегия должна быть от 0 до ${maxUdpStrategy.value}`, 'error')
    return
  }
  try {
    await withBusy(`domain-udp-${domain}`, async () => {
      if (!raw) {
        await domains.clear_strategy(domain, scope.value, 'udp')
        udpDraft.value[domain] = ''
      } else {
        await domains.set_strategy(domain, raw, scope.value, 'udp')
        udpDraft.value[domain] = raw
      }
      await refreshDomainList(active.value)
      showToast(!raw
        ? `QUIC-стратегия снята с ${domain}`
        : raw === '0'
          ? `QUIC-desync отключён для ${domain} (#0)`
          : `QUIC-стратегия #${raw} для ${domain}`)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function clearUdpStrategy(domain: string) {
  try {
    await withBusy(`domain-udp-clear-${domain}`, async () => {
      await domains.clear_strategy(domain, scope.value, 'udp')
      udpDraft.value[domain] = ''
      await refreshDomainList(active.value)
      showToast(`QUIC-стратегия снята с ${domain}`)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function clearAll() {
  if (autoLocked.value) return
  const ok = await confirmDialog({
    title: 'Очистить список?',
    message: isGooglevideo.value
      ? 'Все собранные googlevideo-хосты будут удалены.'
      : 'Все записи этого списка будут удалены.',
    danger: true,
    confirmText: 'Очистить',
  })
  if (!ok) return
  try {
    await withBusy('domain-clear', async () => {
      const res = await domains.clear(active.value, scope.value)
      strategyDraft.value = {}
      udpDraft.value = {}
      await refreshDomainList(active.value)
      const warn = String((res as { warning?: string }).warning || '')
      showToast(warn || 'Список очищен', warn ? 'warning' : undefined)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function removeAutoLock(lock: GooglevideoAutoLock) {
  const sc = lock.scope || 'default'
  try {
    await withBusy(`pop-rm-${lock.host}:${sc}`, async () => {
      const res = await domains.remove_auto_lock(lock.host, sc)
      await refreshDomainList('googlevideo')
      showToast(res.removed
        ? `Привязка ${lock.host} (#${lock.strategy}) снята без перезапуска nfqws2`
        : `Привязка ${lock.host} уже отсутствует`)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function clearAllAutoLocks() {
  const count = list.value?.auto_locks?.length ?? 0
  const ok = await confirmDialog({
    title: 'Сбросить все POP-автолоки?',
    message: `Будут сняты все автоматические привязки стратегий (${count}) для профиля P2 в /tmp и state без перезапуска nfqws2.`,
    danger: true,
    confirmText: 'Сбросить все',
  })
  if (!ok) return
  try {
    await withBusy('pop-clear-all', async () => {
      const res = await domains.clear_auto_locks()
      await refreshDomainList('googlevideo')
      showToast(`Сброшено POP-автолоков: ${res.removed ?? 0}`)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function toggleAutoLocks(next: boolean) {
  try {
    await withBusy('pop-toggle', async () => {
      await domains.set_auto_locks_enabled(next)
      await refreshDomainList('googlevideo')
      showToast(next
        ? 'POP-автолоки включены (применятся в nfqws2 за несколько секунд без перезапуска)'
        : 'POP-автолоки выключены (применятся в nfqws2 за несколько секунд без перезапуска)')
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function checkDomain(domain: string) {
  try {
    await withBusy(`domain-check-${domain}`, async () => {
      const res = await domains.check(domain)
      if (res.check) domainChecks[domain] = res.check
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

function checkSummary(domain: string): { verdict: string; text: string } | null {
  const c = domainChecks[domain]
  if (!c) return null
  const first = c.results?.[0]
  const verdict = first?.verdict || ''
  const text = (c.results || []).map((r) => r.text || r.verdict).filter(Boolean).join(' · ') || c.message || 'Готово'
  return { verdict, text }
}
</script>

<template>
  <section class="page-stack">
    <div class="page-head">
      <div>
        <span class="eyebrow">Списки трафика</span>
        <h1>Домены и списки</h1>
        <p>Исключения, персональные стратегии доменов (TLS и QUIC), подстроки и автоматически собранные узлы Googlevideo.</p>
      </div>
      <div class="actions">
        <label v-if="scopes.enabled" class="field scope-picker">
          <span>Scope</span>
          <select :value="scope" :disabled="busyActive" @change="changeScope(($event.target as HTMLSelectElement).value)">
            <option v-for="s in scopeOptions" :key="s" :value="s">{{ s }}</option>
          </select>
        </label>
        <button type="button" :disabled="busyActive" :class="{ 'is-busy': busyButton === 'domains-refresh' }" @click="refreshLists">
          <Icon name="refresh" class="icon-sm" />
          <span>Обновить</span>
        </button>
      </div>
    </div>

    <div class="tabs-bar" role="tablist" aria-label="Списки доменов">
      <button
        v-for="name in MAIN_DOMAIN_LISTS"
        :key="name"
        type="button"
        role="tab"
        :aria-selected="active === name"
        class="tab-pill"
        :class="{ active: active === name }"
        :disabled="busyActive"
        @click="go(name)"
      >
        {{ labels[name] }} <span class="tab-count">{{ listCount(name) }}</span>
      </button>
      <span class="tabs-sep" aria-hidden="true" />
      <button
        type="button"
        role="tab"
        :aria-selected="active === 'googlevideo'"
        class="tab-pill"
        :class="{ active: active === 'googlevideo' }"
        :disabled="busyActive"
        @click="go('googlevideo')"
      >
        {{ labels.googlevideo }} <span class="tab-count">{{ listCount('googlevideo') }}</span>
      </button>
    </div>

    <div v-if="autoLocked" class="notice-banner is-warn" role="status">
      <span>Autohostlist включён: ручное изменение этого списка заблокировано.</span>
      <router-link class="btn-link compact-link" to="/settings/modes">
        <span>Режимы</span>
        <Icon name="arrow-right" class="icon-sm" />
      </router-link>
    </div>

    <section v-if="isGooglevideo" class="panel gv-strip">
      <div class="gv-top">
        <div class="gv-meta">
          <span>Сбор CDN: <strong>{{ list?.collection || '-' }}</strong></span>
          <span>
            Seed:
            <template v-if="list?.seed?.state === 'probing'">
              <strong class="mono">probing {{ list.seed.host_key }} -> #{{ list.seed.strategy }}</strong>
            </template>
            <template v-else-if="list?.seed?.last_result">
              <strong>{{ list.seed.state || 'idle' }}</strong>
              · {{ list.seed.last_host }} #{{ list.seed.last_strategy }} = {{ list.seed.last_result }}
              <span v-if="list.seed.pending"> · в очереди {{ list.seed.pending }}</span>
            </template>
            <template v-else><strong>{{ list?.seed?.state || '-' }}</strong></template>
            <template v-if="formatRelativeTime(list?.seed?.updated_at)"> · {{ formatRelativeTime(list?.seed?.updated_at) }}</template>
          </span>
          <span v-if="list?.seed?.last_error" class="gv-seed-err mono" :title="list.seed.last_error">
            Ошибка seed: {{ list.seed.last_error }}
          </span>
        </div>
        <label class="gv-pop-toggle" title="Включает или выключает автоматическую привязку POP-узлов P2 без перезапуска nfqws2">
          <input
            type="checkbox"
            :checked="autoLocksEnabled"
            :disabled="busyActive"
            @change="toggleAutoLocks(($event.target as HTMLInputElement).checked)"
          >
          <span>POP-автолоки</span>
          <span class="chip" :class="{ on: autoLocksEnabled }">{{ autoLocksEnabled ? 'вкл' : 'выкл' }}</span>
        </label>
      </div>
      <details v-if="(list?.auto_locks || []).length" class="pop-fold">
        <summary>
          POP-автолоки ({{ list?.auto_locks?.length }})<template v-if="!autoLocksEnabled"> · отключены</template>
        </summary>
        <div class="pop-actions">
          <span class="pop-note">Изменения применяются в nfqws2 за несколько секунд без перезапуска.</span>
          <button
            type="button"
            class="ghost danger compact-btn"
            :disabled="busyActive"
            :class="{ 'is-busy': busyButton === 'pop-clear-all' }"
            @click="clearAllAutoLocks"
          >
            Сбросить все
          </button>
        </div>
        <div class="pop-list">
          <div v-for="lock in (list?.auto_locks || [])" :key="lock.host + ':' + lock.strategy + ':' + (lock.scope || '')" class="pop-row">
            <code class="mono">{{ lock.host }}</code>
            <span class="chip on">#{{ lock.strategy }}</span>
            <span
              class="chip"
              :title="lock.source === 'seed' ? 'Непроверенный transfer-seed (circular_locked игнорирует)' : 'Подтверждённый POP-лок (Seeder или circular_quality)'"
            >
              {{ lock.source === 'seed' ? 'seed' : 'learned' }}
            </span>
            <span v-if="lock.scope && lock.scope !== 'default'" class="chip">{{ lock.scope }}</span>
            <button
              type="button"
              class="ghost icon-btn pop-rm-btn"
              aria-label="Снять привязку стратегии"
              :title="`Снять привязку стратегии #${lock.strategy} для ${lock.host}`"
              :disabled="busyActive"
              :class="{ 'is-busy': busyButton === `pop-rm-${lock.host}:${lock.scope || 'default'}` }"
              @click="removeAutoLock(lock)"
            >
              <Icon name="cross" class="icon-sm" />
            </button>
          </div>
        </div>
      </details>
      <details class="pop-fold gv-help">
        <summary>Справка по параметрам</summary>
        <dl class="gv-help-list">
          <div class="gv-help-row">
            <dt>Сбор CDN</dt>
            <dd>Перехват Media CDN узлов <code class="mono">rrN---sn-*.googlevideo.com</code> из TLS SNI (<code class="mono">sni-hosts.log</code>) и DNS-ответов.</dd>
          </div>
          <div class="gv-help-row">
            <dt>WSSIZE</dt>
            <dd>Плавное раскрытие TCP-окна (<code class="mono">wssize-ramp.lua</code>) в профиле P2 применяется только к IPv4 из набора <code class="mono">z2r_googlevideo4</code> (<code class="mono">googlevideo-ipv4.txt</code> и локально собранные узлы).</dd>
          </div>
          <div class="gv-help-row">
            <dt>Seed</dt>
            <dd>Фоновый TLS-пробник новых <code class="mono">sn-*</code> узлов Media CDN для подбора рабочей стратегии профиля P2 заранее, до подключения клиента.</dd>
          </div>
          <div class="gv-help-row">
            <dt>POP-автолоки</dt>
            <dd><code class="mono">learned</code> — подтверждённая стратегия (от Seeder или <code class="mono">circular_quality</code>), используемая профилем P2; <code class="mono">seed</code> — предварительная запись (transfer-seed), игнорируемая <code class="mono">circular_locked</code> до проверки.</dd>
          </div>
        </dl>
      </details>
    </section>

    <section class="panel" aria-label="Содержимое списка">
      <div class="panel-h">
        <div>
          <h2>{{ list?.title || labels[active] }}</h2>
          <p v-if="!isGooglevideo" class="panel-sub">{{ list?.description || meta.addLabel }}</p>
        </div>
        <div class="actions">
          <span class="chip mono">{{ filteredItems.length }} / {{ list?.items?.length ?? 0 }}</span>
          <button
            v-if="!autoLocked"
            type="button"
            class="ghost compact-btn"
            :disabled="busyActive"
            @click="importOpen = !importOpen"
          >
            {{ importOpen ? 'Скрыть импорт' : 'Импорт списком' }}
          </button>
          <button
            v-if="!autoLocked && (list?.items?.length ?? 0) > 0"
            type="button"
            class="ghost danger compact-btn"
            :disabled="busyActive"
            @click="clearAll"
          >
            Очистить
          </button>
        </div>
      </div>

      <div class="toolbar-grid">
        <input
          v-model="searchInput"
          type="search"
          :placeholder="`Поиск: ${meta.itemName.toLocaleLowerCase()}...`"
          aria-label="Поиск по списку"
        >
        <form class="add-inline" @submit.prevent="add">
          <input
            v-model="input"
            :placeholder="meta.placeholder"
            :disabled="busyActive || autoLocked"
            :aria-label="meta.addLabel"
          >
          <button
            type="submit"
            class="primary"
            :disabled="busyActive || autoLocked || !input.trim()"
            :class="{ 'is-busy': busyButton === 'domain-add' }"
          >
            <Icon name="plus" class="icon-sm" />
            <span>Добавить</span>
          </button>
        </form>
      </div>

      <div v-if="importOpen && !autoLocked" class="import-drawer">
        <label class="field">
          <span>Импорт нескольких записей (по одной на строку)</span>
          <textarea v-model="bulk" rows="4" :disabled="busyActive" placeholder="example.com&#10;cdn.example.org" />
        </label>
        <div class="actions">
          <button
            type="button"
            class="primary compact-btn"
            :disabled="busyActive || !bulk.trim()"
            :class="{ 'is-busy': busyButton === 'domain-import' }"
            @click="importList"
          >
            Импортировать
          </button>
          <button type="button" class="ghost compact-btn" :disabled="busyActive" @click="importOpen = false">Скрыть</button>
        </div>
      </div>

      <div v-if="!domainsLoaded && !(list?.items || []).length" class="skeleton-list" aria-label="Загрузка списка">
        <div v-for="i in 5" :key="i" class="skeleton-row" />
      </div>
      <div v-else-if="domainsLoaded && !(list?.items || []).length" class="empty-state">
        <strong>Список пуст</strong>
        <p>{{ isGooglevideo ? 'Узлы появятся после просмотра YouTube.' : 'Добавьте первую запись через поле выше или импорт.' }}</p>
      </div>
      <div v-else-if="filteredItems.length === 0" class="empty-state">
        <strong>Ничего не найдено</strong>
        <p>По вашему поисковому запросу записей нет.</p>
      </div>

      <template v-else>
        <div v-if="active === 'custom_rkn'" class="dom-table-head" aria-hidden="true">
          <span>Домен</span>
          <span :title="maxTlsStrategy ? `Диапазон TLS-стратегий профиля P3: 1..${maxTlsStrategy}` : 'Персональная TLS-стратегия (профиль P3)'">
            TLS (P3)<template v-if="maxTlsStrategy"> · 1..{{ maxTlsStrategy }}</template>
          </span>
          <span :title="`Диапазон QUIC/UDP (P5): 1..${maxUdpStrategy}, 0 — отключить`">
            QUIC / UDP (P5) · 0 = выкл
          </span>
          <span class="dom-head-actions">Действия</span>
        </div>

        <div class="list-stack">
          <article
            v-for="item in visibleItems"
            :key="item.value"
            class="list-row dom-row"
            :class="{ 'is-custom': active === 'custom_rkn', 'is-renaming': renaming === item.value }"
          >
            <div v-if="active === 'custom_rkn'" class="dom-custom-grid">
              <div class="dom-cell-name">
                <div v-if="renaming === item.value" class="rename-inline">
                  <input
                    v-model="renameValue"
                    :disabled="busyActive"
                    aria-label="Новое имя записи"
                    @keydown.enter.prevent="rename(item.value)"
                    @keydown.esc.prevent="renaming = ''"
                  >
                  <button
                    type="button"
                    class="primary compact-btn"
                    :disabled="busyActive || !renameValue.trim()"
                    @click="rename(item.value)"
                  >
                    Сохранить
                  </button>
                  <button type="button" class="ghost compact-btn" :disabled="busyActive" @click="renaming = ''">Отмена</button>
                </div>
                <code v-else class="mono dom-name" :title="item.value">{{ item.value }}</code>
              </div>

              <div class="dom-cell-proto">
                <div
                  class="proto-control"
                  :class="{
                    'is-locked': tlsLocked(item) && !strategyDirty(item),
                    'is-dirty': strategyDirty(item),
                  }"
                >
                  <span
                    class="proto-badge mono"
                    :title="tlsLocked(item) ? `TLS зафиксирована (#${item.strategy})` : 'TLS: авто (по профилю P3)'"
                  >
                    TLS
                  </span>
                  <input
                    class="proto-num-input mono"
                    :value="strategyDraft[item.value] ?? ''"
                    type="number"
                    min="1"
                    :max="maxTlsStrategy || undefined"
                    placeholder="авто"
                    :disabled="busyActive"
                    aria-label="TLS-стратегия для домена"
                    :title="maxTlsStrategy ? `TLS-стратегия (1..${maxTlsStrategy}, пусто: авто)` : 'TLS-стратегия (пусто: авто)'"
                    @input="strategyDraft[item.value] = ($event.target as HTMLInputElement).value"
                    @keydown.enter.prevent="setStrategy(item.value)"
                    @keydown.esc.prevent="resetTlsDraft(item)"
                  >
                  <div class="proto-slot">
                    <button
                      v-if="strategyDirty(item)"
                      type="button"
                      class="proto-act is-apply"
                      title="Зафиксировать TLS-стратегию (Enter)"
                      aria-label="Зафиксировать TLS-стратегию"
                      :disabled="busyActive"
                      :class="{ 'is-busy': busyButton === `domain-st-${item.value}` }"
                      @click="setStrategy(item.value)"
                    >
                      <Icon name="check" class="icon-sm" />
                    </button>
                    <button
                      v-else-if="tlsLocked(item)"
                      type="button"
                      class="proto-act is-clear"
                      title="Сбросить TLS-стратегию в авто"
                      aria-label="Сбросить TLS-стратегию"
                      :disabled="busyActive"
                      :class="{ 'is-busy': busyButton === `domain-st-clear-${item.value}` }"
                      @click="clearStrategy(item.value)"
                    >
                      <Icon name="cross" class="icon-sm" />
                    </button>
                    <span v-else class="proto-slot-empty" aria-hidden="true" />
                  </div>
                </div>
              </div>

              <div class="dom-cell-proto">
                <div
                  class="proto-control"
                  :class="{
                    'is-locked': item.udp_strategy != null && item.udp_strategy > 0 && !udpDirty(item),
                    'is-off': item.udp_strategy === 0 && !udpDirty(item),
                    'is-dirty': udpDirty(item),
                  }"
                >
                  <span
                    class="proto-badge mono"
                    :title="item.udp_strategy === 0 ? 'QUIC-desync отключён (0)' : item.udp_strategy != null ? `QUIC зафиксирована (#${item.udp_strategy})` : 'QUIC: авто (по профилю P5)'"
                  >
                    QUIC
                  </span>
                  <input
                    class="proto-num-input mono"
                    :value="udpDraft[item.value] ?? ''"
                    type="number"
                    min="0"
                    :max="maxUdpStrategy"
                    placeholder="авто"
                    :disabled="busyActive"
                    aria-label="QUIC/UDP-стратегия для домена (0 — отключить)"
                    :title="`QUIC/UDP-стратегия (1..${maxUdpStrategy}, 0: отключить desync, пусто: авто)`"
                    @input="udpDraft[item.value] = ($event.target as HTMLInputElement).value"
                    @keydown.enter.prevent="setUdpStrategy(item.value)"
                    @keydown.esc.prevent="resetUdpDraft(item)"
                  >
                  <div class="proto-slot">
                    <button
                      v-if="udpDirty(item)"
                      type="button"
                      class="proto-act is-apply"
                      title="Зафиксировать QUIC-стратегию (Enter)"
                      aria-label="Зафиксировать QUIC-стратегию"
                      :disabled="busyActive"
                      :class="{ 'is-busy': busyButton === `domain-udp-${item.value}` }"
                      @click="setUdpStrategy(item.value)"
                    >
                      <Icon name="check" class="icon-sm" />
                    </button>
                    <button
                      v-else-if="item.udp_strategy != null"
                      type="button"
                      class="proto-act is-clear"
                      title="Сбросить QUIC-стратегию в авто"
                      aria-label="Сбросить QUIC-стратегию"
                      :disabled="busyActive"
                      :class="{ 'is-busy': busyButton === `domain-udp-clear-${item.value}` }"
                      @click="clearUdpStrategy(item.value)"
                    >
                      <Icon name="cross" class="icon-sm" />
                    </button>
                    <span v-else class="proto-slot-empty" aria-hidden="true" />
                  </div>
                </div>
              </div>

              <div class="dom-cell-actions">
                <div class="dom-work-actions">
                  <button
                    type="button"
                    class="compact-btn sweep-btn"
                    title="Быстрый подбор персональной TLS-стратегии для домена"
                    :disabled="busyActive"
                    @click="sweepDomain(item.value)"
                  >
                    <Icon name="sweep" class="icon-sm" />
                    <span>Подобрать</span>
                  </button>
                  <button
                    type="button"
                    class="ghost compact-btn"
                    title="Проверить доступность домена по HTTPS"
                    :disabled="busyActive"
                    :class="{ 'is-busy': busyButton === `domain-check-${item.value}` }"
                    @click="checkDomain(item.value)"
                  >
                    Проверить
                  </button>
                </div>
                <span v-if="!autoLocked" class="dom-actions-sep" aria-hidden="true" />
                <div v-if="!autoLocked" class="dom-meta-actions">
                  <button
                    v-if="renaming !== item.value"
                    type="button"
                    class="ghost icon-btn dom-subtle-icon"
                    aria-label="Переименовать"
                    title="Переименовать"
                    :disabled="busyActive"
                    @click="beginRename(item.value)"
                  >
                    <Icon name="pencil" class="icon-sm" />
                  </button>
                  <button
                    type="button"
                    class="ghost danger icon-btn dom-subtle-icon"
                    aria-label="Удалить"
                    title="Удалить"
                    :disabled="busyActive"
                    @click="remove(item.value)"
                  >
                    <Icon name="trash" class="icon-sm" />
                  </button>
                </div>
              </div>
            </div>

            <div v-else class="dom-top">
              <div class="dom-main">
                <div v-if="renaming === item.value" class="rename-inline">
                  <input
                    v-model="renameValue"
                    :disabled="busyActive"
                    aria-label="Новое имя записи"
                    @keydown.enter.prevent="rename(item.value)"
                    @keydown.esc.prevent="renaming = ''"
                  >
                  <button
                    type="button"
                    class="primary compact-btn"
                    :disabled="busyActive || !renameValue.trim()"
                    @click="rename(item.value)"
                  >
                    Сохранить
                  </button>
                  <button type="button" class="ghost compact-btn" :disabled="busyActive" @click="renaming = ''">Отмена</button>
                </div>
                <template v-else>
                  <code class="mono dom-name">{{ item.value }}</code>
                  <span v-if="isGooglevideo && item.ip" class="dom-ip mono">{{ item.ip }}</span>
                  <span v-if="isGooglevideo && item.source" class="chip">{{ item.source }}</span>
                  <span
                    v-if="isGooglevideo && rowPopLock(item.value)"
                    class="chip mono"
                    :class="{ on: autoLocksEnabled && rowPopLock(item.value)!.source !== 'seed' }"
                    :title="`POP ${rowPopLock(item.value)!.host}: #${rowPopLock(item.value)!.strategy} (${rowPopLock(item.value)!.source === 'seed' ? 'seed' : 'learned'})${autoLocksEnabled ? '' : ' (выкл)'}`"
                  >
                    POP #{{ rowPopLock(item.value)!.strategy }}
                  </span>
                </template>
              </div>

              <div class="dom-actions">
                <button
                  v-if="renaming !== item.value && !autoLocked && !isGooglevideo"
                  type="button"
                  class="ghost icon-btn"
                  aria-label="Переименовать"
                  title="Переименовать"
                  :disabled="busyActive"
                  @click="beginRename(item.value)"
                >
                  <Icon name="pencil" class="icon-sm" />
                </button>
                <button
                  v-if="isGooglevideo && rowPopLock(item.value)"
                  type="button"
                  class="ghost icon-btn"
                  :aria-label="`Снять POP-автолок ${rowPopLock(item.value)!.host}`"
                  :title="`Снять POP-автолок ${rowPopLock(item.value)!.host} (#${rowPopLock(item.value)!.strategy})`"
                  :disabled="busyActive"
                  :class="{ 'is-busy': busyButton === `pop-rm-${rowPopLock(item.value)!.host}:${rowPopLock(item.value)!.scope || 'default'}` }"
                  @click="removeAutoLock(rowPopLock(item.value)!)"
                >
                  <Icon name="cross" class="icon-sm" />
                </button>
                <button
                  v-if="!autoLocked"
                  type="button"
                  class="ghost danger icon-btn"
                  aria-label="Удалить"
                  title="Удалить"
                  :disabled="busyActive"
                  @click="remove(item.value)"
                >
                  <Icon name="trash" class="icon-sm" />
                </button>
              </div>
            </div>

            <div v-if="checkSummary(item.value)" class="dom-check">
              <span :class="checkSummary(item.value)!.verdict === 'ok' ? 'ok' : checkSummary(item.value)!.verdict === 'warn' ? 'warn' : 'bad'">
                {{ checkSummary(item.value)!.text }}
              </span>
              <button type="button" class="ghost compact-btn" @click="delete domainChecks[item.value]">Скрыть</button>
            </div>
          </article>
        </div>
      </template>

      <div v-if="filteredItems.length > pageSize" class="pager" aria-live="polite">
        <button type="button" class="ghost compact-btn" :disabled="page <= 1" @click="page--">
          <Icon name="arrow-left" class="icon-sm" />
          <span>Назад</span>
        </button>
        <span class="mono">Страница {{ page }} / {{ pageCount }}</span>
        <button type="button" class="ghost compact-btn" :disabled="page >= pageCount" @click="page++">
          <span>Дальше</span>
          <Icon name="arrow-right" class="icon-sm" />
        </button>
      </div>
    </section>
  </section>
</template>

<style scoped>
.gv-strip { display: grid; gap: 0.6rem; }
.gv-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem 1.25rem;
  font-size: 0.84rem;
  color: var(--muted);
}
.gv-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem 1rem;
}
.gv-pop-toggle {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  font-size: 0.84rem;
  cursor: pointer;
  user-select: none;
}
.gv-meta strong { color: var(--ink); }
.gv-seed-err {
  color: var(--danger);
  font-size: 0.78rem;
  overflow-wrap: anywhere;
}
.gv-help-list {
  display: grid;
  gap: 0.4rem;
  margin: 0.5rem 0 0;
  padding: 0.55rem 0.75rem;
  border: 1px solid var(--line);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  font-size: 0.8rem;
}
.gv-help-row {
  display: grid;
  grid-template-columns: minmax(7.5rem, auto) minmax(0, 1fr);
  gap: 0.25rem 0.8rem;
}
.gv-help-row dt { font-weight: 600; color: var(--ink); }
.gv-help-row dd { margin: 0; color: var(--muted); }
.pop-fold summary { cursor: pointer; font-size: 0.8rem; color: var(--muted); }
.pop-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.45rem 0.75rem;
  margin-top: 0.5rem;
  font-size: 0.78rem;
  color: var(--muted);
}
.pop-note { min-width: 0; }
.pop-rm-btn {
  min-width: 1.45rem;
  min-height: 1.45rem;
  padding: 0.12rem;
}
.pop-list { display: flex; flex-wrap: wrap; gap: 0.35rem; margin-top: 0.5rem; }
.pop-row {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.3rem 0.52rem;
  border: 1px solid var(--line);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  font-size: 0.78rem;
}

.toolbar-grid {
  display: grid;
  grid-template-columns: minmax(14rem, 1fr) minmax(16rem, 1.15fr);
  gap: 0.6rem;
  margin-bottom: 0.8rem;
}
.add-inline { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 0.45rem; }
.import-drawer {
  display: grid;
  gap: 0.6rem;
  margin-bottom: 0.8rem;
  padding: 0.85rem;
  border: 1px dashed var(--line-strong);
  border-radius: var(--radius-md);
  background: var(--surface-2);
}
.import-drawer textarea { min-height: 5.5rem; }

.dom-table-head,
.dom-custom-grid {
  display: grid;
  grid-template-columns: minmax(11rem, 1.35fr) 9.2rem 9.2rem auto;
  align-items: center;
  gap: 0.65rem 0.85rem;
}
.dom-table-head {
  padding: 0.15rem 0.85rem 0.4rem;
  font-size: 0.7rem;
  font-weight: 650;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
}
.dom-head-actions { text-align: right; }

.dom-row {
  padding: 0.55rem 0.85rem;
  transition: border-color 160ms var(--ease), background-color 160ms var(--ease);
}
.dom-row.is-custom:hover {
  background: var(--surface-hover);
}
.dom-row.is-renaming .dom-custom-grid {
  grid-template-columns: minmax(14rem, 1.5fr) 9.2rem 9.2rem auto;
}

.dom-cell-name {
  min-width: 0;
  display: flex;
  align-items: center;
}
.dom-cell-proto {
  display: flex;
  align-items: center;
}
.dom-cell-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: flex-end;
  gap: 0.35rem;
}
.dom-work-actions,
.dom-meta-actions {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
}
.dom-actions-sep {
  width: 1px;
  height: 1.25rem;
  margin: 0 0.1rem;
  background: var(--line);
}

.proto-control {
  display: inline-grid;
  grid-template-columns: 3.15rem 3.6rem 2rem;
  align-items: stretch;
  height: 2rem;
  border: 1px solid var(--line-strong);
  border-radius: var(--radius-sm);
  background: var(--surface);
  overflow: hidden;
  transition: border-color 150ms var(--ease), box-shadow 150ms var(--ease);
}
.proto-control:hover:not(:focus-within) {
  border-color: color-mix(in srgb, var(--accent) 40%, var(--line-strong));
}
.proto-control:focus-within {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px var(--accent-ring);
}
.proto-control.is-locked {
  border-color: color-mix(in srgb, var(--ok) 42%, var(--line));
}
.proto-control.is-off {
  border-color: color-mix(in srgb, var(--warn) 48%, var(--line));
}
.proto-control.is-dirty {
  border-color: var(--accent);
}

.proto-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 0.7rem;
  font-weight: 700;
  letter-spacing: 0.04em;
  color: var(--muted);
  background: var(--surface-2);
  border-right: 1px solid var(--line);
  user-select: none;
}
.proto-control.is-locked .proto-badge {
  color: var(--ok);
  background: var(--ok-soft);
  border-right-color: color-mix(in srgb, var(--ok) 25%, var(--line));
}
.proto-control.is-off .proto-badge {
  color: var(--warn);
  background: var(--warn-soft);
  border-right-color: color-mix(in srgb, var(--warn) 28%, var(--line));
}
.proto-control.is-dirty .proto-badge {
  color: var(--accent);
  background: var(--accent-soft);
  border-right-color: color-mix(in srgb, var(--accent) 28%, var(--line));
}

.proto-control input.proto-num-input[type="number"] {
  width: 3.6rem;
  min-width: 3.6rem;
  min-height: 0;
  height: 100%;
  padding: 0.15rem 0.25rem;
  border: 0;
  border-radius: 0;
  background: transparent;
  box-shadow: none;
  text-align: center;
  font-size: 0.83rem;
  font-weight: 600;
  color: var(--ink);
  appearance: textfield;
  -moz-appearance: textfield;
}
.proto-control input.proto-num-input[type="number"]::-webkit-inner-spin-button,
.proto-control input.proto-num-input[type="number"]::-webkit-outer-spin-button {
  -webkit-appearance: none;
  margin: 0;
}
.proto-control input.proto-num-input[type="number"]:hover:not(:disabled),
.proto-control input.proto-num-input[type="number"]:focus-visible {
  border: 0;
  box-shadow: none;
}
.proto-control input.proto-num-input[type="number"]::placeholder {
  font-size: 0.74rem;
  font-weight: 500;
  color: var(--muted);
  opacity: 0.82;
}
.proto-control.is-off input.proto-num-input[type="number"] {
  color: var(--warn);
}

.proto-slot {
  display: flex;
  align-items: stretch;
  width: 2rem;
}
.proto-slot-empty {
  display: block;
  width: 100%;
  height: 100%;
  border-left: 1px solid color-mix(in srgb, var(--line) 45%, transparent);
}
.proto-slot button.proto-act {
  min-width: 0;
  min-height: 0;
  width: 100%;
  height: 100%;
  padding: 0;
  border: 0;
  border-left: 1px solid var(--line);
  border-radius: 0;
  background: transparent;
  box-shadow: none;
}
.proto-slot button.proto-act.is-apply {
  background: var(--accent);
  color: var(--accent-ink);
  border-left-color: transparent;
}
.proto-slot button.proto-act.is-apply:hover:not(:disabled) {
  background: var(--accent-hover);
  border-color: transparent;
}
.proto-slot button.proto-act.is-clear {
  color: var(--muted);
}
.proto-slot button.proto-act.is-clear:hover:not(:disabled) {
  background: var(--surface-hover);
  color: var(--ink);
  border-color: var(--line);
}

.dom-cell-actions button.sweep-btn {
  border-color: color-mix(in srgb, var(--accent) 42%, var(--line));
  color: var(--accent);
  background: color-mix(in srgb, var(--accent) 8%, var(--surface));
  font-weight: 600;
}
.dom-cell-actions button.sweep-btn:hover:not(:disabled) {
  background: var(--accent-soft);
  border-color: var(--accent);
}
.dom-subtle-icon {
  opacity: 0.7;
  transition: opacity 140ms var(--ease);
}
.dom-row:hover .dom-subtle-icon,
.dom-subtle-icon:focus-visible {
  opacity: 1;
}

.dom-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.45rem 0.75rem;
}
.dom-main {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.4rem;
  min-width: 0;
  flex: 1 1 16rem;
}
.dom-name { font-size: 0.86rem; overflow-wrap: anywhere; }
.dom-ip { color: var(--muted); font-size: 0.78rem; }
.rename-inline { display: flex; flex-wrap: wrap; gap: 0.35rem; align-items: center; flex: 1; min-width: 0; }
.rename-inline input { max-width: 18rem; min-height: 1.9rem; padding: 0.28rem 0.55rem; }

.dom-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 0.35rem; }

.dom-check {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.45rem;
  padding-top: 0.45rem;
  border-top: 1px solid var(--line);
  font-size: 0.8rem;
}
.pager {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 0.75rem;
  margin-top: 0.85rem;
  color: var(--muted);
  font-size: 0.82rem;
}

@media (max-width: 980px) {
  .dom-table-head { display: none; }
  .dom-custom-grid,
  .dom-row.is-renaming .dom-custom-grid {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.45rem 0.65rem;
  }
  .dom-cell-name { flex: 1 1 100%; }
  .dom-cell-actions { flex: 1 1 auto; justify-content: flex-end; }
}

@media (max-width: 780px) {
  .toolbar-grid { grid-template-columns: 1fr; }
  .gv-help-row { grid-template-columns: 1fr; }
}

@media (max-width: 560px) {
  .dom-cell-actions { width: 100%; justify-content: space-between; }
}
</style>
