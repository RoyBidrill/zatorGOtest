<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { blockcheck, customStrats } from '../api/endpoints'
import type { BlockcheckState, BlockcheckStatus } from '../api/types'
import Icon from '../components/ui/Icon.vue'
import { busyActive, busyButton, withBusy } from '../stores/busy'
import { confirmDialog } from '../stores/confirm'
import { refreshAll } from '../stores/status'
import { showToast } from '../stores/toast'

const DEFAULT_TARGET =
  'static.rutracker.cc/templates/v1/min/4e695e8ea9cf5a1dcc7aed231b887c51.lib.min.js'

const data = ref<BlockcheckStatus | null>(null)
const loading = ref(false)
const error = ref('')

const target = ref(DEFAULT_TARGET)
const preset = ref<'z4r' | 'standard'>('z4r')
const enableTls12 = ref(true)
const enableTls13 = ref(true)
const enableHttp = ref(false)
const enableHttp3 = ref(false)
const syncedRunningForm = ref(false)

const autoScroll = ref(true)
const logOpen = ref(false)
const logPre = ref<HTMLPreElement | null>(null)

const importBlock = ref<'tpl' | 'p4' | 'p5'>('tpl')
const importReport = ref<string>('')

const running = computed(() => Boolean(data.value?.running))
const installing = computed(() => Boolean(data.value?.installing))
const sweepRunning = computed(() => Boolean(data.value?.sweep_running))
const canUseHttp = computed(() => preset.value === 'standard' || Boolean(data.value?.has_http_list))
const canUseHttp3 = computed(() => preset.value === 'standard' || Boolean(data.value?.has_quic_list))
const anyProtoSelected = computed(
  () => enableTls12.value || enableTls13.value || enableHttp.value || enableHttp3.value,
)
const z4rMissing = computed(() => preset.value === 'z4r' && data.value !== null && !data.value.z4r_ready)
const standardMissing = computed(() => preset.value === 'standard' && data.value !== null && !data.value.standard_ready)
const standardDir = computed(() => {
  const p = data.value?.script_path || '/opt/zapret2/blockcheck2.sh'
  const sep = p.includes('\\') ? '\\' : '/'
  return p.replace(/[\\/][^\\/]+$/, '') + `${sep}blockcheck2.d${sep}standard`
})
const sourceRepoUrl = computed(() => data.value?.source_url || 'https://github.com/bol-van/zapret2')
const rawScriptUrl = computed(() => `${sourceRepoUrl.value.replace('https://github.com/', 'https://raw.githubusercontent.com/')}/master/blockcheck2.sh`)
const mirrorScriptUrl = 'https://git.px.rkn.quest/zapret2/plain/blockcheck2.sh?h=master'
const showInstallBanner = computed(() =>
  data.value !== null && (!data.value.installed || standardMissing.value),
)

const startDisabled = computed(() =>
  busyActive.value ||
  running.value ||
  installing.value ||
  !data.value?.installed ||
  !data.value?.bash_found ||
  sweepRunning.value ||
  z4rMissing.value ||
  standardMissing.value ||
  !target.value.trim() ||
  !anyProtoSelected.value,
)

const stateMeta: Record<BlockcheckState, { label: string; chip: string }> = {
  idle: { label: 'Готов к запуску', chip: '' },
  stopping_zapret: { label: 'Остановка zapret2', chip: 'is-warn' },
  running: { label: 'Выполняется', chip: 'is-info' },
  restoring_zapret: { label: 'Восстановление zapret2', chip: 'is-warn' },
  done: { label: 'Завершён', chip: 'on' },
  cancelled: { label: 'Отменён', chip: 'is-warn' },
  error: { label: 'Ошибка', chip: 'is-bad' },
}

const currentStateMeta = computed(() => {
  const st = data.value?.state ?? 'idle'
  return stateMeta[st] || { label: st, chip: '' }
})

const progressPct = computed(() => {
  const pct = data.value?.percent ?? 0
  return Math.min(100, Math.max(0, Math.round(pct)))
})

const logLines = computed(() => data.value?.log_tail ?? [])
const logText = computed(() => logLines.value.join('\n'))
const summaryText = computed(() => (data.value?.summary || '').trim())

function formatDuration(sec?: number | null): string {
  if (sec == null || !Number.isFinite(sec) || sec < 0) return '-'
  const total = Math.floor(sec)
  const h = Math.floor(total / 3600)
  const m = Math.floor((total % 3600) / 60)
  const s = total % 60
  if (h > 0) return `${h}ч ${String(m).padStart(2, '0')}м`
  if (m > 0) return `${m}м ${String(s).padStart(2, '0')}с`
  return `${s}с`
}

function formatDate(ts?: number): string {
  return ts && ts > 0 ? new Date(ts * 1000).toLocaleString('ru-RU') : '-'
}

watch(preset, (next) => {
  if (next === 'z4r' && data.value) {
    if (!data.value.has_http_list) enableHttp.value = false
    if (!data.value.has_quic_list) enableHttp3.value = false
  }
})

watch(logText, async () => {
  if (!autoScroll.value || !logPre.value) return
  await nextTick()
  if (logPre.value) {
    logPre.value.scrollTop = logPre.value.scrollHeight
  }
})

let mounted = false
let timer: number | undefined
let controller: AbortController | null = null
let wasRunning = false

function stopTimer() {
  window.clearTimeout(timer)
  timer = undefined
}

async function refresh() {
  if (!mounted || document.hidden || loading.value) return
  stopTimer()
  loading.value = true
  const req = new AbortController()
  controller = req
  const timeout = window.setTimeout(() => req.abort(), 12000)
  try {
    const res = await blockcheck.status(req.signal)
    if (!mounted) return
    if (wasRunning && !res.running) {
      if (res.state === 'done') {
        showToast('Blockcheck2 завершён, zapret2 восстановлен')
      } else if (res.state === 'error' && res.error) {
        showToast(res.error, 'error')
      }
      refreshAll().catch(() => undefined)
    }
    wasRunning = res.running
    data.value = res
    error.value = ''

    if (res.running) {
      logOpen.value = true
      if (!syncedRunningForm.value) {
        if (res.target) target.value = res.target
        if (res.preset === 'z4r' || res.preset === 'standard') preset.value = res.preset
        enableHttp.value = res.http
        enableTls12.value = res.tls12
        enableTls13.value = res.tls13
        enableHttp3.value = res.http3
        syncedRunningForm.value = true
      }
    } else {
      syncedRunningForm.value = false
      if (preset.value === 'z4r') {
        if (!res.has_http_list) enableHttp.value = false
        if (!res.has_quic_list) enableHttp3.value = false
      }
    }
  } catch (cause) {
    if (mounted) {
      error.value = req.signal.aborted
        ? 'Превышено время ожидания ответа.'
        : cause instanceof Error ? cause.message : 'Не удалось получить статус Blockcheck2.'
    }
  } finally {
    window.clearTimeout(timeout)
    controller = null
    loading.value = false
    if (mounted && !document.hidden) {
      timer = window.setTimeout(refresh, data.value?.running ? 3000 : 15000)
    }
  }
}

function visibilityChanged() {
  stopTimer()
  if (!document.hidden) void refresh()
}

function resetTarget() {
  target.value = DEFAULT_TARGET
}

async function startBlockcheck() {
  const cleanedTarget = target.value.trim()
  if (!cleanedTarget) {
    showToast('Укажите домен или URL цели', 'error')
    return
  }
  if (!anyProtoSelected.value) {
    showToast('Выберите хотя бы один протокол для проверки', 'error')
    return
  }
  const ok = await confirmDialog({
    title: 'Запустить Blockcheck2?',
    message:
      'Для чистой диагностики служба zapret2 будет временно остановлена (обход блокировок прервётся на время теста) и автоматически запущена обратно после завершения или отмены.',
    confirmText: 'Остановить zapret2 и запустить',
  })
  if (!ok) return

  try {
    await withBusy('bc-start', async () => {
      await blockcheck.start({
        target: cleanedTarget,
        preset: preset.value,
        http: canUseHttp.value ? enableHttp.value : false,
        tls12: enableTls12.value,
        tls13: enableTls13.value,
        http3: canUseHttp3.value ? enableHttp3.value : false,
      })
      showToast('Blockcheck2 запущен')
      wasRunning = true
      logOpen.value = true
      syncedRunningForm.value = true
      await refresh()
      refreshAll().catch(() => undefined)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function cancelBlockcheck() {
  const ok = await confirmDialog({
    title: 'Остановить Blockcheck2?',
    message: 'Процесс диагностики будет остановлен, после чего служба zapret2 восстановится автоматически.',
    danger: true,
    confirmText: 'Остановить',
  })
  if (!ok) return

  try {
    await withBusy('bc-cancel', async () => {
      await blockcheck.cancel()
      showToast('Остановка Blockcheck2...')
      await refresh()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function installBlockcheck() {
  try {
    await withBusy('bc-install', async () => {
      const res = await blockcheck.install()
      const via = res.offline ? 'из локального архива' : `${res.source} (${res.ref})`
      if (res.warning) {
        showToast(`blockcheck2.sh установлен (${via})`, 'info')
        showToast(res.warning, 'warning')
      } else {
        showToast(`Blockcheck2 и пресет standard (${res.standard_files} файлов) установлены: ${via}`)
      }
      await refresh()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function copySummary() {
  const text = summaryText.value
  if (!text) return
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text)
    } else {
      const area = document.createElement('textarea')
      area.value = text
      area.style.position = 'fixed'
      area.style.opacity = '0'
      document.body.appendChild(area)
      area.select()
      const copied = document.execCommand('copy')
      document.body.removeChild(area)
      if (!copied) throw new Error('Буфер обмена недоступен')
    }
    showToast('SUMMARY скопирован в буфер обмена')
  } catch (e) {
    showToast((e as Error).message || 'Не удалось скопировать SUMMARY', 'error')
  }
}

async function downloadSummary() {
  try {
    await withBusy('bc-download', async () => {
      await blockcheck.download()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function importSummary() {
  const text = summaryText.value
  if (!text) return
  try {
    await withBusy('bc-import', async () => {
      const res = await customStrats.import(importBlock.value, text)
      const added = res.added ?? 0
      const dups = res.dups ?? 0
      const skipped = res.skipped ?? 0
      const msg = `Импорт в ${importBlock.value}: добавлено ${added}, дубликатов ${dups}, пропущено ${skipped}`
      importReport.value = msg + (res.notes?.length ? ` (${res.notes.join('; ')})` : '')
      if (added > 0) {
        showToast(msg)
      } else {
        showToast(msg, res.errors?.length ? 'error' : 'info')
      }
      refreshAll().catch(() => undefined)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

onMounted(() => {
  mounted = true
  document.addEventListener('visibilitychange', visibilityChanged)
  void refresh()
})

onUnmounted(() => {
  mounted = false
  stopTimer()
  controller?.abort()
  document.removeEventListener('visibilitychange', visibilityChanged)
})
</script>

<template>
  <section class="page-stack">
    <header class="page-head">
      <div>
        <span class="eyebrow">Диагностика nfqws2</span>
        <h1>Blockcheck2</h1>
        <p>Прямой перебор стратегий из <code>zapret2</code> с живым логом, оценкой времени и импортом результатов в «Свои стратегии».</p>
      </div>
      <div class="actions">
        <button
          v-if="data"
          id="blockcheck-update-scripts-btn"
          type="button"
          class="ghost compact-btn"
          :disabled="busyActive || running || sweepRunning || installing"
          :class="{ 'is-busy': busyButton === 'bc-install' || installing }"
          title="Скачать или обновить blockcheck2.sh и модули blockcheck2.d/standard"
          @click="installBlockcheck"
        >
          <Icon name="download" class="icon-sm" />
          <span>{{ !data.installed ? 'Скачать скрипты' : 'Обновить скрипты' }}</span>
        </button>
        <button
          id="blockcheck-refresh-btn"
          type="button"
          class="ghost compact-btn"
          :disabled="loading || busyActive"
          :aria-busy="loading"
          @click="refresh"
        >
          <Icon name="refresh" class="icon-sm" />
          <span>{{ loading ? 'Обновляем...' : 'Обновить' }}</span>
        </button>
      </div>
    </header>

    <div v-if="error" class="notice-banner is-danger" role="alert">
      <span>Не удалось получить статус Blockcheck2: {{ error }}</span>
    </div>

    <div v-if="data && !data.bash_found" class="notice-banner is-danger" role="alert">
      <span>
        <strong>В системе не найден <code>bash</code></strong> — без него <code>blockcheck2.sh</code> не запустится.
        Установите: <code>opkg install bash</code> (OpenWrt/Entware), <code>apk add bash</code> (Alpine) или <code>apt install bash</code>.
      </span>
    </div>

    <section v-if="showInstallBanner && data" class="panel bc-install-panel" role="region" aria-label="Установка Blockcheck2">
      <div class="notice-banner is-warn bc-install-banner">
        <span>
          <template v-if="!data.installed">
            <strong>Скрипт Blockcheck2 не найден</strong>
            <template v-if="data.script_path"> (<code class="mono">{{ data.script_path }}</code>)</template>.
            Вы можете скачать его автоматически (и модули <code>standard</code>, ~150 КБ) или установить вручную.
          </template>
          <template v-else>
            <strong>Пресет «Полный (standard)» неполный или ещё не загружен</strong>
            (<code class="mono">{{ standardDir }}</code> — требуются модули <code>*.sh</code> и <code>def.inc</code>).
            Быстрый пресет <code>z4r</code> уже готов; нажмите «Докачать пресет standard» для загрузки недостающих файлов.
          </template>
        </span>
        <button
          id="blockcheck-install-btn"
          type="button"
          class="primary compact-btn"
          :disabled="busyActive || running || sweepRunning || installing"
          :class="{ 'is-busy': busyButton === 'bc-install' || installing }"
          @click="installBlockcheck"
        >
          <Icon name="download" class="icon-sm" />
          <span>{{ !data.installed ? 'Скачать Blockcheck2' : 'Докачать пресет standard' }}</span>
        </button>
      </div>

      <details class="bc-manual-fold">
        <summary>Ручная установка (офлайн / без доступа к GitHub)</summary>
        <div class="bc-manual-body">
          <p>
            <strong>Откуда взять:</strong> репозиторий
            <a :href="sourceRepoUrl" target="_blank" rel="noopener noreferrer">{{ sourceRepoUrl }}</a>
            (полный архив <code>zapret2-v*.tar.gz</code>, прямой файл
            <code class="mono">{{ rawScriptUrl }}</code> или зеркало
            <code class="mono">{{ mirrorScriptUrl }}</code>).
          </p>
          <p>
            <strong>Куда положить:</strong> скрипт в <code class="mono">{{ data.script_path }}</code> (с правами
            <code>chmod +x</code>), а каталог модулей для пресета <code>standard</code> — в
            <code class="mono">{{ standardDir }}</code>. Для работы без интернета также можно положить архив
            <code>zapret2-v*.tar.gz</code> в каталог <code>vendor/</code> рядом с <code>zapret2</code> и нажать кнопку выше.
          </p>
          <pre class="error-log bc-manual-cmd">curl -fsSL "{{ rawScriptUrl }}" -o "{{ data.script_path }}" &amp;&amp; chmod +x "{{ data.script_path }}"</pre>
        </div>
      </details>
    </section>

    <div v-if="sweepRunning && !running" class="notice-banner is-warn" role="status">
      <span>Сейчас выполняется SuperSweep — дождитесь завершения или остановите его перед запуском Blockcheck2.</span>
      <router-link class="btn-link ghost compact-link" to="/sweep">Открыть подбор</router-link>
    </div>

    <div class="notice-banner" :class="running ? 'is-info' : 'is-warn'" role="note">
      <span>
        <strong>Внимание:</strong> во время работы Blockcheck2 служба <code>zapret2</code> временно останавливается и автоматически запускается обратно после завершения или отмены.
      </span>
      <button
        v-if="running"
        type="button"
        class="danger compact-btn"
        :disabled="busyActive || data?.state === 'restoring_zapret'"
        :class="{ 'is-busy': busyButton === 'bc-cancel' }"
        @click="cancelBlockcheck"
      >
        <Icon name="stop" class="icon-sm" />
        <span>{{ data?.state === 'restoring_zapret' ? 'Восстановление...' : 'Остановить' }}</span>
      </button>
    </div>

    <div v-if="data?.state === 'error' && data?.error" class="notice-banner is-danger" role="alert">
      <span><strong>Ошибка выполнения:</strong> {{ data.error }}</span>
    </div>

    <section class="panel" aria-labelledby="bc-params-title">
      <div class="panel-h">
        <div>
          <h2 id="bc-params-title">Параметры диагностики</h2>
          <p class="panel-sub">Задайте целевой URL или домен, пресет стратегий и набор тестируемых протоколов.</p>
        </div>
        <div class="seg-group" role="tablist" aria-label="Пресет Blockcheck2">
          <button
            type="button"
            role="tab"
            :aria-selected="preset === 'z4r'"
            :class="{ active: preset === 'z4r' }"
            :disabled="busyActive || running"
            @click="preset = 'z4r'"
          >
            Быстрый (z4r)
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="preset === 'standard'"
            :class="{ active: preset === 'standard' }"
            :disabled="busyActive || running"
            @click="preset = 'standard'"
          >
            Полный (standard)
          </button>
        </div>
      </div>

      <div class="grid-2 bc-form">
        <div class="field field-full">
          <span>Цель проверки (домен или URL без схемы)</span>
          <div class="bc-target-row">
            <input
              v-model="target"
              type="text"
              class="mono"
              :disabled="busyActive || running"
              :placeholder="DEFAULT_TARGET"
            >
            <button
              type="button"
              class="ghost compact-btn"
              :disabled="busyActive || running || target === DEFAULT_TARGET"
              @click="resetTarget"
            >
              По умолчанию
            </button>
          </div>
          <p class="bc-hint">
            <template v-if="preset === 'z4r'">
              Пресет <code>z4r</code> использует кураторский набор стратегий (быстрее полного перебора).
            </template>
            <template v-else>
              Режим <code>standard</code> перебирает всю матрицу <code>blockcheck2</code> и может занять 30–90+ минут.
            </template>
          </p>
        </div>

        <label class="toggle-row">
          <span>TLS 1.2 (HTTPS)</span>
          <input v-model="enableTls12" type="checkbox" :disabled="busyActive || running">
        </label>
        <label class="toggle-row">
          <span>TLS 1.3 (HTTPS)</span>
          <input v-model="enableTls13" type="checkbox" :disabled="busyActive || running">
        </label>
        <label class="toggle-row" :class="{ 'is-disabled': !canUseHttp }">
          <span>
            HTTP (порт 80)
            <small v-if="!canUseHttp" class="bc-inline-note">(нет списка для z4r)</small>
          </span>
          <input
            v-model="enableHttp"
            type="checkbox"
            :disabled="busyActive || running || !canUseHttp"
          >
        </label>
        <label class="toggle-row" :class="{ 'is-disabled': !canUseHttp3 }">
          <span>
            HTTP/3 (QUIC)
            <small v-if="!canUseHttp3" class="bc-inline-note">(нет списка для z4r)</small>
          </span>
          <input
            v-model="enableHttp3"
            type="checkbox"
            :disabled="busyActive || running || !canUseHttp3"
          >
        </label>
      </div>

      <p v-if="z4rMissing" class="notice-banner is-warn bc-warn" role="alert">
        <span>Файлы пресета <code>z4r</code> не найдены. Переключите пресет на <strong>Полный (standard)</strong>.</span>
      </p>

      <div class="bc-compare-grid" aria-label="Сравнение пресетов Blockcheck2">
        <article class="bc-compare-card" :class="{ 'is-active': preset === 'z4r' }">
          <strong>Быстрый (<code>z4r</code>) — рекомендуемый</strong>
          <ul>
            <li>Кураторский список проверенных стратегий (<code class="mono">blockcheck2.d/z4r</code>).</li>
            <li>Длительность обычно <strong>2–10 мин</strong>, минимальная нагрузка на CPU и <code>/tmp</code>.</li>
            <li>По умолчанию проверяет <code>TLS 1.2</code> / <code>TLS 1.3</code> (для HTTP/HTTP3 нужны доп. списки).</li>
          </ul>
        </article>
        <article class="bc-compare-card" :class="{ 'is-active': preset === 'standard' }">
          <strong>Полный (<code>standard</code>)</strong>
          <ul>
            <li>Вся стандартная матрица атак и фейков (<code class="mono">blockcheck2.d/standard/*.sh</code>).</li>
            <li>Длительность <strong>30–90+ мин</strong>; лог ограничен <code>4 МБ</code> для защиты ОЗУ роутера.</li>
            <li>Полная проверка любых выбранных протоколов (<code>TLS 1.2/1.3</code>, <code>HTTP</code>, <code>HTTP/3</code>), если <code>z4r</code> не помог.</li>
          </ul>
        </article>
      </div>

      <div class="actions bc-actions">
        <button
          id="blockcheck-start-btn"
          type="button"
          class="primary"
          :disabled="startDisabled"
          :class="{ 'is-busy': busyButton === 'bc-start' }"
          @click="startBlockcheck"
        >
          <Icon name="play" class="icon-sm" />
          <span>Запустить Blockcheck2</span>
        </button>
        <button
          v-if="running"
          type="button"
          class="danger"
          :disabled="busyActive || data?.state === 'restoring_zapret'"
          :class="{ 'is-busy': busyButton === 'bc-cancel' }"
          @click="cancelBlockcheck"
        >
          <Icon name="stop" class="icon-sm" />
          <span>{{ data?.state === 'restoring_zapret' ? 'Восстановление...' : 'Отменить' }}</span>
        </button>
      </div>
    </section>

    <section class="panel" aria-label="Статус и прогресс Blockcheck2">
      <div class="panel-h">
        <div>
          <h2>Состояние выполнения</h2>
          <p v-if="data" class="panel-sub mono">
            Старт: {{ formatDate(data.started_at) }} · Прошло: {{ formatDuration(data.elapsed_sec) }}
            <template v-if="running && data.eta_sec != null"> · Осталось ~{{ formatDuration(data.eta_sec) }}</template>
          </p>
        </div>
        <div class="actions">
          <span class="chip" :class="currentStateMeta.chip">{{ currentStateMeta.label }}</span>
          <span v-if="data?.preset && (running || data.started_at)" class="chip mono">{{ data.preset }}</span>
          <span v-if="data?.target && (running || data.started_at)" class="chip mono bc-target-chip" :title="data.target">
            {{ data.target }}
          </span>
        </div>
      </div>

      <div v-if="!data && !error" class="skeleton-list" aria-label="Загружаем статус Blockcheck2">
        <div v-for="i in 2" :key="i" class="skeleton-row" />
      </div>

      <div v-else-if="data" class="bc-progress-wrap">
        <div class="bc-progress-head">
          <span>Прогресс перебора</span>
          <span class="mono">
            <template v-if="data.progress_total > 0">
              {{ data.progress_done }} / {{ data.progress_total }} ({{ progressPct }}%)
            </template>
            <template v-else>{{ progressPct }}%</template>
          </span>
        </div>
        <div
          class="progress-track"
          role="progressbar"
          aria-label="Прогресс Blockcheck2"
          :aria-valuenow="progressPct"
          aria-valuemin="0"
          aria-valuemax="100"
        >
          <div
            class="progress-fill"
            :class="{
              'is-ok': data.state === 'done',
              'is-warn': data.state === 'stopping_zapret' || data.state === 'restoring_zapret' || data.state === 'cancelled',
              'is-danger': data.state === 'error',
            }"
            :style="{ width: `${progressPct}%` }"
          />
        </div>
      </div>

      <details v-if="data" :open="logOpen" class="bc-log-fold" @toggle="logOpen = ($event.target as HTMLDetailsElement).open">
        <summary class="bc-log-summary">
          <span>Журнал выполнения (последние {{ logLines.length }} строк)</span>
          <label class="bc-autoscroll" @click.stop>
            <input v-model="autoScroll" type="checkbox">
            <span>Автопрокрутка</span>
          </label>
        </summary>
        <div v-if="logLines.length" class="bc-log-wrap">
          <pre ref="logPre" class="error-log bc-log">{{ logText }}</pre>
        </div>
        <p v-else class="panel-d bc-empty-log">Лог пока пуст — строки появятся после запуска Blockcheck2.</p>
      </details>
    </section>

    <section v-if="summaryText" class="panel" aria-labelledby="bc-summary-title">
      <div class="panel-h">
        <div>
          <h2 id="bc-summary-title">Итоговый отчёт (* SUMMARY)</h2>
          <p class="panel-sub mono">
            Файл: {{ data?.summary_path }} · Обновлён: {{ formatDate(data?.summary_mtime) }}
          </p>
        </div>
        <div class="actions">
          <button type="button" class="ghost compact-btn" @click="copySummary">
            <Icon name="copy" class="icon-sm" />
            <span>Копировать</span>
          </button>
          <button
            type="button"
            class="ghost compact-btn"
            :disabled="busyActive"
            :class="{ 'is-busy': busyButton === 'bc-download' }"
            @click="downloadSummary"
          >
            <Icon name="download" class="icon-sm" />
            <span>Скачать .txt</span>
          </button>
        </div>
      </div>

      <pre class="error-log bc-summary">{{ summaryText }}</pre>

      <div class="bc-import-bar">
        <label class="field bc-import-select">
          <span>Куда импортировать стратегии nfqws2</span>
          <select v-model="importBlock" :disabled="busyActive">
            <option value="tpl">Общий шаблон tpl (профили 1–3: YouTube, Googlevideo, РКН)</option>
            <option value="p4">Профиль 4 (Discord)</option>
            <option value="p5">Профиль 5 (QUIC / HTTP3)</option>
          </select>
        </label>
        <div class="actions bc-import-actions">
          <button
            id="blockcheck-import-btn"
            type="button"
            class="primary"
            :disabled="busyActive"
            :class="{ 'is-busy': busyButton === 'bc-import' }"
            @click="importSummary"
          >
            <Icon name="upload" class="icon-sm" />
            <span>Импортировать в «Свои стратегии»</span>
          </button>
          <router-link class="btn-link ghost compact-link" to="/custom-strats">
            <span>Открыть «Свои стратегии»</span>
          </router-link>
        </div>
      </div>

      <p v-if="importReport" class="notice-banner is-info bc-import-note" role="status">
        <span>{{ importReport }}</span>
      </p>
    </section>
  </section>
</template>

<style scoped>
.bc-form { margin-top: 0.25rem; }
.bc-target-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  align-items: center;
}
.bc-target-row input {
  flex: 1;
  min-width: min(100%, 260px);
}
.bc-hint {
  margin: 0.35rem 0 0;
  font-size: 0.78rem;
  color: var(--muted);
}
.bc-inline-note {
  color: var(--muted);
  font-weight: 400;
  margin-left: 0.25rem;
}
.toggle-row.is-disabled {
  opacity: 0.65;
  cursor: not-allowed;
}
.bc-warn { margin-top: 0.75rem; }
.bc-actions { margin-top: 0.9rem; }

.bc-target-chip {
  max-width: 240px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.bc-progress-wrap {
  display: grid;
  gap: 0.45rem;
}
.bc-progress-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
  font-size: 0.84rem;
}

.bc-log-fold {
  margin-top: 0.95rem;
  border-top: 1px solid var(--line);
  padding-top: 0.75rem;
}
.bc-log-summary {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
  cursor: pointer;
  font-size: 0.86rem;
  font-weight: 600;
  color: var(--ink-2);
}
.bc-autoscroll {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.8rem;
  font-weight: 500;
  color: var(--muted);
  cursor: pointer;
}
.bc-log-wrap { margin-top: 0.65rem; }
.bc-log {
  max-height: 22rem;
  overflow: auto;
  margin: 0;
  white-space: pre-wrap;
  word-break: break-word;
}
.bc-empty-log { margin: 0.6rem 0 0; }

.bc-summary {
  max-height: 22rem;
  overflow: auto;
  margin: 0;
  white-space: pre-wrap;
  word-break: break-word;
}
.bc-import-bar {
  display: grid;
  gap: 0.75rem;
  margin-top: 0.9rem;
  padding-top: 0.9rem;
  border-top: 1px solid var(--line);
}
.bc-import-select { max-width: 540px; }
.bc-import-actions { align-items: center; }
.bc-import-note { margin-top: 0.75rem; }

.bc-install-panel {
  display: grid;
  gap: 0.7rem;
}
.bc-install-banner { margin: 0; }
.bc-manual-fold summary {
  cursor: pointer;
  font-size: 0.84rem;
  font-weight: 600;
  color: var(--ink-2);
}
.bc-manual-body {
  display: grid;
  gap: 0.45rem;
  margin-top: 0.55rem;
  font-size: 0.82rem;
  color: var(--ink-2);
}
.bc-manual-body p { margin: 0; line-height: 1.45; }
.bc-manual-cmd {
  margin: 0.25rem 0 0;
  white-space: pre-wrap;
  word-break: break-all;
}

.bc-compare-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 260px), 1fr));
  gap: 0.65rem;
  margin-top: 0.85rem;
}
.bc-compare-card {
  padding: 0.7rem 0.85rem;
  border: 1px solid var(--line);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  font-size: 0.8rem;
  line-height: 1.45;
  color: var(--ink-2);
}
.bc-compare-card.is-active {
  border-color: var(--accent);
  background: var(--surface);
}
.bc-compare-card strong {
  display: block;
  margin-bottom: 0.35rem;
  color: var(--ink);
  font-size: 0.83rem;
}
.bc-compare-card ul {
  margin: 0;
  padding-left: 1.1rem;
  display: grid;
  gap: 0.2rem;
}
</style>
