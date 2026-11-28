import { computed, ref } from 'vue'
import { applySetting, fetchMetrics } from '../api/endpoints'
import type { MetricsDPIDomainEvent, MetricsEffectiveMode, MetricsMode, MetricsSettings, MetricsSnapshot } from '../api/types'
import { metricsSettings, refreshMetricsSettings } from './settings'

export const metricsSnapshot = ref<MetricsSnapshot | null>(null)
export const metricsLoading = ref(false)
export const metricsError = ref('')
export const selectedIface = ref('')
export const domainsPaused = ref(false)
export const pausedDomains = ref<MetricsDPIDomainEvent[]>([])

export const effectiveMetricsMode = computed<MetricsEffectiveMode>(() => {
  if (metricsSettings.value?.effective_mode) return metricsSettings.value.effective_mode
  if (metricsSnapshot.value?.effective_mode) return metricsSnapshot.value.effective_mode
  return 'off'
})

export const metricsIntervalSec = computed<number>(() => {
  const sec = metricsSettings.value?.interval_sec || metricsSnapshot.value?.interval_sec || 2
  return Math.max(1, Math.min(60, sec))
})

export const displayedDomains = computed<MetricsDPIDomainEvent[]>(() => {
  if (domainsPaused.value) return pausedDomains.value
  return metricsSnapshot.value?.dpi?.domains || []
})

export function formatBytes(bytes?: number | null): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return '—'
  if (bytes < 1024) return `${Math.round(bytes)} Б`
  const kib = bytes / 1024
  if (kib < 1024) return `${kib >= 100 ? kib.toFixed(0) : kib.toFixed(1)} КиБ`
  const mib = kib / 1024
  if (mib < 1024) return `${mib >= 100 ? mib.toFixed(0) : mib.toFixed(1)} МиБ`
  const gib = mib / 1024
  return `${gib.toFixed(2)} ГиБ`
}

export function formatRate(bps?: number | null): string {
  if (bps === null || bps === undefined || !Number.isFinite(bps) || bps < 0) return '—'
  if (bps < 1024) return `${Math.round(bps)} Б/с`
  const kb = bps / 1024
  if (kb < 1024) return `${kb >= 100 ? kb.toFixed(0) : kb.toFixed(1)} КБ/с`
  const mb = kb / 1024
  if (mb < 1024) return `${mb >= 100 ? mb.toFixed(0) : mb.toFixed(1)} МБ/с`
  const gb = mb / 1024
  return `${gb.toFixed(2)} ГБ/с`
}

export function formatCount(n?: number | null): string {
  if (n === null || n === undefined || !Number.isFinite(n) || n < 0) return '—'
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(2)}B`
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`
  if (n >= 10_000) return `${(n / 1_000).toFixed(1)}k`
  return Math.round(n).toLocaleString('ru-RU')
}

export function formatUptime(sec?: number | null): string {
  if (sec === null || sec === undefined || !Number.isFinite(sec) || sec <= 0) return '—'
  const total = Math.floor(sec)
  const d = Math.floor(total / 86400)
  const h = Math.floor((total % 86400) / 3600)
  const m = Math.floor((total % 3600) / 60)
  const s = total % 60
  if (d > 0) return `${d}д ${h}ч`
  if (h > 0) return `${h}ч ${m}м`
  if (m > 0) return `${m}м ${s}с`
  return `${s}с`
}

export function formatRelativeTime(unixSec?: number | null, refSec?: number | null): string {
  if (!unixSec || !Number.isFinite(unixSec) || unixSec <= 0) return '—'
  const base = refSec && Number.isFinite(refSec) && refSec > 0 ? refSec : Math.floor(Date.now() / 1000)
  const diff = Math.max(0, Math.floor(base - unixSec))
  if (diff < 3) return 'сейчас'
  if (diff < 60) return `${diff} с назад`
  if (diff < 3600) return `${Math.floor(diff / 60)} м назад`
  return new Date(unixSec * 1000).toLocaleTimeString('ru-RU', { hour12: false })
}

let pollSubscribers = 0
let pollTimer: number | undefined
let pollAbort: AbortController | null = null
let inFlight = false
let visHooked = false

function clearTimer() {
  if (pollTimer !== undefined) {
    window.clearTimeout(pollTimer)
    pollTimer = undefined
  }
}

function abortInFlight() {
  if (pollAbort) {
    pollAbort.abort()
    pollAbort = null
  }
}

function scheduleNextPoll() {
  clearTimer()
  if (pollSubscribers <= 0 || document.hidden || effectiveMetricsMode.value === 'off') return
  pollTimer = window.setTimeout(() => {
    void pollMetricsNow()
  }, metricsIntervalSec.value * 1000)
}

function onVisibilityChange() {
  if (document.hidden) {
    clearTimer()
    abortInFlight()
    return
  }
  if (pollSubscribers > 0 && effectiveMetricsMode.value !== 'off') {
    void pollMetricsNow()
  }
}

export async function pollMetricsNow(): Promise<void> {
  clearTimer()
  if (effectiveMetricsMode.value === 'off') {
    if (!metricsSettings.value) {
      try {
        await refreshMetricsSettings()
      } catch {
        // оставляем безопасное значение до следующей загрузки
      }
    }
    if (effectiveMetricsMode.value === 'off') {
      metricsSnapshot.value = null
      return
    }
  }

  abortInFlight()
  const ctrl = new AbortController()
  pollAbort = ctrl
  inFlight = true
  metricsLoading.value = metricsSnapshot.value === null

  try {
    const snap = await fetchMetrics({
      iface: selectedIface.value || undefined,
      lease: true,
      signal: ctrl.signal,
    })
    if (ctrl.signal.aborted) return
    metricsSnapshot.value = snap
    metricsError.value = ''
    if (!selectedIface.value && snap.network?.selected) {
      selectedIface.value = snap.network.selected
    }
  } catch (err) {
    if ((err as Error)?.name === 'AbortError') return
    metricsError.value = (err as Error)?.message || 'Ошибка чтения метрик'
  } finally {
    if (pollAbort === ctrl) {
      pollAbort = null
    }
    inFlight = false
    metricsLoading.value = false
    scheduleNextPoll()
  }
}

export function startMetricsPolling() {
  pollSubscribers += 1
  if (!visHooked && typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', onVisibilityChange)
    visHooked = true
  }
  if (pollSubscribers === 1 && !document.hidden) {
    void pollMetricsNow()
  }
}

export function stopMetricsPolling() {
  pollSubscribers = Math.max(0, pollSubscribers - 1)
  if (pollSubscribers === 0) {
    clearTimer()
    abortInFlight()
    if (visHooked && typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', onVisibilityChange)
      visHooked = false
    }
  }
}

export function setSelectedIface(iface: string) {
  selectedIface.value = iface
  if (effectiveMetricsMode.value !== 'off') {
    void pollMetricsNow()
  }
}

export function toggleDomainsPause() {
  if (domainsPaused.value) {
    domainsPaused.value = false
    pausedDomains.value = []
  } else {
    pausedDomains.value = [...(metricsSnapshot.value?.dpi?.domains || [])]
    domainsPaused.value = true
  }
}

export async function saveMetricsSettings(opts: {
  mode?: MetricsMode
  interval_sec?: number
  bg_history?: boolean
}): Promise<MetricsSettings> {
  const res = await applySetting.metrics(opts)
  const next: MetricsSettings = res.settings || {
    mode: res.mode,
    effective_mode: res.effective_mode,
    default_mode: res.default_mode,
    interval_sec: res.interval_sec,
    default_interval_sec: res.default_interval_sec,
    bg_history: res.bg_history,
    lua_ready: res.lua_ready,
    restart_required: res.restart_required,
    auth_required: res.auth_required,
  }
  metricsSettings.value = next

  if (next.effective_mode === 'off') {
    clearTimer()
    abortInFlight()
    metricsSnapshot.value = null
    domainsPaused.value = false
    pausedDomains.value = []
  } else if (pollSubscribers > 0 && !document.hidden) {
    void pollMetricsNow()
  } else if (!inFlight) {
    scheduleNextPoll()
  }
  return next
}

export function switchMetricsMode(mode: MetricsMode) {
  return saveMetricsSettings({ mode })
}
