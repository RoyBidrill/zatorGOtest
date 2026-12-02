<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, formBody } from '../api/client'
import {
  applySetting, backups as backupsApi, fetchClientScopes, fetchRecommendations, updateClientScope,
} from '../api/endpoints'
import { busyActive, busyButton, withBusy } from '../stores/busy'
import { confirmDialog } from '../stores/confirm'
import {
  fallbackSettings, ifacesSettings, metricsSettings, modeSettings, ports, provider, settingsLoaded, telemetrySettings,
  tlsBlobSettings, udpGamesSettings, wgBlobSettings, wgStateSettings, wssizeRampSettings,
  refreshFallbackSettings, refreshIfacesSettings, refreshMetricsSettings, refreshModeSetting, refreshPorts, refreshProvider,
  refreshUdpGamesSettings, refreshWgBlobSettings, refreshWgStateSettings,
  refreshWssizeRampSettings,
} from '../stores/settings'
import type { ClientScopeMapping, MetricsMode, Recommendations, WssizeRampSettings } from '../api/types'
import { backups } from '../stores/backups'
import { effectiveMetricsMode, saveMetricsSettings } from '../stores/metrics'
import { fetchAndApplyState } from '../stores/state'
import { authRequired, refreshAll, scopes, status } from '../stores/status'
import { announceRestart, restartSuffix, showToast } from '../stores/toast'
import { applyUpdate, refreshUpdateCheck, updateCheckError, updateCheckResult, updateCheckState, updateMode } from '../stores/updates'
import Icon from '../components/ui/Icon.vue'
import ZapretVersionManager from '../components/ui/ZapretVersionManager.vue'
import { loadZapretReleases, zapretReleasesState } from '../stores/zapretReleases'

const route = useRoute()
const router = useRouter()

const sections = [
  { id: 'sec-updates', label: 'Обновления', group: 'Система' },
  { id: 'sec-provider', label: 'Провайдер', group: 'Система' },
  { id: 'sec-metrics', label: 'Мониторинг', group: 'Система' },
  { id: 'sec-telemetry', label: 'Телеметрия', group: 'Система' },
  { id: 'sec-backups', label: 'Бэкапы', group: 'Система' },
  { id: 'sec-modes', label: 'Режимы', group: 'Обход' },
  { id: 'sec-tls', label: 'TLS', group: 'Обход' },
  { id: 'sec-wg', label: 'WireGuard', group: 'Обход' },
  { id: 'sec-wssize', label: 'WSSIZE', group: 'Обход' },
  { id: 'sec-firewall', label: 'Firewall', group: 'Сеть' },
  { id: 'sec-ifaces', label: 'Интерфейсы', group: 'Сеть' },
  { id: 'sec-ports', label: 'Порты', group: 'Сеть' },
  { id: 'sec-scopes', label: 'Scopes', group: 'Сеть' },
  { id: 'sec-zapret', label: 'Версия zapret2', group: 'Сервис' },
  { id: 'sec-config', label: 'Конфиг', group: 'Сервис' },
  { id: 'sec-errors', label: 'Ошибки', group: 'Сервис' },
]

const settingGroups = [
  { id: 'grp-bypass', key: 'bypass', title: 'Обход DPI', first: 'sec-modes' },
  { id: 'grp-net', key: 'network', title: 'Сеть', first: 'sec-firewall' },
  { id: 'grp-system', key: 'system', title: 'Система', first: 'sec-updates' },
  { id: 'grp-svc', key: 'diagnostics', title: 'Диагностика', first: 'sec-zapret' },
]

const modes = [
  { key: 'auto_mode', post: 'auto_mode_state', title: 'Авторотация TCP/HTTP', desc: 'Автоматический подбор рабочей стратегии', field: 'enabled' as const },
  { key: 'hostlist', post: 'hostlist_state', title: 'Autohostlist', desc: 'Автоматическое пополнение списка доменов', field: 'auto' as const },
  { key: 'fallback', post: 'fallback_state', title: 'Безразборный режим', desc: 'Применять обход ко всему трафику', field: 'enabled' as const, fromFallback: true },
  { key: 'udp-games', post: 'udp_games_state', title: 'UDP Games 1026-65531', desc: 'Обход игровых UDP-портов', field: 'enabled' as const, fromUdp: true },
  { key: 'dns_desync', post: 'dns_desync_state', title: 'Антиспуф DNS (весь UDP/53)', desc: 'Защита DNS-запросов по UDP/53', field: 'enabled' as const },
  { key: 'rst_guard', post: 'rst_guard_state', title: 'RST guard', desc: 'Фильтрация поддельных TCP RST', field: 'enabled' as const },
  { key: 'reasm', post: 'reasm_state', title: 'reasm-disable', desc: 'Отключение дефрагментации в nfqws2', field: 'enabled' as const },
]
const activeModesCount = computed(() => modes.filter((m) => !!modeOn(m)).length)

const autoProfileOptions = [
  { id: 1, label: 'P1 · YouTube' },
  { id: 2, label: 'P2 · Googlevideo' },
  { id: 3, label: 'P3 · RKN / Custom' },
  { id: 4, label: 'P4 · Discord TCP' },
  { id: 9, label: 'P9 · HTTP 80' },
]
const defaultAutoProfiles = [3, 4, 9]
function normalizeAutoProfiles(list: number[] | undefined): number[] {
  const allowed = new Set(autoProfileOptions.map((o) => o.id))
  return [...new Set((list || []).map(Number).filter((n) => allowed.has(n)))].sort((a, b) => a - b)
}
const savedAutoProfiles = computed(() => {
  const p = modeSettings.auto_mode?.profiles
  const norm = normalizeAutoProfiles(p)
  return norm.length > 0 ? norm : defaultAutoProfiles
})
const selectedAutoProfiles = ref<number[]>([...defaultAutoProfiles])
watch(savedAutoProfiles, (next) => {
  selectedAutoProfiles.value = [...next]
}, { immediate: true })
const autoProfilesEmpty = computed(() => selectedAutoProfiles.value.length === 0)
const autoProfilesDirty = computed(() =>
  selectedAutoProfiles.value.join(',') !== savedAutoProfiles.value.join(','),
)
const autoDirectCheck = computed(() => modeSettings.auto_mode?.direct_check !== false)
function toggleAutoProfile(id: number) {
  const cur = new Set(selectedAutoProfiles.value)
  if (cur.has(id)) cur.delete(id)
  else cur.add(id)
  selectedAutoProfiles.value = normalizeAutoProfiles([...cur])
}
async function saveAutoProfiles() {
  if (autoProfilesEmpty.value) {
    showToast('Выберите хотя бы один профиль авторотации', 'error')
    return
  }
  try {
    await withBusy('auto-profiles', async () => {
      if (modeSettings.auto_mode?.enabled) announceRestart()
      const res = await applySetting.auto_mode_profiles(selectedAutoProfiles.value)
      showToast(`Профили авторотации: ${selectedAutoProfiles.value.map((n) => `P${n}`).join(', ')}.${restartSuffix(res)}`)
      await refreshModeSetting('auto_mode')
      await refreshAll()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}
async function toggleAutoDirectCheck(enabled: boolean) {
  try {
    await withBusy('auto-direct', async () => {
      if (modeSettings.auto_mode?.enabled) announceRestart()
      const res = await applySetting.auto_mode_direct(enabled)
      showToast(`Проверка прямого доступа: ${enabled ? 'включена' : 'выключена'}.${restartSuffix(res)}`)
      await refreshModeSetting('auto_mode')
      await refreshAll()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

const fw = ref(status.value?.fwtype || 'iptables')
const offload = ref(status.value?.flowoffload || 'donttouch')
watch(status, (s) => {
  if (s?.fwtype) fw.value = s.fwtype
  if (s?.flowoffload) offload.value = s.flowoffload
}, { immediate: true })

const fwDirty = computed(() => Boolean(status.value?.fwtype && fw.value !== status.value.fwtype))
const offloadDirty = computed(() => Boolean(status.value?.flowoffload && offload.value !== status.value.flowoffload))

const ifaceWan = ref('')
const ifaceWan6 = ref('')
const ifaceLan = ref('')
const bindfixMode = ref<'auto' | '1' | '0'>('auto')

function normTokens(v: string): string {
  return v.trim().split(/\s+/).filter(Boolean).join(' ')
}

watch(ifacesSettings, (i) => {
  if (!i) return
  ifaceWan.value = i.wan || i.suggested?.wan || ''
  ifaceWan6.value = i.wan6 || ''
  ifaceLan.value = i.lan || i.suggested?.lan || ''
  const m = i.bindfix?.mode
  bindfixMode.value = m === '0' || m === '1' ? m : 'auto'
}, { immediate: true })

const wanTokens = computed(() =>
  ifaceWan.value.trim().split(/\s+/).filter(Boolean),
)

function toggleWanToken(name: string) {
  const tokens = [...wanTokens.value]
  const idx = tokens.indexOf(name)
  if (idx >= 0) {
    tokens.splice(idx, 1)
  } else {
    tokens.push(name)
  }
  ifaceWan.value = tokens.join(' ')
}

function clearWan6() {
  ifaceWan6.value = ''
}

const ifacesDirty = computed(() => {
  const cur = ifacesSettings.value
  if (!cur) return false
  return normTokens(ifaceWan.value) !== normTokens(cur.wan || '') ||
    ifaceLan.value.trim() !== (cur.lan || '').trim() ||
    normTokens(ifaceWan6.value) !== normTokens(cur.wan6 || '')
})

const bindfixDirty = computed(() => {
  const cur = ifacesSettings.value?.bindfix
  if (!cur) return false
  const saved = cur.mode === '0' || cur.mode === '1' ? cur.mode : 'auto'
  return bindfixMode.value !== saved
})

const wanChipOptions = computed(() => {
  const list = ifacesSettings.value?.available || []
  const selected = new Set(wanTokens.value)
  const rank = (k?: string) => (k === 'wan_candidate' ? 0 : k === 'other' ? 1 : 2)
  const hasNonLan = list.some((x) => x.kind !== 'lan_candidate')

  const ordered = [...list]
    .filter((x) => x.kind !== 'lan_candidate' || selected.has(x.name) || !hasNonLan)
    .sort((a, b) => rank(a.kind) - rank(b.kind) || a.name.localeCompare(b.name))

  const seen = new Set(ordered.map((x) => x.name))
  for (const extra of [...wanTokens.value, ...(ifacesSettings.value?.suggested?.wan_list || [])]) {
    if (extra && !seen.has(extra)) {
      seen.add(extra)
      ordered.push({ name: extra, kind: 'other', up: true })
    }
  }
  return ordered
})

const lanSelectOptions = computed(() => {
  const list = ifacesSettings.value?.available || []
  const lanFirst = list.filter((x) => x.kind === 'lan_candidate').map((x) => x.name)
  const rest = list.filter((x) => x.kind !== 'lan_candidate').map((x) => x.name)
  const names: string[] = []
  for (const cand of [...lanFirst, ...rest, ifaceLan.value.trim(), ifacesSettings.value?.suggested?.lan?.trim() || '']) {
    if (cand && !names.includes(cand)) names.push(cand)
  }
  return names
})

const wgOn = ref(false)
const wgBlob = ref('')
const wgRepeats = ref(2)
watch(wgStateSettings, (w) => { if (w) wgOn.value = !!w.enabled }, { immediate: true })
watch(wgBlobSettings, (w) => {
  if (!w) return
  wgBlob.value = w.current_blob || ''
  wgRepeats.value = Number(w.current_repeats || 2)
}, { immediate: true })
const wgDirty = computed(() => {
  if (!wgStateSettings.value && !wgBlobSettings.value) return false
  return wgOn.value !== !!wgStateSettings.value?.enabled ||
    wgBlob.value !== (wgBlobSettings.value?.current_blob || '') ||
    Number(wgRepeats.value) !== Number(wgBlobSettings.value?.current_repeats || 2)
})

const portProto = ref<'tcp' | 'udp'>('tcp')
const portValue = ref('')
const providerName = ref('')
const providerCity = ref('')
const recommendations = ref<Recommendations | null>(null)
const recommendationsBusy = ref(false)
const providerKnown = computed(() => {
  const name = String(provider.value?.provider || '').trim()
  return !!name && name !== 'Не определён' && name !== 'Unknown'
})
const providerDraftSaved = computed(() => {
  const parts = String(provider.value?.provider || '').split(' - ')
  return providerName.value.trim() === (parts[0] || '') && providerCity.value.trim() === parts.slice(1).join(' - ')
})
const providerDirty = computed(() => !providerDraftSaved.value)
const recommendationProfiles = computed(() => Object.entries(recommendations.value?.profiles || {}))
watch(provider, (p) => {
  const raw = String(p?.provider || '')
  if (raw === 'Не определён') {
    providerName.value = ''
    providerCity.value = ''
    return
  }
  const parts = raw.split(' - ')
  providerName.value = parts[0] || ''
  providerCity.value = parts.slice(1).join(' - ')
}, { immediate: true })

const scopeForm = reactive({ enable: false, mask: '0xff00', shift: '8', max: '255' })
const clientMappings = ref<ClientScopeMapping[]>([])
const clientIP = ref('')
const clientScopeID = ref('1')
watch(scopes, (s) => {
  if (!s) return
  scopeForm.enable = !!s.enabled
  if (s.mask != null && String(s.mask) !== '') scopeForm.mask = String(s.mask)
  if (s.shift != null) scopeForm.shift = String(s.shift)
  if (s.max_scope != null) scopeForm.max = String(s.max_scope)
}, { immediate: true })
const scopeDirty = computed(() => {
  const s = scopes.value
  if (!s) return false
  return scopeForm.enable !== !!s.enabled ||
    String(scopeForm.mask).trim() !== String(s.mask ?? '0xff00').trim() ||
    String(scopeForm.shift).trim() !== String(s.shift ?? '8').trim() ||
    String(scopeForm.max).trim() !== String(s.max_scope ?? '255').trim()
})

const configText = ref('')
const configSavedText = ref('')
const configPath = ref('')
const configLoaded = ref(false)
const configDirty = computed(() => configLoaded.value && configText.value !== configSavedText.value)
const configLinesCount = computed(() => (configText.value ? configText.value.split('\n').length : 0))
function resetConfigDraft() { configText.value = configSavedText.value }

const errors = ref({ available: false, content: '', path: '', lines: 0, suppressed_conntrack: 0 })
const wssizeOn = ref(false)
const wssizeMode = ref<WssizeRampSettings['mode']>('full')
const wssizeScale = ref(1)
watch(wssizeRampSettings, (w) => {
  if (!w) return
  wssizeOn.value = w.enabled
  wssizeMode.value = w.mode
  wssizeScale.value = w.scale
}, { immediate: true })
const wssizeDirty = computed(() => {
  const w = wssizeRampSettings.value
  if (!w) return false
  return wssizeOn.value !== !!w.enabled ||
    wssizeMode.value !== w.mode ||
    Number(wssizeScale.value) !== Number(w.scale)
})

function formatBytes(bytes?: number): string {
  const n = Number(bytes || 0)
  if (n <= 0) return '0 Б'
  if (n < 1024) return `${n} Б`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} КБ`
  return `${(n / (1024 * 1024)).toFixed(1)} МБ`
}

const updateStatusMeta = computed(() => {
  if (updateCheckState.value === 'checking') return { chipClass: 'is-info', label: 'проверка...' }
  if (updateCheckState.value === 'error') return { chipClass: 'is-bad', label: 'ошибка' }
  if (updateCheckState.value === 'success') {
    return updateCheckResult.value?.update_available
      ? { chipClass: 'is-ok', label: 'есть обновление' }
      : { chipClass: '', label: 'актуально' }
  }
  return { chipClass: '', label: 'не проверено' }
})

function tabAlert(groupKey: string): string {
  if (groupKey === 'network' && ifacesSettings.value?.needs_autodetect) return '!'
  if (groupKey === 'system' && updateCheckResult.value?.update_available) return '↑'
  return ''
}

const portList = computed(() => {
  const info = ports.value?.[portProto.value]
  return info?.user || []
})

async function refresh() {
  try {
    await withBusy('refresh-settings', fetchAndApplyState)
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

function modeOn(m: typeof modes[number]) {
  if (m.fromFallback) return fallbackSettings.value?.enabled
  if (m.fromUdp) return udpGamesSettings.value?.enabled
  const d = modeSettings[m.key]
  return m.field === 'auto' ? d?.auto : d?.enabled
}

async function toggleMode(m: typeof modes[number], on: boolean) {
  try {
    await withBusy(`mode-${m.key}`, async () => {
      announceRestart()
      const extra = m.key === 'auto_mode' && on && !autoProfilesEmpty.value
        ? { profiles: selectedAutoProfiles.value.join(',') }
        : undefined
      const res = await applySetting.mode_state(m.post, on, extra)
      showToast(`${m.title}: ${on ? 'вкл' : 'выкл'}.${restartSuffix(res)}`)
      if (m.fromFallback) await refreshFallbackSettings()
      else if (m.fromUdp) await refreshUdpGamesSettings()
      else await refreshModeSetting(m.key)
      await refreshAll()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function saveSelect(setting: string, value: string, label: string) {
  try {
    await withBusy(`sel-${setting}`, async () => {
      announceRestart()
      const res = await api('/api/settings', formBody({ setting, value }))
      showToast(`${label}: ${value}.${restartSuffix(res)}`)
      await fetchAndApplyState()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function saveWg(restart = true) {
  try {
    const repeats = Number(wgRepeats.value)
    if (!Number.isInteger(repeats) || repeats < 2 || repeats > 99) {
      showToast('Repeats WireGuard: целое число 2-99', 'error')
      return
    }
    if (wgOn.value && !String(wgBlob.value || '').trim()) {
      showToast('Выберите WG blob перед включением', 'error')
      return
    }
    await withBusy('wg', async () => {
      if (restart) announceRestart()
      // Один рестарт в конце: иначе двойной maybeRestart.
      await applySetting.wg_state(wgOn.value, false)
      if (wgBlob.value) await applySetting.wg_blob(wgBlob.value, false)
      await applySetting.wg_repeats(repeats, restart)
      showToast('WireGuard сохранён')
      await refreshWgBlobSettings()
      await refreshWgStateSettings()
      await refreshAll()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function addPort() {
  try {
    const raw = String(portValue.value ?? '').trim()
    if (!raw) {
      showToast('Укажите порт или список портов', 'error')
      return
    }
    await withBusy('port-add', async () => {
      announceRestart()
      const res = await applySetting.ports_add(portProto.value, raw)
      portValue.value = ''
      showToast(`Порты добавлены.${restartSuffix(res)}`)
      await refreshPorts()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function removePort(v: string) {
  try {
    await withBusy('port-rm', async () => {
      announceRestart()
      await applySetting.ports_remove(portProto.value, v)
      await refreshPorts()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function saveProvider() {
  try {
    await withBusy('provider', async () => {
      await applySetting.provider_set(providerName.value.trim(), providerCity.value.trim())
      showToast('Провайдер сохранён')
      await refreshProvider()
      await refreshAll()
      recommendations.value = null
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function setTelemetryConsent(enabled: boolean) {
  try {
    await withBusy('telemetry', async () => {
      const result = await applySetting.telemetry_consent(enabled)
      await fetchAndApplyState()
      if (!enabled) showToast('Отправка статистики отключена')
      else if (!result.configured) showToast('Согласие сохранено. Сервер отправки не настроен, данные не отправляются.')
      else if (result.sent) showToast('Согласие сохранено, статистика отправлена')
      else showToast('Согласие сохранено, отправить статистику не удалось', 'error')
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function saveScope() {
  try {
    await withBusy('scope', async () => {
      announceRestart()
      const res = await api<{ ok?: boolean; enabled?: boolean; warning?: string }>('/api/settings', formBody({
        setting: 'client_scope',
        client_scope_enable: scopeForm.enable ? '1' : '0',
        client_scope_mark_mask: String(scopeForm.mask ?? '').trim(),
        client_scope_mark_shift: String(scopeForm.shift ?? '').trim(),
        client_scope_mark_max: String(scopeForm.max ?? '').trim(),
      }))
      await fetchAndApplyState()
      const enabled = res.enabled ?? !!scopes.value?.enabled
      scopeForm.enable = !!enabled
      if (res.warning) {
        showToast(res.warning, 'warning')
      } else {
        showToast(enabled ? 'Client scopes включены' : 'Client scopes выключены')
      }
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function refreshClientScopes() {
  const data = await fetchClientScopes()
  clientMappings.value = data.mappings || []
}

async function addClientScope() {
  const ip = clientIP.value.trim()
  const id = Number(clientScopeID.value)
  if (!ip || !Number.isInteger(id) || id < 1 || id > Number(scopes.value.max_scope || 255)) {
    showToast(`Укажите IP и номер scope от 1 до ${scopes.value.max_scope || 255}`, 'error')
    return
  }
  try {
    await withBusy('client-scope-add', async () => {
      announceRestart()
      const res = await updateClientScope('add', ip, `mark:${id}`)
      clientIP.value = ''
      showToast(`Клиент ${ip} добавлен в mark:${id}.${restartSuffix(res)}`)
      await refreshClientScopes()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function removeClientScope(mapping: ClientScopeMapping) {
  try {
    await withBusy(`client-scope-rm-${mapping.ip}`, async () => {
      announceRestart()
      const res = await updateClientScope('remove', mapping.ip)
      showToast(`Клиент ${mapping.ip} удалён.${restartSuffix(res)}`)
      await refreshClientScopes()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function loadConfig() {
  try {
    await withBusy('cfg-load', async () => {
      const data = await api<{ content?: string; path?: string; error?: string }>('/api/settings?setting=config_raw')
      if (data.error) throw new Error(data.error)
      configText.value = data.content || ''
      configSavedText.value = configText.value
      configPath.value = data.path || ''
      configLoaded.value = true
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function saveConfig() {
  const ok = await confirmDialog({
    title: 'Записать config?',
    message: ['Файл zapret2/config будет перезаписан.', 'zapret2 перезапустится.'],
    danger: true,
  })
  if (!ok) return
  try {
    await withBusy('cfg-save', async () => {
      announceRestart()
      await api('/api/settings', formBody({ setting: 'config_raw', value: configText.value }))
      configSavedText.value = configText.value
      showToast('Конфиг сохранён')
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function loadErrors() {
  try {
    await withBusy('err-load', async () => {
      const data = await api<typeof errors.value>('/api/settings?setting=nfqws2_errors')
      errors.value = {
        available: !!data.available,
        content: data.content || '',
        path: data.path || '',
        lines: data.lines || 0,
        suppressed_conntrack: data.suppressed_conntrack || 0,
      }
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function downloadBackup(name: string) {
  try {
    await withBusy('bak-dl', async () => {
      await backupsApi.download(name)
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function saveWssize() {
  if (!wssizeRampSettings.value) return
  if (!Number.isInteger(wssizeScale.value) || wssizeScale.value < 0 || wssizeScale.value > 14) {
    showToast('Scale должен быть 0-14', 'error')
    return
  }
  try {
    await withBusy('wssize', async () => {
      announceRestart()
      const res = await applySetting.wssize_ramp({
        ...wssizeRampSettings.value!,
        enabled: wssizeOn.value,
        mode: wssizeMode.value,
        scale: wssizeScale.value,
      })
      showToast(`wssize_ramp сохранён.${restartSuffix(res)}`)
      await refreshWssizeRampSettings()
      await refreshAll()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function refreshWssizeIps() {
  try {
    await withBusy('wssize-refresh', async () => {
      const res = await applySetting.wssize_refresh_ips()
      const parts = [`Googlevideo IP: ${res.ipv4_count ?? 0}`]
      if ((res.local_ips ?? 0) > 0 || (res.sni_resolved_ips ?? 0) > 0) {
        parts.push(`локально: ${res.local_ips ?? 0}`)
      }
      if (res.ipv4_error) {
        showToast(`${parts.join(', ')} (feed: ${res.ipv4_error})`, 'warning')
      } else {
        showToast(parts.join(', '))
      }
      await refreshWssizeRampSettings()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function saveIfaces() {
  const wan = normTokens(ifaceWan.value)
  const wan6 = normTokens(ifaceWan6.value)
  const lan = ifaceLan.value.trim()
  if (!wan || !lan) {
    showToast('Укажите WAN и LAN', 'error')
    return
  }
  try {
    await withBusy('ifaces', async () => {
      announceRestart()
      const res = await applySetting.ifaces(
        wan6 ? { lan, wan, wan6 } : { lan, wan, wan6_clear: true },
      )
      const w6Suffix = wan6 ? `, WAN6=${wan6}` : ''
      showToast(`Интерфейсы: LAN=${lan}, WAN=${wan}${w6Suffix}.${restartSuffix(res)}`)
      await refreshIfacesSettings()
      await refreshAll()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function redetectIfaces() {
  try {
    await withBusy('ifaces-auto', async () => {
      announceRestart()
      const res = await applySetting.ifaces({ action: 'redetect' })
      const w6Suffix = res.wan6 ? `, WAN6=${res.wan6}` : ''
      showToast(`Автоопределение: LAN=${res.lan || '-'}, WAN=${res.wan || '-'}${w6Suffix}.${restartSuffix(res)}`)
      await refreshIfacesSettings()
      await refreshAll()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function saveBindfix() {
  try {
    await withBusy('ifaces-bindfix', async () => {
      announceRestart()
      const res = await applySetting.keenetic_bindfix(bindfixMode.value)
      showToast(`Keenetic bind-fix: режим=${res.mode} (${res.effective ? 'вкл' : 'выкл'}).${restartSuffix(res)}`)
      await refreshIfacesSettings()
      await refreshAll()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function redetectProvider() {
  try {
    await withBusy('provider-redetect', async () => {
      await applySetting.provider_redetect()
      showToast('Провайдер переопределён')
      await refreshProvider()
      await refreshAll()
      recommendations.value = null
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function loadRecommendations() {
  try {
    recommendationsBusy.value = true
    recommendations.value = await fetchRecommendations()
  } catch (e) {
    showToast((e as Error).message, 'error')
  } finally {
    recommendationsBusy.value = false
  }
}

async function uploadBackup(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  try {
    await withBusy('bak-upload', async () => {
      const res = await backupsApi.upload(file)
      showToast(`Загружен: ${res.name}`)
      await fetchAndApplyState()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function createBackup() {
  try {
    await withBusy('bak-create', async () => {
      const res = await backupsApi.create()
      showToast(`Бэкап: ${res.name}`)
      await fetchAndApplyState()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function deleteBackup(name: string) {
  const ok = await confirmDialog({ title: 'Удалить бэкап?', message: name, danger: true })
  if (!ok) return
  try {
    await withBusy('bak-del', async () => {
      await backupsApi.delete(name)
      await fetchAndApplyState()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function restoreBackup(name: string) {
  const ok = await confirmDialog({
    title: 'Восстановить бэкап?',
    message: [
      `Архив: ${name}`,
      'Будут восстановлены конфиг, списки доменов и локи стратегий.',
      'zapret2 будет перезапущен.',
    ],
    danger: true,
    confirmText: 'Восстановить',
  })
  if (!ok) return
  try {
    await withBusy('bak-restore', async () => {
      announceRestart()
      const res = await backupsApi.restore(name, 'full')
      showToast(`Восстановлено файлов: ${res.files ?? 0}.${restartSuffix(res)}`)
      await fetchAndApplyState()
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

const panelAliases: Record<string, string> = {
  updates: 'sec-updates', provider: 'sec-provider', metrics: 'sec-metrics', monitoring: 'sec-metrics', backups: 'sec-backups',
  modes: 'sec-modes', 'auto-mode': 'sec-modes', fallback: 'sec-modes', hostlist: 'sec-modes',
  'udp-games': 'sec-modes', 'dns-desync': 'sec-modes', 'rst-guard': 'sec-modes',
  reasm: 'sec-modes',
  tls: 'sec-tls', 'tls-blob': 'sec-tls',
  wg: 'sec-wg', wireguard: 'sec-wg',
  wssize: 'sec-wssize', 'wssize-ramp': 'sec-wssize',
  firewall: 'sec-firewall', fwtype: 'sec-firewall', flowoffload: 'sec-firewall',
  ifaces: 'sec-ifaces', iface: 'sec-ifaces', interfaces: 'sec-ifaces',
  ports: 'sec-ports', scopes: 'sec-scopes', 'client-scope': 'sec-scopes',
  zapret: 'sec-zapret', 'zapret-version': 'sec-zapret', config: 'sec-config', errors: 'sec-errors',
}

const metricsModeLabels: Record<string, string> = {
  off: 'Выкл',
  basic: 'Базовый',
  full: 'Полный',
}
const metricsSaving = ref(false)
const metricsDefaultLabel = computed(() => metricsModeLabels[metricsSettings.value?.default_mode || 'basic'] || 'Базовый')
const metricsEffectiveLabel = computed(() => metricsModeLabels[effectiveMetricsMode.value] || 'Выкл')
const metricsSelectedMode = computed<MetricsMode>(() => metricsSettings.value?.mode ?? '')
const metricsSelectedInterval = computed<number>(() => {
  const s = metricsSettings.value
  if (!s) return 0
  return s.interval_sec === s.default_interval_sec ? 0 : s.interval_sec
})

async function updateMetrics(patch: { mode?: MetricsMode; interval_sec?: number; bg_history?: boolean }) {
  if (metricsSaving.value) return
  metricsSaving.value = true
  try {
    await saveMetricsSettings(patch)
    showToast('Настройки мониторинга сохранены')
  } catch (e) {
    showToast((e as Error).message, 'error')
  } finally {
    metricsSaving.value = false
  }
}

onMounted(() => {
  if (!metricsSettings.value) {
    void refreshMetricsSettings().catch(() => {})
  }
})

function panelIdFromRoute(): string {
  const raw = String(route.params.panel || (route.hash || '').replace(/^#/, '') || '')
  if (!raw) return 'sec-modes'
  return panelAliases[raw] || (raw.startsWith('sec-') ? raw : `sec-${raw}`)
}

const activeCategory = computed(() => {
  const id = panelIdFromRoute()
  const section = sections.find((item) => item.id === id)
  const group = section?.group
  return group === 'Обход' ? 'bypass' : group === 'Сеть' ? 'network' : group === 'Сервис' ? 'diagnostics' : 'system'
})

const targetSectionId = ref('')
let targetTimer: number | undefined

function scrollTargetPanel() {
  const explicitPanel = String(route.params.panel || (route.hash || '').replace(/^#/, '') || '').trim()
  if (!explicitPanel || !settingsLoaded.value) return
  const id = panelIdFromRoute()
  void nextTick(() => {
    const el = document.getElementById(id)
    if (!el) return
    el.scrollIntoView({ block: 'start', behavior: 'smooth' })
    targetSectionId.value = id
    window.clearTimeout(targetTimer)
    targetTimer = window.setTimeout(() => { targetSectionId.value = '' }, 4000)
  })
}

watch(activeCategory, (cat) => {
  if (cat === 'diagnostics' && zapretReleasesState.value === 'idle') {
    void loadZapretReleases(false)
  }
}, { immediate: true })

watch([() => route.params.panel, () => route.hash, settingsLoaded], () => {
  scrollTargetPanel()
}, { immediate: true })

function goSection(id: string) {
  const slug = id.replace(/^sec-/, '')
  void router.push(`/settings/${slug}`)
}

onMounted(async () => {
  // Последовательно: параллельный withBusy раньше сбрасывал busy чужим finally.
  await loadConfig()
  await loadErrors()
  try { await refreshClientScopes() } catch (e) { showToast((e as Error).message, 'error') }
})

onBeforeUnmount(() => {
  window.clearTimeout(targetTimer)
})
</script>

<template>
  <section class="page-stack">
    <header class="page-head">
      <div>
        <span class="eyebrow">Конфигурация системы</span>
        <h1>Настройки</h1>
        <p>Режимы обхода DPI, сетевые параметры, обновления и диагностические инструменты.</p>
      </div>
      <div class="actions">
        <button type="button" :disabled="busyActive" :class="{ 'is-busy': busyButton === 'refresh-settings' }" @click="refresh">
          <Icon name="refresh" class="icon-sm" />
          <span>Обновить</span>
        </button>
      </div>
    </header>

    <div class="tabs-bar" role="tablist" aria-label="Категории настроек">
        <button
          v-for="group in settingGroups"
          :key="group.key"
          type="button"
          role="tab"
          :aria-selected="activeCategory === group.key"
          class="tab-pill"
          :class="{ active: activeCategory === group.key }"
          @click="goSection(group.first)"
        >
          <span>{{ group.title }}</span>
          <span v-if="tabAlert(group.key)" class="tab-badge" :class="{ 'is-warn': group.key === 'network' }">
            {{ tabAlert(group.key) }}
          </span>
        </button>
    </div>

    <div v-if="!settingsLoaded" class="skeleton-list" aria-label="Загрузка настроек">
      <div class="skeleton-row is-tall" />
      <div v-for="i in 3" :key="i" class="skeleton-row" />
    </div>

    <template v-else>
      <div v-show="activeCategory === 'system'" class="settings-category">
        <section id="sec-updates" class="panel" :class="{ 'is-target': targetSectionId === 'sec-updates' }">
          <div class="panel-h">
            <h2>Обновления</h2>
            <span class="chip" :class="updateStatusMeta.chipClass">{{ updateStatusMeta.label }}</span>
          </div>
          <p class="panel-d">Выберите область обновления. Конфигурация включает Lua, стратегии, списки и blob-файлы.</p>
          <div class="meta-bar" role="status">
            <div class="meta-bar-items">
              <span class="meta-bar-title">Статус</span>
              <span v-if="updateCheckState === 'checking'">Проверяем обновления...</span>
              <span v-else-if="updateCheckState === 'error'">Проверка не удалась: {{ updateCheckError }}</span>
              <span v-else-if="updateCheckState === 'success'">
                {{ updateCheckResult?.update_available ? 'Доступно обновление' : 'Установлена актуальная версия' }}
                <template v-if="updateCheckResult?.release"> · <code>{{ updateCheckResult.release }}</code></template>
              </span>
              <span v-else>Версия ещё не проверена</span>
            </div>
            <button
              type="button"
              class="ghost btn-compact"
              :disabled="busyActive || updateCheckState === 'checking'"
              :class="{ 'is-busy': updateCheckState === 'checking' }"
              @click="refreshUpdateCheck"
            >
              <Icon name="refresh" class="icon-sm" />
              <span>Проверить</span>
            </button>
          </div>
          <div class="control-row">
            <div class="seg-group" role="group" aria-label="Режим обновления">
              <button type="button" :disabled="busyActive" :class="{ active: updateMode === 'app' }" @click="updateMode = 'app'">
                Только Zator
              </button>
              <button type="button" :disabled="busyActive" :class="{ active: updateMode === 'config' }" @click="updateMode = 'config'">
                Конфиги и стратегии
              </button>
              <button type="button" :disabled="busyActive" :class="{ active: updateMode === 'full' }" @click="updateMode = 'full'">
                Всё
              </button>
            </div>
            <button
              type="button"
              :class="{ primary: !!updateCheckResult?.update_available }"
              :disabled="busyActive"
              @click="applyUpdate(updateMode)"
            >
              Обновить
            </button>
          </div>
        </section>

        <section id="sec-provider" class="panel" :class="{ 'is-target': targetSectionId === 'sec-provider' }">
          <div class="panel-h">
            <h2>Провайдер</h2>
            <div class="actions">
              <span class="chip" :class="providerKnown ? 'on' : 'is-warn'">
                {{ providerKnown ? provider?.provider : 'не определён' }}
              </span>
              <button
                type="button"
                class="ghost btn-compact"
                :disabled="busyActive"
                :class="{ 'is-busy': busyButton === 'provider-redetect' }"
                @click="redetectProvider"
              >
                <Icon name="refresh" class="icon-sm" />
                <span>Определить</span>
              </button>
            </div>
          </div>
          <p class="panel-d">Используется для подбора и рекомендаций стратегий под вашего оператора.</p>
          <div class="grid-2-start">
            <label class="field"><span>Имя провайдера</span><input v-model="providerName" placeholder="Например Rostelecom" :disabled="busyActive"></label>
            <label class="field"><span>Город</span><input v-model="providerCity" placeholder="Необязательно" :disabled="busyActive"></label>
          </div>
          <div class="actions section-actions">
            <button
              type="button"
              :class="{ primary: providerDirty }"
              :disabled="busyActive || !providerName.trim() || !providerDirty"
              @click="saveProvider"
            >
              Сохранить
            </button>
            <span v-if="providerDirty" class="dirty-hint">Есть несохранённые изменения</span>
          </div>

          <hr class="panel-divider">

          <div class="subsection">
            <div class="rec-head">
              <h3>Рекомендации стратегий</h3>
              <button
                type="button"
                class="ghost btn-compact"
                :disabled="!providerKnown || !providerDraftSaved || recommendationsBusy || busyActive"
                @click="loadRecommendations"
              >
                {{ recommendationsBusy ? 'Загрузка...' : 'Загрузить рекомендации' }}
              </button>
            </div>
            <p class="panel-d">В запросе передаётся название провайдера; сервер также видит IP роутера. Статистика успешных проверок кешируется на сутки.</p>
            <p v-if="!providerKnown" class="panel-d sub-note">Сначала определите или сохраните провайдера.</p>
            <p v-else-if="!providerDraftSaved" class="panel-d sub-note">Сначала сохраните изменённое название провайдера.</p>
            <template v-if="recommendations">
              <p class="panel-d sub-note">
                <template v-if="recommendations.status === 'ready'">Статистика собрана с {{ recommendations.samples }} установок.</template>
                <template v-else-if="recommendations.status === 'insufficient'">Пока мало данных: {{ recommendations.samples }} установок, требуется {{ recommendations.minimum }}.</template>
                <template v-else-if="recommendations.status === 'stale'">Сервер временно недоступен; показан сохранённый результат.</template>
                <template v-else-if="recommendations.status === 'unknown_provider'">Провайдер не определён.</template>
                <template v-else>Рекомендации пока недоступны.</template>
              </p>
              <div class="list-stack">
                <div v-for="[profileId, item] in recommendationProfiles" :key="profileId" class="list-row">
                  <div class="rec-head">
                    <strong>Профиль {{ profileId }}</strong>
                    <span v-if="item.clone_recommended" class="chip on">
                      клоны {{ item.clone_pct }}% против {{ item.classic_pct }}%
                    </span>
                  </div>
                  <p v-if="item.top.length" class="panel-sub">
                    Лучшие стратегии: {{ item.top.map((x) => `${x.strategy} (${x.success_pct}%, ${x.mode})`).join(', ') }}
                  </p>
                  <p v-else class="panel-sub">Нет достаточной статистики по стратегиям.</p>
                </div>
              </div>
            </template>
          </div>
        </section>

        <section id="sec-metrics" class="panel" :class="{ 'is-target': targetSectionId === 'sec-metrics' }">
          <div class="panel-h">
            <h2>Мониторинг (локальный)</h2>
            <div class="actions">
              <span class="chip" :class="metricsSettings?.lua_ready ? 'is-ok' : 'is-warn'">
                Lua metrics-tap: {{ metricsSettings?.lua_ready ? 'загружен' : 'требуется рестарт' }}
              </span>
              <span class="chip" :class="effectiveMetricsMode === 'off' ? '' : 'on'">{{ metricsEffectiveLabel }}</span>
            </div>
          </div>
          <p class="panel-d">
            Сбор нагрузки CPU/RAM, трафика интерфейсов, NFQUEUE и (в режиме «Полный») ленты доменов Lua в ОЗУ (/tmp) на время активной вкладки WebUI.
            Без записи на флеш-память и без перезапуска zapret2.
          </p>
          <div class="seg-group" role="group" aria-label="Режим мониторинга">
            <button
              type="button"
              :disabled="busyActive || metricsSaving"
              :class="{ active: metricsSelectedMode === '' }"
              @click="updateMetrics({ mode: '' })"
            >
              Авто ({{ metricsDefaultLabel }})
            </button>
            <button
              type="button"
              :disabled="busyActive || metricsSaving"
              :class="{ active: metricsSelectedMode === 'off' }"
              @click="updateMetrics({ mode: 'off' })"
            >
              Выкл
            </button>
            <button
              type="button"
              :disabled="busyActive || metricsSaving"
              :class="{ active: metricsSelectedMode === 'basic' }"
              @click="updateMetrics({ mode: 'basic' })"
            >
              Базовый
            </button>
            <button
              type="button"
              :disabled="busyActive || metricsSaving"
              :class="{ active: metricsSelectedMode === 'full' }"
              @click="updateMetrics({ mode: 'full' })"
            >
              Полный
            </button>
          </div>

          <div class="grid-2-start section-actions">
            <div class="field">
              <span>Интервал обновления</span>
              <div class="seg-group seg-sm" role="group" aria-label="Интервал обновления метрик">
                <button
                  v-for="opt in [
                    { v: 0, label: `Авто (${metricsSettings?.default_interval_sec ?? 2}с)` },
                    { v: 1, label: '1с' },
                    { v: 2, label: '2с' },
                    { v: 5, label: '5с' },
                    { v: 10, label: '10с' },
                  ]"
                  :key="opt.v"
                  type="button"
                  :disabled="busyActive || metricsSaving"
                  :class="{ active: metricsSelectedInterval === opt.v }"
                  @click="updateMetrics({ interval_sec: opt.v })"
                >
                  {{ opt.label }}
                </button>
              </div>
            </div>
            <label class="toggle-row">
              <div class="toggle-copy">
                <span>Фоновая история графиков в ОЗУ</span>
                <small class="toggle-desc">Кольцевой буфер 60 точек в памяти процесса zator</small>
              </div>
              <input
                type="checkbox"
                :checked="!!metricsSettings?.bg_history"
                :disabled="busyActive || metricsSaving"
                @change="updateMetrics({ bg_history: ($event.target as HTMLInputElement).checked })"
              >
            </label>
          </div>

          <div v-if="!authRequired && effectiveMetricsMode === 'full'" class="notice-banner is-warn section-actions">
            <div>
              <strong>Внимание к приватности</strong>
              <p>Авторизация WebUI отключена: список последних доменов в режиме «Полный» доступен любому пользователю в локальной сети.</p>
            </div>
          </div>
        </section>

        <section id="sec-telemetry" class="panel" :class="{ 'is-target': targetSectionId === 'sec-telemetry' }">
          <div class="panel-h">
            <h2>Анонимная статистика</h2>
            <span class="chip" :class="{ on: !!telemetrySettings?.enabled }">
              {{ telemetrySettings?.enabled ? 'вкл' : 'выкл' }}
            </span>
          </div>
          <p class="panel-d">
            При явном согласии отправляются псевдоним установки, провайдер, номера стратегий, выбранные TLS blob, режим fake и тип устройства. Домены и содержимое трафика не передаются.
          </p>
          <label class="toggle-row">
            <div class="toggle-copy">
              <span>Разрешить отправку статистики</span>
              <small class="toggle-desc">По умолчанию отключено до явного включения</small>
            </div>
            <input
              type="checkbox"
              :checked="!!telemetrySettings?.enabled"
              :disabled="busyActive"
              @change="setTelemetryConsent(($event.target as HTMLInputElement).checked)"
            >
          </label>
          <p v-if="telemetrySettings?.enabled && !telemetrySettings.configured" class="panel-d sub-note">
            Согласие сохранено, но endpoint и token отправки не настроены; статистика не отправляется.
          </p>
        </section>

        <section id="sec-backups" class="panel" :class="{ 'is-target': targetSectionId === 'sec-backups' }">
          <div class="panel-h">
            <h2>Бэкапы</h2>
            <span v-if="(backups?.items || []).length" class="chip">архивов: {{ backups?.items?.length }}</span>
          </div>
          <p class="panel-d">Снимок конфига и локов. Можно скачать или восстановить из файла.</p>
          <div class="actions">
            <button
              type="button"
              class="primary"
              :disabled="busyActive"
              :class="{ 'is-busy': busyButton === 'bak-create' }"
              @click="createBackup"
            >
              <Icon name="plus" class="icon-sm" />
              <span>Создать бэкап</span>
            </button>
            <div class="file-picker">
              <label class="file-picker-btn" :class="{ 'is-disabled': busyActive }">
                <Icon name="upload" class="icon-sm" />
                <span>Загрузить архив</span>
                <input
                  type="file"
                  accept=".tar,.tgz,.gz,application/x-tar"
                  class="sr-only"
                  :disabled="busyActive"
                  @change="uploadBackup"
                >
              </label>
            </div>
          </div>
          <div v-if="(backups?.items || []).length" class="list-stack list-top-gap">
            <div v-for="b in (backups?.items || [])" :key="b.name" class="list-row compact-item">
              <div class="item-meta">
                <code>{{ b.name }}</code>
                <small>{{ b.date }} · {{ formatBytes(b.size) }}</small>
              </div>
              <div class="actions">
                <button
                  type="button"
                  class="ghost compact-btn"
                  :disabled="busyActive"
                  :class="{ 'is-busy': busyButton === 'bak-dl' }"
                  @click="downloadBackup(b.name)"
                >
                  <Icon name="download" class="icon-sm" />
                  <span>Скачать</span>
                </button>
                <button
                  type="button"
                  class="compact-btn"
                  :disabled="busyActive"
                  :class="{ 'is-busy': busyButton === 'bak-restore' }"
                  @click="restoreBackup(b.name)"
                >
                  Восстановить
                </button>
                <button
                  type="button"
                  class="ghost danger icon-btn"
                  aria-label="Удалить бэкап"
                  title="Удалить бэкап"
                  :disabled="busyActive"
                  @click="deleteBackup(b.name)"
                >
                  <Icon name="trash" class="icon-sm" />
                </button>
              </div>
            </div>
          </div>
          <p v-else class="panel-d sub-note">Сохранённых бэкапов пока нет.</p>
        </section>
      </div>

      <div v-show="activeCategory === 'bypass'" class="settings-category">
        <section id="sec-modes" class="panel" :class="{ 'is-target': targetSectionId === 'sec-modes' }">
          <div class="panel-h">
            <h2>Режимы обхода</h2>
            <span class="chip" :class="{ on: activeModesCount > 0 }">активно: {{ activeModesCount }} / {{ modes.length }}</span>
          </div>
          <p class="panel-d">Переключатели ключевых модулей DPI-обхода. Изменение применяется сразу с перезапуском zapret2.</p>
          <div class="grid-2-start">
            <label v-for="m in modes" :key="m.key" class="toggle-row">
              <div class="toggle-copy">
                <span>{{ m.title }}</span>
                <small class="toggle-desc">{{ m.desc }}</small>
              </div>
              <input
                type="checkbox"
                :checked="!!modeOn(m)"
                :disabled="busyActive"
                @change="toggleMode(m, ($event.target as HTMLInputElement).checked)"
              >
            </label>
          </div>
          <div class="auto-profiles-box sub-note">
            <div class="auto-profiles-head">
              <div class="meta-bar-items">
                <span class="meta-bar-title">Профили авторотации</span>
                <span class="chip" :class="{ on: modeSettings.auto_mode?.enabled }">
                  {{ modeSettings.auto_mode?.enabled ? 'активна' : 'выключена' }}
                </span>
                <span class="meta-src">найденные стратегии сохраняются в локи автоматически</span>
              </div>
              <span v-if="autoProfilesEmpty" class="dirty-hint">Выберите минимум 1 профиль</span>
              <span v-else-if="autoProfilesDirty" class="dirty-hint">Не сохранено</span>
            </div>
            <div class="bindfix-controls">
              <div class="wan-chips" role="group" aria-label="Профили для авторотации TCP/HTTP">
                <button
                  v-for="opt in autoProfileOptions"
                  :key="opt.id"
                  type="button"
                  class="chip chip-toggle"
                  :class="{ on: selectedAutoProfiles.includes(opt.id) }"
                  :aria-pressed="selectedAutoProfiles.includes(opt.id)"
                  :disabled="busyActive"
                  @click="toggleAutoProfile(opt.id)"
                >
                  <Icon v-if="selectedAutoProfiles.includes(opt.id)" name="check" class="chip-icon" />
                  <span>{{ opt.label }}</span>
                </button>
              </div>
              <button
                type="button"
                class="btn btn-compact"
                :class="{ primary: autoProfilesDirty && !autoProfilesEmpty, 'is-busy': busyButton === 'auto-profiles' }"
                :disabled="busyActive || !autoProfilesDirty || autoProfilesEmpty"
                @click="saveAutoProfiles"
              >
                Применить профили
              </button>
            </div>
            <small class="field-hint">
              По умолчанию P3 (RKN), P4 (Discord TCP) и P9 (HTTP 80). P1 (YouTube) и P2 (Googlevideo) остаются на собственных профилях, пока не отмечены здесь.
            </small>
            <label class="toggle-row">
              <div class="toggle-copy">
                <span>Проверять прямой доступ перед подбором</span>
                <small class="toggle-desc">Сначала проверяет сайты из общих профилей P3 и P9 напрямую (стратегия #0). Если сайт отвечает без сбоев, фиксирует прямой доступ и не тратит ресурсы на обход. YouTube (P1), Googlevideo (P2) и Discord (P4) всегда используют обход.</small>
              </div>
              <input
                :checked="autoDirectCheck"
                type="checkbox"
                :disabled="busyActive"
                @change="toggleAutoDirectCheck(($event.target as HTMLInputElement).checked)"
              >
            </label>
          </div>
          <div v-if="udpGamesSettings?.ports" class="meta-bar sub-note">
            <div class="meta-bar-items">
              <span class="meta-bar-title">UDP Games</span>
              <span class="meta-kv">Порты <code>{{ udpGamesSettings.ports }}</code></span>
              <span class="meta-src">стратегия профиля 7 во вкладке «Стратегии»</span>
            </div>
          </div>
        </section>

        <section id="sec-tls" class="panel" :class="{ 'is-target': targetSectionId === 'sec-tls' }">
          <div class="panel-h">
            <h2>TLS / QUIC блобы и SNI</h2>
            <span class="chip">{{ tlsBlobSettings?.current_mode || '-' }}</span>
          </div>
          <p class="panel-d">Управление глобальным и профильными блобами (включая QUIC/5), режимами фейков и SNI-пулом.</p>
          <div class="meta-bar">
            <div class="meta-bar-items">
              <span class="meta-bar-title">Глобальный TLS blob</span>
              <code>{{ tlsBlobSettings?.current_blob || tlsBlobSettings?.current_mode || '-' }}</code>
            </div>
            <router-link class="btn-link btn-compact" to="/blobs-sni">
              <span>Открыть «Блобы и SNI»</span>
              <Icon name="arrow-right" class="icon-sm" />
            </router-link>
          </div>
        </section>

        <section id="sec-wg" class="panel" :class="{ 'is-target': targetSectionId === 'sec-wg' }">
          <div class="panel-h">
            <h2>WireGuard fakes</h2>
            <span class="chip" :class="{ on: wgOn }">{{ wgOn ? 'вкл' : 'выкл' }}</span>
          </div>
          <p class="panel-d">Подстановка fake-пакетов для UDP-сессий WireGuard.</p>
          <div class="grid-2-start">
            <label class="toggle-row field-full">
              <div class="toggle-copy">
                <span>Включить WG-стратегию</span>
                <small class="toggle-desc">Отправка серий поддельных пакетов перед рукопожатием WireGuard</small>
              </div>
              <input v-model="wgOn" type="checkbox" :disabled="busyActive">
            </label>
            <label class="field">
              <span>Blob</span>
              <select v-model="wgBlob" class="mono" :disabled="busyActive">
                <option v-for="b in (wgBlobSettings?.available_blobs || [])" :key="b" :value="b">{{ b }}</option>
              </select>
            </label>
            <label class="field">
              <span>Repeats</span>
              <input v-model.number="wgRepeats" class="mono" type="number" min="2" max="99" :disabled="busyActive">
              <small class="field-hint">Диапазон 2-99</small>
            </label>
          </div>
          <div class="actions section-actions">
            <button
              type="button"
              :class="{ primary: wgDirty, 'is-busy': busyButton === 'wg' }"
              :disabled="busyActive || !wgDirty"
              @click="saveWg(true)"
            >
              Сохранить WG
            </button>
            <span v-if="wgDirty" class="dirty-hint">Есть несохранённые изменения</span>
          </div>
        </section>

        <section id="sec-wssize" class="panel" :class="{ 'is-target': targetSectionId === 'sec-wssize' }">
          <div class="panel-h">
            <h2>WSSIZE ramp</h2>
            <span v-if="wssizeRampSettings" class="chip" :class="{ on: wssizeOn }">{{ wssizeOn ? 'вкл' : 'выкл' }}</span>
          </div>
          <p v-if="!wssizeRampSettings" class="panel-d">Настройка недоступна в этой сборке или ещё не загружена.</p>
          <template v-else>
            <div class="meta-bar">
              <div class="meta-bar-items">
                <span class="meta-bar-title">Googlevideo</span>
                <span class="meta-kv">IP <code>{{ wssizeRampSettings.googlevideo_ips }}</code></span>
                <span v-if="(wssizeRampSettings.googlevideo_local_ips ?? 0) > 0" class="meta-kv">локально <code>{{ wssizeRampSettings.googlevideo_local_ips }}</code></span>
                <span v-if="(wssizeRampSettings.googlevideo_hosts ?? 0) > 0" class="meta-kv">SNI <code>{{ wssizeRampSettings.googlevideo_hosts }}</code></span>
                <span class="meta-kv">DNS <code>{{ wssizeRampSettings.googlevideo_local_collection }}</code></span>
                <span v-if="wssizeRampSettings.googlevideo_generated" class="meta-src">{{ wssizeRampSettings.googlevideo_generated.slice(0, 16).replace('T', ' ') }} UTC</span>
              </div>
              <button
                type="button"
                class="ghost btn-compact"
                :disabled="busyActive"
                :class="{ 'is-busy': busyButton === 'wssize-refresh' }"
                @click="refreshWssizeIps"
              >
                <Icon name="refresh" class="icon-sm" />
                <span>Обновить IP</span>
              </button>
            </div>
            <div class="grid-2-start">
              <label class="toggle-row field-full">
                <div class="toggle-copy">
                  <span>Включить wssize_ramp</span>
                  <small class="toggle-desc">Адаптивное сужение TCP window для видеопотоков Googlevideo</small>
                </div>
                <input v-model="wssizeOn" type="checkbox" :disabled="busyActive">
              </label>
              <div class="field">
                <span>Режим</span>
                <div class="seg-group" role="group" aria-label="Режим wssize_ramp">
                  <button type="button" :disabled="busyActive" :class="{ active: wssizeMode === 'full' }" @click="wssizeMode = 'full'">full</button>
                  <button type="button" :disabled="busyActive" :class="{ active: wssizeMode === 'lite' }" @click="wssizeMode = 'lite'">lite</button>
                </div>
              </div>
              <label class="field">
                <span>Scale (0-14)</span>
                <input v-model.number="wssizeScale" class="mono" type="number" min="0" max="14" :disabled="busyActive">
              </label>
            </div>
            <div class="actions section-actions">
              <button
                type="button"
                :class="{ primary: wssizeDirty, 'is-busy': busyButton === 'wssize' }"
                :disabled="busyActive || !wssizeDirty"
                @click="saveWssize"
              >
                Сохранить
              </button>
              <span v-if="wssizeDirty" class="dirty-hint">Есть несохранённые изменения</span>
            </div>
          </template>
        </section>
      </div>

      <div v-show="activeCategory === 'network'" class="settings-category">
        <section id="sec-firewall" class="panel" :class="{ 'is-target': targetSectionId === 'sec-firewall' }">
          <div class="panel-h"><h2>Firewall / Offload</h2></div>
          <p class="panel-d">Тип межсетевого экрана и аппаратное/программное ускорение маршрутизации.</p>
          <div class="grid-2-start">
            <div class="field">
              <span>FWTYPE</span>
              <div class="control-row">
                <div class="seg-group" role="group" aria-label="Тип firewall">
                  <button v-for="t in ['iptables', 'nftables']" :key="t" type="button" :disabled="busyActive" :class="{ active: fw === t }" @click="fw = t">
                    {{ t }}
                  </button>
                </div>
                <button type="button" :class="{ primary: fwDirty }" :disabled="busyActive || !fwDirty" @click="saveSelect('fwtype', fw, 'FWTYPE')">
                  Сохранить FW
                </button>
              </div>
            </div>
            <div class="field">
              <span>FLOWOFFLOAD</span>
              <div class="control-row">
                <div class="seg-group" role="group" aria-label="Режим flow offload">
                  <button v-for="o in ['donttouch', 'none', 'software', 'hardware']" :key="o" type="button" :disabled="busyActive" :class="{ active: offload === o }" @click="offload = o">
                    {{ o }}
                  </button>
                </div>
                <button type="button" :class="{ primary: offloadDirty }" :disabled="busyActive || !offloadDirty" @click="saveSelect('flowoffload', offload, 'Offload')">
                  Сохранить Offload
                </button>
              </div>
            </div>
          </div>
        </section>

        <section id="sec-ifaces" class="panel" :class="{ 'is-target': targetSectionId === 'sec-ifaces' }">
          <div class="panel-h">
            <h2>Интерфейсы WAN / LAN</h2>
            <span v-if="ifacesSettings?.needs_autodetect" class="chip is-warn">нужно задать</span>
            <span v-else-if="wanTokens.length >= 2" class="chip is-info">multi-WAN: {{ wanTokens.length }}</span>
          </div>
          <p class="panel-d">
            Задают внешние и локальный интерфейсы для правил NFQUEUE. Для multi-WAN перечислите uplink-интерфейсы через пробел.
          </p>
          <div v-if="ifacesSettings?.suggested" class="meta-bar">
            <div class="meta-bar-items">
              <span class="meta-bar-title">Автоопределение</span>
              <span class="meta-kv">WAN <code>{{ ifacesSettings.suggested.wan || 'не найден' }}</code></span>
              <span v-if="ifacesSettings.suggested.wan6" class="meta-kv">WAN6 <code>{{ ifacesSettings.suggested.wan6 }}</code></span>
              <span class="meta-kv">LAN <code>{{ ifacesSettings.suggested.lan || 'не найден' }}</code></span>
              <span v-if="ifacesSettings.suggested.source" class="meta-src">{{ ifacesSettings.suggested.source }}</span>
            </div>
            <button
              type="button"
              class="ghost btn-compact"
              :disabled="busyActive"
              :class="{ 'is-busy': busyButton === 'ifaces-auto' }"
              @click="redetectIfaces"
            >
              <Icon name="refresh" class="icon-sm" />
              <span>Определить заново</span>
            </button>
          </div>
          <div class="ifaces-grid">
            <div class="field">
              <span>IFACE_WAN (внешние IPv4)</span>
              <input v-model="ifaceWan" type="text" class="mono" placeholder="ppp0 eth3" :disabled="busyActive" />
              <div v-if="wanChipOptions.length" class="wan-chips">
                <button
                  v-for="item in wanChipOptions"
                  :key="'wc-' + item.name"
                  type="button"
                  class="chip chip-toggle"
                  :class="{ on: wanTokens.includes(item.name) }"
                  :aria-pressed="wanTokens.includes(item.name)"
                  :title="item.up === false ? item.name + ' (down)' : item.name"
                  :disabled="busyActive"
                  @click="toggleWanToken(item.name)"
                >
                  <Icon v-if="wanTokens.includes(item.name)" name="check" class="chip-icon" />
                  <span>{{ item.name }}</span>
                </button>
              </div>
            </div>
            <label class="field">
              <span>IFACE_LAN (локальный)</span>
              <select v-model="ifaceLan" class="mono" :disabled="busyActive">
                <option v-for="n in lanSelectOptions" :key="'l-' + n" :value="n">{{ n }}</option>
              </select>
              <small class="field-hint">Обычно br0 или локальный bridge</small>
            </label>
            <label class="field">
              <span class="field-label-row">
                <span>IFACE_WAN6 (IPv6)</span>
                <button v-if="ifaceWan6.trim()" type="button" class="inline-clear" :disabled="busyActive" @click="clearWan6">
                  Очистить
                </button>
              </span>
              <input v-model="ifaceWan6" type="text" class="mono" placeholder="По умолчанию: IFACE_WAN" :disabled="busyActive" />
              <small class="field-hint">Оставьте пустым для наследования IFACE_WAN</small>
            </label>
          </div>
          <div class="actions section-actions">
            <button
              type="button"
              :class="{ primary: ifacesDirty || ifacesSettings?.needs_autodetect, 'is-busy': busyButton === 'ifaces' }"
              :disabled="busyActive"
              @click="saveIfaces"
            >
              Сохранить интерфейсы
            </button>
            <span v-if="ifacesDirty" class="dirty-hint">Есть несохранённые изменения</span>
          </div>

          <hr v-if="ifacesSettings?.bindfix" class="panel-divider">

          <div v-if="ifacesSettings?.bindfix" class="bindfix-block" :class="{ 'is-muted': ifacesSettings.keenetic === false }">
            <div class="rec-head">
              <div class="bindfix-title">
                <strong>Keenetic PBR bind-fix</strong>
                <span class="mono bindfix-flags">--bind-fix4 / --bind-fix6</span>
                <span v-if="ifacesSettings.keenetic === false" class="bindfix-platform-note">только Keenetic / Netcraze</span>
              </div>
              <span class="chip" :class="ifacesSettings.bindfix.effective ? 'is-ok' : ''">
                {{ ifacesSettings.bindfix.effective ? 'активен' : 'выключен' }}
              </span>
            </div>
            <p class="panel-d">
              Предотвращает перенос сокетов между каналами на Keenetic с multi-WAN и политиками доступа.
              <template v-if="ifacesSettings.bindfix.reason"> Причина: {{ ifacesSettings.bindfix.reason }}.</template>
            </p>
            <div class="bindfix-controls">
              <div class="seg-group" role="group" aria-label="Режим Z2R_KEENETIC_BINDFIX">
                <button type="button" :disabled="busyActive" :class="{ active: bindfixMode === 'auto' }" @click="bindfixMode = 'auto'">Авто</button>
                <button type="button" :disabled="busyActive" :class="{ active: bindfixMode === '1' }" @click="bindfixMode = '1'">Всегда вкл</button>
                <button type="button" :disabled="busyActive" :class="{ active: bindfixMode === '0' }" @click="bindfixMode = '0'">Выкл</button>
              </div>
              <button
                type="button"
                :class="{ primary: bindfixDirty, 'is-busy': busyButton === 'ifaces-bindfix' }"
                :disabled="busyActive || !bindfixDirty"
                @click="saveBindfix"
              >
                Применить
              </button>
            </div>
          </div>
        </section>

        <section id="sec-ports" class="panel" :class="{ 'is-target': targetSectionId === 'sec-ports' }">
          <div class="panel-h">
            <h2>Порты NFQWS2</h2>
            <span v-if="portList.length" class="chip">добавлено: {{ portList.length }}</span>
          </div>
          <p class="panel-d">Дополнительные порты TCP и UDP, которые перехватывает nfqws2.</p>
          <div class="port-add-form">
            <div class="seg-group" role="group" aria-label="Протокол">
              <button type="button" :disabled="busyActive" :class="{ active: portProto === 'tcp' }" @click="portProto = 'tcp'">TCP</button>
              <button type="button" :disabled="busyActive" :class="{ active: portProto === 'udp' }" @click="portProto = 'udp'">UDP</button>
            </div>
            <input v-model="portValue" class="mono" :disabled="busyActive" placeholder="443 или 1000-2000" aria-label="Порт или диапазон">
            <button type="button" class="primary" :disabled="busyActive || !portValue.trim()" @click="addPort">
              <Icon name="plus" class="icon-sm" />
              <span>Добавить</span>
            </button>
          </div>
          <div v-if="ports?.[portProto]?.full" class="meta-bar sub-note">
            <div class="meta-bar-items">
              <span class="meta-bar-title">Итого {{ portProto.toUpperCase() }}</span>
              <code>{{ ports[portProto]?.full }}</code>
            </div>
          </div>
          <div v-if="portList.length" class="list-stack list-top-gap">
            <div v-for="p in portList" :key="p" class="list-row compact-item">
              <code>{{ p }}</code>
              <button
                type="button"
                class="ghost danger icon-btn"
                aria-label="Удалить порт"
                title="Удалить порт"
                :disabled="busyActive"
                @click="removePort(p)"
              >
                <Icon name="trash" class="icon-sm" />
              </button>
            </div>
          </div>
          <p v-else class="panel-d sub-note">Пользовательских портов пока нет.</p>
        </section>

        <section id="sec-scopes" class="panel" :class="{ 'is-target': targetSectionId === 'sec-scopes' }">
          <div class="panel-h">
            <h2>Client scopes</h2>
            <span class="chip" :class="{ on: scopeForm.enable }">{{ scopeForm.enable ? 'вкл' : 'выкл' }}</span>
          </div>
          <p class="panel-d">Разные стратегии для отдельных устройств по fwmark. Локи задаются во вкладке «Стратегии».</p>
          <div class="grid-3">
            <label class="toggle-row field-full">
              <div class="toggle-copy">
                <span>Включить режим mark</span>
                <small class="toggle-desc">Выделяет клиентские scope по битовой маске fwmark</small>
              </div>
              <input v-model="scopeForm.enable" type="checkbox" :disabled="busyActive">
            </label>
            <label class="field"><span>Mask</span><input v-model="scopeForm.mask" class="mono" :disabled="busyActive"></label>
            <label class="field"><span>Shift</span><input v-model="scopeForm.shift" class="mono" type="number" min="0" max="31" :disabled="busyActive"></label>
            <label class="field"><span>Max scopes</span><input v-model="scopeForm.max" class="mono" type="number" min="1" max="255" :disabled="busyActive"></label>
          </div>
          <div class="actions section-actions">
            <button
              type="button"
              :class="{ primary: scopeDirty, 'is-busy': busyButton === 'scope' }"
              :disabled="busyActive || !scopeDirty"
              @click="saveScope"
            >
              Сохранить scopes
            </button>
            <span v-if="scopeDirty" class="dirty-hint">Есть несохранённые изменения</span>
          </div>

          <hr class="panel-divider">

          <div class="subsection">
            <h3>Привязка клиентов по IP</h3>
            <p class="panel-d">Устройства с указанным IP будут использовать стратегии выбранного mark.</p>
            <div class="client-scope-form">
              <label class="field">
                <span>IP клиента</span>
                <input v-model="clientIP" class="mono" :disabled="busyActive" placeholder="192.168.1.10 или IPv6">
              </label>
              <label class="field">
                <span>Mark ID</span>
                <input v-model="clientScopeID" class="mono" :disabled="busyActive" type="number" min="1" :max="scopes.max_scope || 255">
              </label>
              <button type="button" class="primary" :disabled="busyActive || !clientIP.trim()" @click="addClientScope">
                <Icon name="plus" class="icon-sm" />
                <span>Добавить</span>
              </button>
            </div>
            <div v-if="clientMappings.length" class="list-stack list-top-gap">
              <div v-for="mapping in clientMappings" :key="mapping.ip" class="list-row compact-item">
                <div class="item-meta">
                  <code>{{ mapping.ip }}</code>
                  <span class="chip">{{ mapping.scope }}</span>
                </div>
                <button
                  type="button"
                  class="ghost danger icon-btn"
                  aria-label="Удалить клиента"
                  title="Удалить клиента"
                  :disabled="busyActive"
                  @click="removeClientScope(mapping)"
                >
                  <Icon name="trash" class="icon-sm" />
                </button>
              </div>
            </div>
            <p v-else class="panel-d sub-note">IP-маппинги ещё не добавлены.</p>
          </div>
        </section>
      </div>

      <div v-show="activeCategory === 'diagnostics'" class="settings-category">
        <section id="sec-zapret" class="panel" :class="{ 'is-target': targetSectionId === 'sec-zapret' }">
          <ZapretVersionManager />
        </section>

        <section id="sec-config" class="panel" :class="{ 'is-target': targetSectionId === 'sec-config' }">
          <div class="panel-h">
            <h2>Конфиг zapret2</h2>
            <div class="actions">
              <span v-if="configLoaded" class="chip">строк: {{ configLinesCount }}</span>
              <span v-if="configDirty" class="chip is-warn">изменён</span>
              <button type="button" class="ghost btn-compact" :disabled="busyActive" @click="loadConfig">
                <Icon name="refresh" class="icon-sm" />
                <span>Перечитать</span>
              </button>
            </div>
          </div>
          <div class="meta-bar">
            <div class="meta-bar-items">
              <span class="meta-bar-title">Файл</span>
              <code>{{ configPath || '/opt/zapret2/config' }}</code>
            </div>
          </div>
          <textarea v-if="configLoaded" v-model="configText" class="config-editor" :disabled="busyActive" spellcheck="false" />
          <div v-else class="skeleton-row is-tall" aria-label="Загрузка конфига" />
          <div class="actions section-actions">
            <button
              type="button"
              :class="{ primary: configDirty, 'is-busy': busyButton === 'cfg-save' }"
              :disabled="busyActive || !configLoaded || !configDirty"
              @click="saveConfig"
            >
              Сохранить и перезапустить
            </button>
            <button
              v-if="configDirty"
              type="button"
              class="ghost"
              :disabled="busyActive"
              @click="resetConfigDraft"
            >
              Сбросить правки
            </button>
          </div>
        </section>

        <section id="sec-errors" class="panel" :class="{ 'is-target': targetSectionId === 'sec-errors' }">
          <div class="panel-h">
            <h2>Ошибки nfqws2</h2>
            <button type="button" class="ghost btn-compact" :disabled="busyActive" @click="loadErrors">
              <Icon name="refresh" class="icon-sm" />
              <span>Обновить</span>
            </button>
          </div>
          <p class="panel-d">Последние сообщения демона nfqws2.</p>
          <p v-if="!errors.available" class="panel-d">Журнал пуст или не найден.</p>
          <template v-else>
            <div class="meta-bar">
              <div class="meta-bar-items">
                <code>{{ errors.path }}</code>
                <span class="chip">строк: {{ errors.lines }}</span>
                <span v-if="errors.suppressed_conntrack > 0" class="chip is-warn">
                  скрыто conntrack: {{ errors.suppressed_conntrack }}
                </span>
              </div>
            </div>
            <pre class="error-log">{{ errors.content || '(пусто)' }}</pre>
          </template>
        </section>
      </div>
    </template>
  </section>
</template>

<style scoped>
.settings-category {
  display: grid;
  gap: 0.9rem;
  min-width: 0;
}
.panel { scroll-margin-top: calc(var(--topbar-h) + 1rem); }
.field-full { grid-column: 1 / -1; }
.section-actions { margin-top: 0.85rem; }
.sub-note { margin: 0.7rem 0 0; }
.list-top-gap { margin-top: 0.8rem; }

.tab-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 1.15rem;
  height: 1.15rem;
  padding: 0 0.3rem;
  border-radius: var(--radius-pill);
  background: var(--accent-soft);
  color: var(--accent);
  font-family: var(--font-mono);
  font-size: 0.7rem;
  font-weight: 700;
  line-height: 1;
}

.tab-badge.is-warn {
  background: var(--warn-soft);
  color: var(--warn);
}

.tab-pill.active .tab-badge {
  background: color-mix(in srgb, var(--accent-ink) 18%, transparent);
  color: var(--accent-ink);
}

.meta-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.65rem 0.9rem;
  padding: 0.58rem 0.8rem;
  margin-bottom: 0.85rem;
  border: 1px solid var(--line);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
}

.meta-bar-items {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.45rem 0.75rem;
  min-width: 0;
  font-size: 0.82rem;
  color: var(--muted);
}

.meta-bar-title {
  color: var(--ink-2);
  font-weight: 600;
}

.meta-kv {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
}

.meta-src {
  font-size: 0.75rem;
  font-family: var(--font-mono);
  color: var(--muted);
}

.grid-2-start {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0.75rem;
  align-items: start;
}

.grid-3 {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 0.75rem;
  align-items: start;
}

.control-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem 0.75rem;
}

.toggle-copy {
  display: grid;
  gap: 0.14rem;
  min-width: 0;
}

.toggle-desc {
  color: var(--muted);
  font-size: 0.74rem;
  font-weight: 400;
  line-height: 1.3;
}

.subsection {
  display: grid;
  gap: 0.55rem;
}
.subsection h3 {
  margin: 0;
  font-size: 0.94rem;
  font-weight: 700;
}
.rec-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
}

.port-add-form {
  display: grid;
  grid-template-columns: auto minmax(10rem, 1fr) auto;
  gap: 0.55rem;
  align-items: center;
}

.client-scope-form {
  display: grid;
  grid-template-columns: minmax(12rem, 1fr) 8.5rem auto;
  gap: 0.55rem;
  align-items: end;
}

.compact-item {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem 0.75rem;
}
.item-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.45rem;
  min-width: 0;
}
.item-meta small { color: var(--muted); font-size: 0.78rem; }
.item-meta code { overflow-wrap: anywhere; }

.btn-compact {
  min-height: 1.85rem;
  padding: 0.32rem 0.68rem;
  font-size: 0.8rem;
}

.ifaces-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr) minmax(0, 1fr);
  gap: 0.75rem;
  align-items: start;
}

.field-label-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  color: var(--muted);
  font-size: 0.76rem;
  font-weight: 500;
  line-height: 1.25;
}

.inline-clear {
  min-height: auto;
  padding: 0.05rem 0.28rem;
  border: 0;
  border-radius: var(--radius-xs);
  background: transparent;
  color: var(--accent);
  font-size: 0.74rem;
  font-weight: 500;
}

.inline-clear:hover:not(:disabled) {
  background: var(--accent-soft);
  color: var(--accent-hover);
}

.field-hint {
  color: var(--muted);
  font-size: 0.74rem;
  line-height: 1.3;
}

.dirty-hint {
  color: var(--warn);
  font-size: 0.78rem;
  font-weight: 500;
}

.wan-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem;
  margin-top: 0.15rem;
}

.chip-toggle {
  min-height: auto;
  padding: 0.2rem 0.52rem;
  cursor: pointer;
}

.chip-toggle:hover:not(:disabled) {
  border-color: color-mix(in srgb, var(--accent) 45%, var(--line-strong));
  color: var(--ink);
}

.chip-toggle.on:hover:not(:disabled) {
  color: var(--ok);
  border-color: color-mix(in srgb, var(--ok) 45%, transparent);
}

.chip-toggle:focus-visible {
  outline: none;
  border-color: var(--accent);
  box-shadow: 0 0 0 3px var(--accent-ring);
}

.chip-toggle:active:not(:disabled) {
  transform: scale(0.97);
}

.chip-icon {
  width: 0.72rem;
  height: 0.72rem;
  flex: 0 0 auto;
}

.bindfix-block {
  display: grid;
  gap: 0.5rem;
}

.auto-profiles-box {
  display: grid;
  gap: 0.55rem;
  padding: 0.68rem 0.85rem;
  border: 1px solid var(--line);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
}

.auto-profiles-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.45rem 0.75rem;
}

.bindfix-block.is-muted {
  opacity: 0.86;
}

.bindfix-title {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.45rem;
}

.bindfix-flags {
  font-size: 0.76rem;
  color: var(--muted);
}

.bindfix-platform-note {
  font-size: 0.74rem;
  color: var(--muted);
}

.bindfix-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.55rem 0.8rem;
}

@media (max-width: 820px) {
  .ifaces-grid,
  .grid-3,
  .grid-2-start {
    grid-template-columns: 1fr;
  }
  .meta-bar,
  .control-row,
  .bindfix-controls {
    align-items: stretch;
  }
}

@media (max-width: 720px) {
  .port-add-form,
  .client-scope-form {
    grid-template-columns: 1fr;
  }
}
</style>
