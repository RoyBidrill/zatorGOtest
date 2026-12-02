import { api, downloadBlob, formBody } from './client'
import type {
  ApplyResult, BackupsPayload, BlockcheckInstallResult, BlockcheckStartPayload, BlockcheckStatus, CheckPayload,
  ClientScopeMappingsPayload, DomainsImportResult, DomainsListPayload,
  FallbackSettings, IfacesSettings, KeeneticBindfixStatus, LockResult, MetricsSettings, MetricsSnapshot, ModeSettingData, PortInfo, PortsSettings, ProfileInfo, ProviderSettings,
  ScopesPayload, StatePayload, StatusPayload, TlsBlobSettings, UdpGamesSettings, UpdateCheckResult,
  WgBlobSettings, WgStateSettings, Recommendations, SupersweepPayload, TelemetrySettings, WssizeRampSettings,
} from './types'

export const fetchStatus = (scope: string) =>
  api<StatusPayload>(`/api/status?scope=${encodeURIComponent(scope)}`)

export const fetchState = (scope: string) =>
  api<StatePayload>(`/api/state?scope=${encodeURIComponent(scope)}`)

export const fetchMetrics = (opts: { iface?: string; lease?: boolean; signal?: AbortSignal } = {}) => {
  const q = new URLSearchParams()
  if (opts.iface) q.set('iface', opts.iface)
  if (opts.lease === false) q.set('lease', '0')
  const qs = q.toString()
  return api<MetricsSnapshot>(qs ? `/api/metrics?${qs}` : '/api/metrics', {
    signal: opts.signal,
    timeoutMs: 15_000,
  })
}

export const fetchRecommendations = (signal?: AbortSignal) =>
  api<Recommendations>('/api/settings?setting=recommendations', { signal })

export const fetchSupersweep = (signal?: AbortSignal) =>
  api<SupersweepPayload>('/api/settings?setting=supersweep', { signal })

export const supersweepStart = (opts: {
  scope?: string
  domain?: string
  tls_pref?: string
  quick_profile?: number
  address?: string
  include_quic?: boolean
  quic_rounds?: number
  use_wssize?: boolean
  random_order?: boolean
  domain_only?: boolean
  stop_on_first?: boolean
  add_to_custom?: boolean
} = {}) => {
  const body: Record<string, string> = { setting: 'supersweep', value: 'start' }
  if (opts.scope) body.scope = opts.scope
  if (opts.domain?.trim()) body.domain = opts.domain.trim()
  if (opts.tls_pref) body.tls_pref = opts.tls_pref
  if (opts.quick_profile) body.quick_profile = String(opts.quick_profile)
  if (opts.address?.trim()) body.address = opts.address.trim()
  if (opts.include_quic) body.include_quic = '1'
  if (opts.quic_rounds) body.quic_rounds = String(opts.quic_rounds)
  if (opts.use_wssize !== undefined) body.use_wssize = opts.use_wssize ? '1' : '0'
  if (opts.random_order !== undefined) body.random_order = opts.random_order ? '1' : '0'
  if (opts.domain_only !== undefined) body.domain_only = opts.domain_only ? '1' : '0'
  if (opts.stop_on_first !== undefined) body.stop_on_first = opts.stop_on_first ? '1' : '0'
  if (opts.add_to_custom !== undefined) body.add_to_custom = opts.add_to_custom ? '1' : '0'
  return api<{ ok: boolean; started?: boolean }>('/api/settings', formBody(body))
}

export const supersweepCancel = () =>
  api<{ ok: boolean; cancelled?: boolean }>('/api/settings',
    formBody({ setting: 'supersweep', value: 'cancel' }))

export const fetchScopes = () => api<ScopesPayload>('/api/scopes')

export const fetchClientScopes = () => api<ClientScopeMappingsPayload>('/api/client-scopes')

export const updateClientScope = (action: 'add' | 'remove', ip: string, scope = '') =>
  api<ApplyResult>('/api/client-scopes', formBody({ action, ip, scope }))

export const setLock = (profile: string, strategy: number, scope: string) =>
  api<LockResult>('/api/set-lock',
    formBody({ profile, strategy, scope }))

export const clearLock = (profile: string, scope: string) =>
  api<LockResult>('/api/clear-lock',
    formBody({ profile, scope }))

export const serviceAction = (action: 'start' | 'stop' | 'restart') =>
  api<Record<string, never>>('/api/service', formBody({ action }))

export const runCheck = () =>
  api<CheckPayload>('/api/check', { method: 'POST' })

export const profileCheck = (
  profile: string,
  scope: string,
  opts: { waitApply?: boolean; expectLock?: string } = {},
) =>
  api<CheckPayload>('/api/check',
    formBody({
      profile,
      scope,
      wait_apply: opts.waitApply ? '1' : undefined,
      expect_lock: opts.expectLock || undefined,
    }))

export const fetchTlsBlobSettings = () =>
  api<TlsBlobSettings>('/api/settings')

export const fetchSetting = {
  wg_blob: () => api<WgBlobSettings>('/api/settings?setting=wg_blob'),
  wg_state: () => api<WgStateSettings>('/api/settings?setting=wg_state'),
  fallback: () => api<FallbackSettings>('/api/settings?setting=fallback'),
  'udp-games': () => api<UdpGamesSettings>('/api/settings?setting=udp-games'),
  auto_mode: () => api<ModeSettingData>('/api/settings?setting=auto_mode'),
  hostlist: () => api<ModeSettingData>('/api/settings?setting=hostlist'),
  rst_guard: () => api<ModeSettingData>('/api/settings?setting=rst_guard'),
  reasm: () => api<ModeSettingData>('/api/settings?setting=reasm'),
  dns_desync: () => api<ModeSettingData>('/api/settings?setting=dns_desync'),
  ports: () => api<PortsSettings>('/api/settings?setting=ports'),
  provider: () => api<ProviderSettings>('/api/settings?setting=provider'),
  telemetry: () => api<TelemetrySettings>('/api/settings?setting=telemetry'),
  metrics: () => api<MetricsSettings>('/api/settings?setting=metrics'),
  update_check: () => api<UpdateCheckResult>('/api/settings?setting=update_check'),
  wssize_ramp: () => api<WssizeRampSettings>('/api/settings?setting=wssize_ramp'),
  ifaces: () => api<IfacesSettings>('/api/settings?setting=ifaces'),
  keenetic_bindfix: () => api<KeeneticBindfixStatus>('/api/settings?setting=keenetic_bindfix'),
}

export const registerStrategy = (opts: {
  profile: string
  desync: string
  lock?: boolean
  scope?: string
  restart?: boolean
}) =>
  api<ApplyResult & { strategy?: number; max_strategy?: number; locked?: boolean; profile?: number }>(
    '/api/settings',
    formBody({
      setting: 'strategy_register',
      profile: opts.profile,
      desync: opts.desync,
      lock: opts.lock ? '1' : '0',
      scope: opts.scope || 'default',
      restart: opts.restart === false ? '0' : '1',
    }))

export const uploadBlob = async (opts: {
  kind: 'tls' | 'wg'
  name: string
  file: Blob
  select?: boolean
  restart?: boolean
}) => {
  const q = new URLSearchParams({
    kind: opts.kind,
    name: opts.name,
  })
  if (opts.select) q.set('select', '1')
  if (opts.restart === false) q.set('restart', '0')
  return api<ApplyResult & { name?: string; kind?: string; available_blobs?: string[]; selected?: boolean }>(
    `/api/blob-upload?${q}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: opts.file,
    })
}

export const applySetting = {
  tls_blob: (value: string) =>
    api<ApplyResult>('/api/settings', formBody({ setting: 'tls_blob', value })),
  tls_blob_profile: (profile: string, value: string) =>
    api<ApplyResult>('/api/settings', formBody({ setting: 'tls_blob_profile', profile, value })),
  fake_mode: (profile: string, value: string) =>
    api<ApplyResult>('/api/settings', formBody({ setting: 'fake_mode', profile, value })),
  sni_override: (profile: string, value: string) =>
    api<ApplyResult>('/api/settings', formBody({ setting: 'sni_override', profile, value })),
  clone_size: (profile: string, value: string) =>
    api<ApplyResult>('/api/settings', formBody({ setting: 'clone_size', profile, value })),
  clone_size_global: (value: string) =>
    api<ApplyResult>('/api/settings', formBody({ setting: 'clone_size_global', value })),
  wg_blob: (value: string, restart: boolean) =>
    api<ApplyResult>('/api/settings',
      formBody(restart ? { setting: 'wg_blob', value } : { setting: 'wg_blob', value, restart: '0' })),
  wg_repeats: (value: number, restart: boolean) =>
    api<ApplyResult>('/api/settings',
      formBody(restart ? { setting: 'wg_repeats', value } : { setting: 'wg_repeats', value, restart: '0' })),
  wg_state: (enabled: boolean, restart: boolean) =>
    api<ApplyResult>('/api/settings',
      formBody(restart
        ? { setting: 'wg_state', value: enabled ? '1' : '0' }
        : { setting: 'wg_state', value: enabled ? '1' : '0', restart: '0' })),
  fallback_state: (enabled: boolean) =>
    api<ApplyResult>('/api/settings',
      formBody({ setting: 'fallback_state', value: enabled ? '1' : '0' })),
  udp_games_state: (enabled: boolean) =>
    api<ApplyResult>('/api/settings',
      formBody({ setting: 'udp_games_state', value: enabled ? '1' : '0' })),
  mode_state: (postKey: string, enabled: boolean, extra?: Record<string, string>) =>
    api<ApplyResult>('/api/settings',
      formBody({ setting: postKey, value: enabled ? '1' : '0', ...(extra || {}) })),
  auto_mode_profiles: (profiles: number[]) =>
    api<ApplyResult & { profiles?: number[]; active_profiles?: number[]; enabled?: boolean }>(
      '/api/settings',
      formBody({ setting: 'auto_mode_profiles', profiles: profiles.join(',') })),
  auto_mode_direct: (enabled: boolean) =>
    api<ApplyResult & { enabled?: boolean; direct_check?: boolean; profiles?: number[]; active_profiles?: number[] }>(
      '/api/settings',
      formBody({ setting: 'auto_mode_direct', value: enabled ? '1' : '0' })),
  ports_add: (proto: string, value: string) =>
    api<ApplyResult & { added: number }>('/api/settings',
      formBody({ setting: 'ports_add', proto, value })),
  ports_remove: (proto: string, value: string) =>
    api<ApplyResult>('/api/settings',
      formBody({ setting: 'ports_remove', proto, value })),
  provider_set: (name: string, city: string) =>
    api<Record<string, never>>('/api/settings',
      formBody({ setting: 'provider_set', name, city })),
  provider_redetect: () =>
    api<ApplyResult>('/api/settings',
      formBody({ setting: 'provider_redetect' })),
  telemetry_consent: (enabled: boolean) =>
    api<{ ok: boolean; enabled: boolean; configured: boolean; sent: boolean; send_error?: boolean }>(
      '/api/settings', formBody({ setting: 'telemetry_consent', value: enabled ? '1' : '0' })),
  wssize_ramp: (settings: WssizeRampSettings) =>
    api<ApplyResult & WssizeRampSettings>('/api/settings',
      formBody({ setting: 'wssize_ramp', value: settings.enabled ? '1' : '0',
        mode: settings.mode, scale: String(settings.scale) })),
  wssize_refresh_ips: () =>
    api<ApplyResult & { ipv4_status?: string; ipv4_count?: number; ipv4_generated?: string; ipv4_error?: string; sni_hosts_added?: number; sni_resolved_ips?: number; local_ips?: number }>(
      '/api/settings', formBody({ setting: 'wssize_ramp', refresh_ips: '1' })),
  ifaces: (opts: { lan: string; wan: string; wan6?: string; wan6_clear?: boolean } | { action: 'redetect' }) => {
    if ('action' in opts) {
      return api<ApplyResult & IfacesSettings>('/api/settings', formBody({ setting: 'ifaces', action: opts.action }))
    }
    const payload: Record<string, string> = { setting: 'ifaces', action: 'set', lan: opts.lan, wan: opts.wan }
    if (opts.wan6 !== undefined && opts.wan6 !== '') {
      payload.wan6 = opts.wan6
    } else if (opts.wan6_clear) {
      payload.wan6_clear = '1'
    }
    return api<ApplyResult & IfacesSettings>('/api/settings', formBody(payload))
  },
  keenetic_bindfix: (value: 'auto' | '1' | '0') =>
    api<ApplyResult & KeeneticBindfixStatus>('/api/settings', formBody({ setting: 'keenetic_bindfix', value })),
  metrics: (opts: { mode?: string; interval_sec?: number; bg_history?: boolean }) => {
    const body: Record<string, string> = { setting: 'metrics' }
    if (opts.mode !== undefined) body.mode = opts.mode
    if (opts.interval_sec !== undefined) body.interval_sec = String(opts.interval_sec)
    if (opts.bg_history !== undefined) body.bg_history = opts.bg_history ? '1' : '0'
    return api<ApplyResult & MetricsSettings & { settings?: MetricsSettings }>('/api/settings', formBody(body))
  },
}

export const fetchDomainsList = (list: string, scope = 'default') =>
  api<DomainsListPayload>(`/api/domains?${new URLSearchParams({ list, scope })}`)

const domainsPost = (body: Record<string, string>) =>
  api<ApplyResult & DomainsImportResult>('/api/domains', formBody(body))

export const domains = {
  add: (list: string, domain: string, scope = 'default') =>
    domainsPost({ list, action: 'add', domain, scope }),
  remove: (list: string, domain: string, scope = 'default') =>
    domainsPost({ list, action: 'remove', domain, scope }),
  rename: (list: string, domain: string, new_domain: string, scope = 'default') =>
    domainsPost({ list, action: 'rename', domain, new_domain, scope }),
  import: (list: string, domain: string, scope = 'default') =>
    domainsPost({ list, action: 'import', domain, scope }),
  clear: (list: string, scope = 'default') => domainsPost({ list, action: 'clear', scope }),
  refresh: (list: string, scope = 'default') =>
    domainsPost({ list, action: 'refresh', scope }),
  remove_auto_lock: (host: string, scope = 'default') =>
    api<ApplyResult & { ok: boolean; removed?: boolean }>('/api/domains',
      formBody({ list: 'googlevideo', action: 'remove_auto_lock', host, scope })),
  clear_auto_locks: (lockScope = '') =>
    api<ApplyResult & { ok: boolean; removed?: number }>('/api/domains',
      formBody({
        list: 'googlevideo',
        action: 'clear_auto_locks',
        ...(lockScope ? { lock_scope: lockScope } : {}),
      })),
  set_auto_locks_enabled: (enabled: boolean) =>
    api<ApplyResult & { ok: boolean; auto_locks_enabled: boolean }>('/api/domains',
      formBody({ list: 'googlevideo', action: 'set_auto_locks_enabled', value: enabled ? '1' : '0' })),
  check: (domain: string) =>
    api<ApplyResult>('/api/domains',
      formBody({ list: 'custom_rkn', action: 'check', domain })),
  set_strategy: (domain: string, strategy: string, scope = 'default', proto?: 'tls' | 'udp') =>
    domainsPost({ list: 'custom_rkn', action: 'set_strategy', domain, strategy, scope, ...(proto ? { proto } : {}) }),
  clear_strategy: (domain: string, scope = 'default', proto?: 'tls' | 'udp') =>
    domainsPost({ list: 'custom_rkn', action: 'clear_strategy', domain, scope, ...(proto ? { proto } : {}) }),
}

export const logout = () => api<{ ok: boolean }>('/api/logout', formBody({}))

export const fetchBackups = () => api<BackupsPayload>('/api/backups')

export const backups = {
  create: () => api<{ name: string }>('/api/backups', formBody({ action: 'create' })),
  delete: (name: string) => api<Record<string, never>>('/api/backups', formBody({ action: 'delete', name })),
  restore: (name: string, mode: 'full' | 'smart' | 'lists' = 'full') =>
    api<{ ok: boolean; name: string; files?: number; restarted?: boolean }>(
      '/api/backups', formBody({ action: 'restore', name, mode })),
  downloadUrl: (name: string) => `/api/backups?action=download&name=${encodeURIComponent(name)}`,
  download: (name: string) => downloadBlob(
    `/api/backups?action=download&name=${encodeURIComponent(name)}`,
    name.endsWith('.tar') || name.endsWith('.tgz') || name.endsWith('.gz') ? name : `${name}.tar`,
  ),
  upload: (file: File) => api<{ name: string }>(
    `/api/backups?action=upload&name=${encodeURIComponent(file.name)}`,
    { method: 'POST', headers: { 'Content-Type': 'application/x-tar' }, body: file }),
}

import type {
  CustomBlobsPayload, CustomImportResult, CustomListPayload, H3CurlStatus,
  ZapretReleasesPayload, ZapretSwitchResult,
} from './types'

export const fetchZapretReleases = (refresh = false) =>
  api<ZapretReleasesPayload>(
    refresh ? '/api/settings?setting=zapret_releases&refresh=1' : '/api/settings?setting=zapret_releases',
  )

export const switchZapretVersion = (source: 'fork' | 'official', version: string, force = false) =>
  api<ZapretSwitchResult>(
    '/api/settings',
    formBody(
      force
        ? { setting: 'zapret_version', source, version, force: '1' }
        : { setting: 'zapret_version', source, version },
    ),
  )

export const fetchH3Curl = (signal?: AbortSignal) =>
  api<H3CurlStatus>('/api/settings?setting=h3_curl', { signal })

export const h3CurlAction = (action: 'install' | 'update' | 'remove') =>
  api<H3CurlStatus & { ok?: boolean }>('/api/settings', formBody({ setting: 'h3_curl', action }))

export const fetchCustomStrats = (block = '', signal?: AbortSignal) =>
  api<CustomListPayload>(block ? `/api/custom?${new URLSearchParams({ block })}` : '/api/custom', { signal })

export const customStratsPost = (body: Record<string, string>) =>
  api<ApplyResult & CustomImportResult>('/api/custom', formBody(body))

export const customStrats = {
  add: (block: string, value: string, comment: string) =>
    customStratsPost({ action: 'add', block, value, comment }),
  edit: (id: string, block: string, value: string, comment: string) =>
    customStratsPost({ action: 'edit', id, block, value, comment }),
  enable: (id: string, enabled: boolean) =>
    customStratsPost({ action: 'enable', id, value: enabled ? '1' : '0' }),
  remove: (id: string) => customStratsPost({ action: 'delete', id }),
  import: (block: string, text: string) => customStratsPost({ action: 'import', block, text }),
  apply: (restart = true) =>
    customStratsPost(restart ? { action: 'apply' } : { action: 'apply', restart: '0' }),
}

export const fetchCustomBlobs = (signal?: AbortSignal) =>
  api<CustomBlobsPayload>('/api/blobs', { signal })

export const customBlobsPost = (body: Record<string, string>) =>
  api<ApplyResult & { renamed?: boolean }>('/api/blobs', formBody(body))

export const customBlobs = {
  add: (name: string, file: string, comment: string) =>
    customBlobsPost({ action: 'add', value: name, file, comment }),
  edit: (id: string, name: string, file: string, comment: string) =>
    customBlobsPost({ action: 'edit', id, value: name, file, comment }),
  remove: (id: string) => customBlobsPost({ action: 'delete', id }),
  apply: (restart = true) =>
    customBlobsPost(restart ? { action: 'apply' } : { action: 'apply', restart: '0' }),
}

export const customBlobsUpload = (name: string, data: ArrayBuffer) =>
  api<{ ok?: boolean; file?: string; created?: number | null; apply_required?: boolean }>(
    `/api/blobs?action=upload&name=${encodeURIComponent(name)}`,
    { method: 'POST', body: data, headers: { 'Content-Type': 'application/octet-stream' } },
  )

export const sni = {
  pin: (profile: string, domain: string) =>
    customBlobsPost({ action: 'sni_pin', profile, value: domain }),
  assignSet: (profile: string, name: string) =>
    customBlobsPost({ action: 'sni_pool_assign', profile, value: name }),
  customList: (profile: string, list: string) =>
    customBlobsPost({ action: 'sni_pool_custom', profile, list }),
  clearPool: (profile: string) =>
    customBlobsPost({ action: 'sni_pool_clear', profile }),
  policy: (profile: string, value: string) =>
    customBlobsPost({ action: 'sni_pool_policy', profile, value }),
  writeSet: (name: string, list: string) =>
    customBlobsPost({ action: 'sni_set_write', name, list }),
  deleteSet: (name: string) =>
    customBlobsPost({ action: 'sni_set_delete', name }),
}

export const blockcheck = {
  status: (signal?: AbortSignal) => api<BlockcheckStatus>('/api/blockcheck', { signal }),
  start: (payload: BlockcheckStartPayload) =>
    api<{ ok: boolean; started?: boolean }>('/api/blockcheck', formBody({
      action: 'start',
      target: payload.target.trim(),
      preset: payload.preset,
      http: payload.http ? '1' : '0',
      tls12: payload.tls12 ? '1' : '0',
      tls13: payload.tls13 ? '1' : '0',
      http3: payload.http3 ? '1' : '0',
    })),
  cancel: () =>
    api<{ ok: boolean; cancelled?: boolean }>('/api/blockcheck', formBody({ action: 'cancel' })),
  install: () =>
    api<BlockcheckInstallResult>('/api/blockcheck', formBody({ action: 'install' })),
  download: () => downloadBlob('/api/blockcheck?action=download', 'blockcheck2_summary.txt'),
}

export const autorotation = {
  status: (touch = true, signal?: AbortSignal) =>
    api<import('./types').AutorotationPayload>(`/api/autorotation?touch=${touch ? '1' : '0'}`, { signal }),
  removeLock: (askey: string, scope: string, host: string) =>
    api<{ ok: boolean; removed: boolean }>('/api/autorotation', formBody({
      action: 'remove_lock',
      askey,
      scope,
      host,
    })),
  clearLocks: (askey = '', scope = '') =>
    api<{ ok: boolean; removed: number }>('/api/autorotation', formBody({
      action: 'clear_locks',
      askey,
      scope,
    })),
  blockStrategy: (askey: string, host: string, strategy: number, scope = 'default') =>
    api<{ ok: boolean; removed: boolean }>('/api/autorotation', formBody({
      action: 'block_strategy',
      askey,
      host,
      strategy: String(strategy),
      scope,
    })),
  clearBlocks: (askey = '', scope = '', host = '', strategy?: number) =>
    api<{ ok: boolean; removed: number }>('/api/autorotation', formBody({
      action: 'clear_blocks',
      askey,
      scope,
      host,
      ...(strategy !== undefined ? { strategy: String(strategy) } : {}),
    })),
  setBgProbe: (enabled: boolean) =>
    api<{ ok: boolean; bg_probe_enabled: boolean; bg_probe?: import('./types').BgProbeSnapshot }>('/api/autorotation', formBody({
      action: 'set_bg_probe',
      enabled: enabled ? '1' : '0',
    })),
}

export type { ProfileInfo, PortInfo }
