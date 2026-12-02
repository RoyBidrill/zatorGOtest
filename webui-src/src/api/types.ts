export interface ClientScopeDiagnostics {
  mode?: string
  mask?: number | string
  shift?: number
  max_scope?: number
  scoped_lock_count?: number
  conflicts?: number
  last_seen_scope?: string
  fallback_reason?: string
}

export interface ProfileInfo {
  profile: string | number
  label: string
  description?: string
  current_lock?: string
  max_strategy?: number
  is_fallback?: boolean
  fallback_enabled?: boolean
  is_udp_games?: boolean
  udp_games_enabled?: boolean
  is_dns_desync?: boolean
  dns_desync_enabled?: boolean
}

export interface HealthPayload {
  overall?: string
  zapret2_running?: boolean
  want_running?: boolean
  watchdog?: boolean
  webui_watchdog?: boolean
  fw_hook_present?: boolean
  fw_ensure?: string
  args_present?: boolean
  post_update_verify?: string
  service_warnings?: number
}

export interface StatusPayload {
  zapret2_running?: boolean
  nfqws_want_running?: boolean
  nfqws_watchdog?: boolean
  strategy_locks_status?: string
  auto_mode?: string
  auto_mode_profiles?: number[]
  auto_mode_active_profiles?: number[]
  hostlist_mode?: string
  fwtype?: string
  flowoffload?: string
  tls_blob_mode?: string
  wireguard?: string
  rst_guard?: string
  reasm?: string
  provider?: string
  client_scope?: ClientScopeDiagnostics
  profiles?: ProfileInfo[]
  health?: HealthPayload
  service_warnings?: string[]
  args_present?: boolean
  fw_hook_present?: boolean
  pre_update_backup?: string
  post_update_verify?: string
  post_update_verify_detail?: string
  block_full_restore?: boolean
}

export interface ScopesPayload {
  enabled?: boolean
  warning?: string
  scopes?: string[]
  mask?: string | number
  shift?: number
  max_scope?: number
  mode?: string
}

export interface ClientScopeMapping {
  scope: string
  ip: string
}

export interface ClientScopeMappingsPayload {
  mappings: ClientScopeMapping[]
  max_scope: number
}

export interface CheckDetail {
  text?: string
  state?: string
}

export interface QUICProbeResult {
  offset: number
  count: number
  state: string
  reason: string
  http_code: number
  http_version: string
  bytes: number
  ttfb?: string
  total?: string
  speed?: string
}

export interface QUICProbeSummary {
  ok_count: number
  total_probes: number
  rounds: number
  reason?: string
  details?: QUICProbeResult[]
}

export interface CheckItem {
  label?: string
  target?: string
  verdict?: string
  text?: string
  tls12?: boolean
  tls13?: boolean
  tls12_detail?: CheckDetail
  tls13_detail?: CheckDetail
  download?: CheckDetail
  quic?: QUICProbeSummary
  media?: {
    class?: string
    text?: string
    video_id?: string
    host?: string
    audio_host?: string
    audio_bytes?: number
    video_range_bytes?: number
    video_middle_bytes?: number
    size_16k?: number
    size_64k?: number
    resolver_status?: string
  }
}

export interface CheckPayload {
  results?: CheckItem[]
  message?: string
  profile?: number
  scope?: string
  lock?: string
  zapret2_running?: boolean
  waited_apply?: boolean
  applied?: boolean
  retried?: boolean
}

export interface LockResult {
  ok?: boolean
  previous?: string
  lock?: string
  changed?: boolean
  scope?: string
  profile?: number
  warning?: string
}

export interface TlsBlobSettings {
  current_mode?: string
  current_blob?: string
  available_blobs?: string[]
  quic_blobs?: string[]
  // «профиль -> значение»: "" = как глобальный, fake_default_tls | файл слота
  profile_blobs?: Record<string, string>
  // «профиль -> режим фейков»: classic | clone (нет строки = classic)
  profile_modes?: Record<string, string>
  // «профиль -> SNI клона»: "" = невинный дефолт (www.google.com)
  profile_snis?: Record<string, string>
  // «профиль -> лимит клонов в байтах»: "" = без ограничения (граница ТСПУ 1200)
  profile_sizes?: Record<string, string>
  global_clone_size?: string
}

export interface WgBlobSettings {
  current_blob?: string
  current_repeats?: string
  available_blobs?: string[]
}

export interface WgStateSettings {
  enabled?: boolean
}

export interface FallbackSettings {
  state?: string
  enabled?: boolean
}

export interface UdpGamesSettings {
  enabled?: boolean
  ports?: string
}

export interface WssizeRampSettings {
  enabled: boolean
  mode: 'full' | 'lite'
  scale: number
  googlevideo_ips: number
  googlevideo_ipv4_fresh?: boolean
  googlevideo_generated?: string
  googlevideo_feed_enabled?: boolean
  googlevideo_hosts?: number
  googlevideo_local_ips?: number
  googlevideo_local_collection: 'enabled' | 'disabled' | 'unsupported'
}

export interface ModeSettingData {
  enabled?: boolean
  auto?: boolean
  lua_available?: boolean
  profiles?: number[]
  active_profiles?: number[]
  all_profiles?: number[]
  auto_save?: boolean
  direct_check?: boolean
}

export interface PortInfo {
  full?: string
  user?: string[]
  base?: string
}

export interface PortsSettings {
  tcp?: PortInfo
  udp?: PortInfo
}

export interface RecommendationProfile {
  samples: number
  top: { strategy: number; success_pct: number; samples: number; mode: 'classic' | 'clone' | 'mixed' }[]
  clone_recommended: boolean
  classic_pct: number | null
  clone_pct: number | null
}

export interface Recommendations {
  provider: string
  samples: number
  minimum: 10
  generated_at: number
  status: 'ready' | 'insufficient' | 'unavailable' | 'unknown_provider' | 'stale'
  profiles: Record<string, RecommendationProfile>
}

export interface SupersweepPayload {
  available: boolean
  state: 'idle' | 'starting' | 'running' | 'applying' | 'done' | 'cancelled' | 'interrupted'
  active: boolean
  source: 'none' | 'live' | 'saved'
  started: number
  updated: number
  scope: string
  phase: string
  completed: number
  total: number
  use_wssize?: boolean
  random_order?: boolean
  domain_only?: boolean
  stop_on_first?: boolean
  add_to_custom?: boolean
  custom_added?: boolean
  restarted?: boolean
  notice?: string
  error?: string
  workers: {
    name: string
    label: string
    profile: number
    completed: number
    total: number
    ok: number
    warn: number
    fail: number
    current_strategy: number | null
    current_target: string
    greens: string
    warns: string
    fails?: string
    applied: string
  }[]
  applied: { kind: 'profile' | 'domain'; target: string; strategy: number }[]
  domains: {
    domain: string
    best_strategy: number | null
    verdict: 'ok' | 'warn' | 'fail'
    applied: number | null
  }[]
}

export interface ProviderSettings {
  provider?: string
}

export interface BackupItem {
  name: string
  date?: string
  size?: number
}

export interface BackupsPayload {
  items?: BackupItem[]
}

export interface DomainItem {
  value: string
  strategy?: number
  udp_strategy?: number
  ip?: string
  observed_at?: number
  source?: string
}

export interface GooglevideoAutoLock {
  host: string
  strategy: number
  scope?: string
  askey?: string
  /** seed = фоновый TLS-пробой; learned = живой circular_quality */
  source?: 'seed' | 'learned' | string
}

export interface GooglevideoSeedStatus {
  state?: string
  host_key?: string
  strategy?: number
  last_host?: string
  last_strategy?: number
  last_result?: string
  last_error?: string
  updated_at?: number
  pending?: number
}

export interface DomainsListPayload {
  title?: string
  description?: string
  items?: DomainItem[]
  is_custom_rkn?: boolean
  max_strategy?: number
  max_udp_strategy?: number
  collection?: string
  /** Per-SNI (sn-*) auto-locks for profile 2 */
  auto_locks?: GooglevideoAutoLock[]
  auto_locks_enabled?: boolean
  seed?: GooglevideoSeedStatus
}

export interface ApplyResult {
  restarted?: boolean
  restart_required?: boolean
  apply_required?: boolean
  id?: number
  moved?: number
  dropped?: number
  added?: number
  skipped?: string
  name?: string
  provider?: string
  duplicate?: boolean
  check?: CheckPayload
}

export interface UpdateCheckResult {
  update_available: boolean
  release?: string
  latest_zator_date?: string
  latest_webui_date?: string
  checked_at?: string
  error?: string
}

export interface DomainsImportResult {
  added?: number
  duplicates?: number
  skipped?: number
}

export interface VersionInfo {
  zapret2_version: string
  zapret2_source?: 'fork' | 'official' | ''
  zapret2_arch?: string
  zator_version: string
  zator_date: string
  webui_version: string
  webui_date: string
  tracking: string
  update_available: boolean
  latest_release: string
  latest_zator_date: string
  latest_webui_date: string
  config_date: string
  config_default_date: string
  config_update_pending: boolean
}

export interface ValueSetting {
  state?: string
  value?: string
}

export interface IfaceInfo {
  name: string
  up?: boolean
  addrs?: string[]
  kind?: string
}

export interface KeeneticBindfixStatus {
  mode: 'auto' | '1' | '0' | string
  effective: boolean
  reason?: string
  wan_count?: number
  pbr_rules?: boolean
  keenetic?: boolean
}

export interface IfacesSettings {
  wan?: string
  lan?: string
  wan6?: string
  wan_list?: string[]
  wan6_list?: string[]
  suggested?: {
    wan?: string
    wan6?: string
    lan?: string
    wan_list?: string[]
    wan6_list?: string[]
    source?: string
  }
  available?: IfaceInfo[]
  needs_autodetect?: boolean
  keenetic?: boolean
  bindfix?: KeeneticBindfixStatus
}

export type MetricsMode = '' | 'off' | 'basic' | 'full'
export type MetricsEffectiveMode = 'off' | 'basic' | 'full'

export interface MetricsSettings {
  mode: MetricsMode
  effective_mode: MetricsEffectiveMode
  default_mode: MetricsEffectiveMode
  interval_sec: number
  default_interval_sec: number
  bg_history: boolean
  lua_ready: boolean
  restart_required: boolean
  auth_required: boolean
}

export interface MetricsSystemStats {
  available: boolean
  cpu_pct: number
  softirq_pct: number
  num_cpu: number
  load1: number
  load5: number
  load15: number
  mem_total_b: number
  mem_used_b: number
  mem_avail_b: number
  mem_pct: number
  swap_total_b: number
  swap_used_b: number
}

export interface MetricsProcessStat {
  running: boolean
  pid: number
  cpu_pct: number
  rss_b: number
  uptime_sec: number
  heap_b?: number
  mem_limit_b?: number
}

export interface MetricsProcessesStats {
  zator: MetricsProcessStat
  nfqws2: MetricsProcessStat
}

export interface MetricsIfaceStat {
  name: string
  kind: 'wan' | 'lan' | 'vpn' | 'other' | string
  up: boolean
  rx_bps: number
  tx_bps: number
  rx_pps: number
  tx_pps: number
  rx_drops: number
  tx_drops: number
  rx_bytes: number
  tx_bytes: number
}

export interface MetricsNetworkStats {
  available: boolean
  selected: string
  wan: string
  wans?: string[]
  lan: string
  interfaces: MetricsIfaceStat[]
}

export interface MetricsNFQueueStats {
  available: boolean
  qnum: number
  packets: number
  pps: number
  queue_len: number
  queue_dropped: number
  user_dropped: number
}

export interface MetricsConntrackStats {
  available: boolean
  count: number
  max: number
  pct: number
}

export interface MetricsStorageStats {
  available: boolean
  tmp_free_b: number
  tmp_total_b: number
  flash_free_b: number
  flash_total_b: number
}

export interface MetricsAnomaly {
  code: 'nfq_drops' | 'conntrack_high' | 'wan_no_nfq' | 'tmp_low' | 'lua_not_loaded' | string
  severity: 'warn' | 'danger' | 'info' | string
  message: string
}

export interface MetricsHistoryPoint {
  t: number
  rx: number
  tx: number
  pps: number
  cpu: number
  softirq: number
  mem: number
}

export interface MetricsDPIProfileStat {
  profile: number
  hits: number
  desynced: number
  excluded: number
  last_strategy: number
}

export interface MetricsDPIDomainEvent {
  ts: number
  host: string
  profile: number
  proto: string
  strategy: number
  action: 'desync' | 'direct' | 'excluded' | 'disabled' | 'auto' | string
  event: 'ok' | 'rst_drop' | 'stall' | 'tls_alert' | 'h2_err' | 'block_page' | 'dpi_stub' | string
  count?: number
  lock_source?: 'domain' | 'pop' | 'profile' | 'auto' | 'default' | string
  client_ip?: string
  client_scope?: string
}

export interface MetricsAutoLockedStats {
  learned: number
  seed: number
}

export interface MetricsDPISnapshot {
  available: boolean
  lua_ready: boolean
  stale: boolean
  updated_at: number
  last_sni: string
  client_ip_postnat?: boolean
  counters: Record<string, number>
  profiles: MetricsDPIProfileStat[]
  domains: MetricsDPIDomainEvent[]
  auto_locked: MetricsAutoLockedStats
}

export interface MetricsSnapshot {
  mode: MetricsMode
  effective_mode: MetricsEffectiveMode
  interval_sec: number
  bg_history: boolean
  ts: number
  system: MetricsSystemStats
  processes: MetricsProcessesStats
  network: MetricsNetworkStats
  nfqueue: MetricsNFQueueStats
  conntrack: MetricsConntrackStats
  storage: MetricsStorageStats
  anomalies: MetricsAnomaly[]
  history: MetricsHistoryPoint[]
  dpi?: MetricsDPISnapshot
}

export interface TelemetrySettings {
  decided: boolean
  enabled: boolean
  configured: boolean
}

export interface StatePayload {
  auth_required?: boolean
  status: StatusPayload
  version: VersionInfo
  scopes: ScopesPayload
  tls_blob: TlsBlobSettings
  wg_blob: WgBlobSettings
  wg_state: WgStateSettings
  fallback: FallbackSettings
  udp_games: UdpGamesSettings
  wssize_ramp: WssizeRampSettings
  auto_mode: ModeSettingData
  hostlist: ModeSettingData
  rst_guard: ModeSettingData
  reasm: ModeSettingData
  dns_desync: ModeSettingData
  ports: PortsSettings
  provider: ProviderSettings
  telemetry: TelemetrySettings
  metrics?: MetricsSettings
  fwtype?: ValueSetting
  flowoffload?: ValueSetting
  ifaces?: IfacesSettings
  client_scope?: ScopesPayload
  nfqws2_errors?: { available?: boolean; content?: string; path?: string; lines?: number; suppressed_conntrack?: number }
  backups: BackupsPayload
}

export interface H3CurlStatus {
  found?: boolean
  path?: string
  arch?: string
  managed?: boolean
}

export interface CustomBlockInfo {
  block: string
  label: string
  profiles: string
  transport: 'tcp' | 'udp' | 'both' | string
}

export interface CustomStrategy {
  id: number
  block: string
  spec: string
  enabled: boolean
  comment: string
  assigned: string
}

export interface CustomListPayload {
  blocks?: CustomBlockInfo[]
  strategies?: CustomStrategy[]
}

export interface CustomImportResult {
  added?: number
  dups?: number
  skipped?: number
  failed?: number
  errors?: { line: string; reason: string }[]
  notes?: string[]
  total?: number
  limit?: number
  apply_required?: boolean
}

export interface CustomBlobInfo {
  id: number
  name: string
  file: string
  comment: string
  refs: number
}

export interface SniProfileInfo {
  id: string
  title: string
  pin?: string
  pool?: string
  set?: string
  policy?: string
  effective?: string[]
}

export interface SniSetInfo {
  name: string
  origin: 'user' | 'zator'
  domains: string[]
}

export interface SniState {
  profiles?: SniProfileInfo[]
  sets?: SniSetInfo[]
}

export interface CustomBlobsPayload {
  dir?: string
  blobs?: CustomBlobInfo[]
  files?: string[]
  stock?: string[]
  config_dirty?: boolean
  sni?: SniState | null
}

export interface ZapretRelease {
  source: 'fork' | 'official'
  version: string
  tag: string
  name?: string
  published_at?: string
  prerelease?: boolean
  url?: string
}

export interface ZapretReleasesPayload {
  installed: {
    version: string
    source: 'fork' | 'official' | ''
    arch: string
  }
  platform_arch?: string
  embedded?: boolean
  default_source?: 'fork' | 'official'
  fork: ZapretRelease[]
  official: ZapretRelease[]
  errors?: Record<string, string>
  checked_at?: string
  cached?: boolean
}

export interface ZapretSwitchResult {
  ok: boolean
  version: string
  source: 'fork' | 'official'
  arch: string
  skipped?: boolean
  restarted?: boolean
}

export type BlockcheckState =
  | 'idle'
  | 'stopping_zapret'
  | 'running'
  | 'restoring_zapret'
  | 'done'
  | 'cancelled'
  | 'error'

export interface BlockcheckStatus {
  state: BlockcheckState
  running: boolean
  installing?: boolean
  installed: boolean
  bash_found: boolean
  z4r_ready: boolean
  standard_ready: boolean
  has_http_list: boolean
  has_quic_list: boolean
  script_path: string
  summary_path: string
  source_url?: string
  target?: string
  preset?: string
  http: boolean
  tls12: boolean
  tls13: boolean
  http3: boolean
  started_at?: number
  updated_at?: number
  elapsed_sec: number
  eta_sec?: number | null
  progress_done: number
  progress_total: number
  percent: number
  log_path?: string
  log_tail?: string[]
  summary?: string
  summary_mtime?: number
  error?: string
  sweep_running: boolean
}

export interface BlockcheckStartPayload {
  target: string
  preset: 'z4r' | 'standard'
  http: boolean
  tls12: boolean
  tls13: boolean
  http3: boolean
}

export interface BlockcheckInstallResult {
  ok: boolean
  script_installed: boolean
  standard_files: number
  source: string
  ref: string
  offline?: boolean
  warning?: string
}

export interface AutorotationLockItem {
  host: string
  strategy: number
  scope: string
  askey: string
  profile: number
  source: string
}

export interface AutorotationAutoEvent {
  ts: number
  host: string
  profile: number
  strategy: number
  next_strategy?: number
  event: string
  reason?: string
  count?: number
}

export interface AutorotationProbeEntry {
  ts: number
  askey: string
  profile: number
  hostkey: string
  host: string
  strategy: number
  status: 'OK' | 'FAIL' | 'ERROR' | string
  duration_ms: number
  error?: string
}

export interface BgProbeActive {
  askey: string
  profile: number
  hostkey: string
  host: string
  attempt: number
  total: number
  strategy: number
  started_at: number
}

export interface BgProbeSnapshot {
  enabled: boolean
  active?: BgProbeActive
  queue_len: number
  queue?: string[]
}

export interface AutorotationPayload {
  ok: boolean
  ready: boolean
  auto_mode: boolean
  active_profiles: number[]
  auto_mode_profiles: number[]
  auto_save?: boolean
  auto_locks_enabled: boolean
  gv_pop_locks_enabled?: boolean
  direct_check?: boolean
  bg_probe_enabled?: boolean
  bg_probe?: BgProbeSnapshot
  metrics_mode: string
  metrics_configured_mode: string
  lua_ready: boolean
  zapret2_running: boolean
  validator_running: boolean
  dpi_available: boolean
  stale: boolean
  updated_at: number
  counters: Record<string, number>
  locks: AutorotationLockItem[]
  blocked?: AutorotationBlockItem[]
  auto_events: AutorotationAutoEvent[]
  probes: AutorotationProbeEntry[]
}

export interface AutorotationBlockItem {
  askey: string
  profile: number
  scope: string
  host: string
  strategy: number
}
