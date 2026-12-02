<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { domains, fetchClientScopes, serviceAction } from '../../api/endpoints'
import type { ClientScopeMapping, MetricsDPIDomainEvent, MetricsDPIProfileStat } from '../../api/types'
import { isProfileDisabled } from '../../gating'
import {
  displayedDomains,
  domainsPaused,
  effectiveMetricsMode,
  formatBytes,
  formatCount,
  formatRate,
  formatRelativeTime,
  formatUptime,
  metricsSnapshot,
  pollMetricsNow,
  selectedIface,
  setSelectedIface,
  switchMetricsMode,
  toggleDomainsPause,
} from '../../stores/metrics'
import { ifacesSettings, modeSettings } from '../../stores/settings'
import { authRequired, refreshAll, scope, scopes, status, statusCheck, statusCheckAt, statusCheckRan } from '../../stores/status'
import { restartSuffix, showToast } from '../../stores/toast'
import Icon from '../ui/Icon.vue'
import ClientScopeModal from './ClientScopeModal.vue'
import RowActionsMenu from './RowActionsMenu.vue'

type InspectorTab = 'domains' | 'dpi' | 'resources'

const router = useRouter()
const activeTab = ref<InspectorTab>(effectiveMetricsMode.value === 'full' ? 'domains' : 'dpi')
const searchQuery = ref('')
const profileFilter = ref('all')
const eventFilter = ref('all')
const domainsCollapsed = ref(false)
const domainsPage = ref(1)
const domainsPageSize = ref(15)
const rowBusy = ref('')

const clientMappings = ref<ClientScopeMapping[]>([])
const clientMaxScope = ref(255)
const menuFrozenDomains = ref<MetricsDPIDomainEvent[] | null>(null)
const activeMenuRow = ref<(MetricsDPIDomainEvent & { count: number }) | null>(null)
const activeMenuAnchor = ref<HTMLElement | null>(null)
const scopeModalOpen = ref(false)
const scopeModalIP = ref('')
const scopeModalActive = ref('')

const menuOpen = computed(() => Boolean(activeMenuRow.value && activeMenuAnchor.value))

async function loadClientMappings() {
  try {
    const data = await fetchClientScopes()
    clientMappings.value = data.mappings || []
    if (data.max_scope && data.max_scope > 0) {
      clientMaxScope.value = data.max_scope
    }
  } catch {
    // список client scopes необязателен для старых сборок
  }
}

onMounted(() => {
  if (effectiveMetricsMode.value === 'full') {
    void loadClientMappings()
  }
})

watch(effectiveMetricsMode, (next, prev) => {
  if (next === prev) return
  if (next === 'full') {
    void loadClientMappings()
  } else {
    closeRowMenu()
  }
  if (activeTab.value === 'resources') return
  activeTab.value = next === 'full' ? 'domains' : 'dpi'
})

watch([activeTab, domainsCollapsed], ([tab, collapsed]) => {
  if (tab !== 'domains' || collapsed) {
    closeRowMenu()
  }
})

onBeforeUnmount(closeRowMenu)

const snap = computed(() => metricsSnapshot.value)
const dpi = computed(() => snap.value?.dpi)
const counters = computed(() => dpi.value?.counters || {})
const hostlistAuto = computed(() => Boolean(modeSettings.hostlist?.auto))

const EVENT_LABELS: Record<string, { label: string; cls: string }> = {
  ok: { label: 'ok', cls: '' },
  rst_drop: { label: 'RST drop', cls: 'is-warn' },
  stall: { label: 'stall', cls: 'is-warn' },
  tls_alert: { label: 'TLS alert', cls: 'is-bad' },
  h2_err: { label: 'H2 err', cls: 'is-bad' },
  block_page: { label: 'заглушка', cls: 'is-bad' },
  dpi_stub: { label: 'DPI stub', cls: 'is-bad' },
}

const ACTION_LABELS: Record<string, { label: string; cls: string }> = {
  desync: { label: 'desync', cls: 'is-ok' },
  direct: { label: 'прямой #0', cls: 'is-info' },
  excluded: { label: 'исключён', cls: 'is-info' },
  disabled: { label: 'откл.', cls: '' },
  auto: { label: 'auto', cls: 'is-info' },
}

function eventBadge(row: MetricsDPIDomainEvent) {
  if (row.event && row.event !== 'ok') {
    return EVENT_LABELS[row.event] || { label: row.event, cls: 'is-warn' }
  }
  return ACTION_LABELS[row.action] || { label: row.action || 'desync', cls: '' }
}

const LOCK_SOURCE_BADGES: Record<string, { label: string; cls: string; title: string }> = {
  domain: { label: 'домен', cls: 'is-ok', title: 'Применена персональная стратегия домена' },
  pop: { label: 'POP', cls: 'is-info', title: 'Применён POP-автолок (Googlevideo)' },
  profile: { label: 'профиль', cls: '', title: 'Применена стратегия профиля' },
  auto: { label: 'авто', cls: 'is-info', title: 'Авторотация (SLM / circular_quality)' },
  default: { label: 'баз.', cls: '', title: 'Базовая стратегия по умолчанию' },
}

function lockSourceBadge(src?: string) {
  return src ? (LOCK_SOURCE_BADGES[src] || null) : null
}

function sweepDomain(row: MetricsDPIDomainEvent) {
  const targetProfile = [1, 2, 3, 4].includes(row.profile) ? row.profile : 3
  void router.push({
    path: '/sweep',
    query: {
      mode: 'quick',
      domain_only: '1',
      profile: String(targetProfile),
      domain: row.host,
    },
  })
}

const tableSourceDomains = computed(() => menuFrozenDomains.value ?? displayedDomains.value)

const mappingByIP = computed(() => {
  const map = new Map<string, string>()
  for (const item of clientMappings.value) {
    if (item.ip && item.scope) {
      map.set(item.ip.toLowerCase(), item.scope)
    }
  }
  return map
})

const routerOwnIPs = computed(() => {
  const set = new Set<string>()
  for (const inf of ifacesSettings.value?.available || []) {
    for (const raw of inf.addrs || []) {
      const ip = raw.split('/')[0].trim().toLowerCase()
      if (ip) set.add(ip)
    }
  }
  return set
})

const effectiveMaxScope = computed(() => Number(scopes.value?.max_scope || clientMaxScope.value || 255))

const existingMarkScopes = computed(() => {
  const set = new Set<string>()
  for (const s of scopes.value?.scopes || []) {
    if (/^mark:\d+$/.test(s)) set.add(s)
  }
  for (const m of clientMappings.value) {
    if (/^mark:\d+$/.test(m.scope)) set.add(m.scope)
  }
  return Array.from(set).sort((a, b) => Number(a.slice(5)) - Number(b.slice(5)))
})

function isIPv6(ip?: string): boolean {
  return Boolean(ip && ip.includes(':'))
}

function isRouterOrSpecialIP(ip?: string): boolean {
  if (!ip) return false
  const low = ip.toLowerCase()
  if (low.startsWith('127.') || low === '::1') return true
  if (low.startsWith('169.254.') || low.startsWith('fe80:')) return true
  return routerOwnIPs.value.has(low)
}

function clientMappedScope(ip?: string): string {
  return ip ? (mappingByIP.value.get(ip.toLowerCase()) || '') : ''
}

function rowClientBadge(row: MetricsDPIDomainEvent): { label: string; cls: string; title: string } | null {
  if (row.client_scope) {
    return {
      label: row.client_scope,
      cls: 'is-info',
      title: 'Активный Client Scope (fwmark пакета)',
    }
  }
  const mapped = clientMappedScope(row.client_ip)
  if (!mapped) return null
  if (scopes.value?.enabled) {
    return {
      label: mapped,
      cls: '',
      title: 'Назначено в client_scope.tsv',
    }
  }
  return {
    label: mapped,
    cls: 'is-warn',
    title: 'Назначено в client_scope.tsv, но Client scopes сейчас выключены',
  }
}

function clientScopeEligibility(row: MetricsDPIDomainEvent): { allowed: boolean; reason: string } {
  if (!row.client_ip) {
    return {
      allowed: false,
      reason: dpi.value?.client_ip_postnat
        ? 'Недоступно в режиме post-NAT (nftables)'
        : 'IP клиента не определён',
    }
  }
  if (isRouterOrSpecialIP(row.client_ip)) {
    return {
      allowed: false,
      reason: 'Трафик роутера (не LAN-клиент)',
    }
  }
  if (isIPv6(row.client_ip) && status.value?.fwtype === 'iptables') {
    return {
      allowed: false,
      reason: 'IPv6 в Client Scopes требует nftables',
    }
  }
  return { allowed: true, reason: '' }
}

const activeMenuClientScope = computed(() => {
  const row = activeMenuRow.value
  if (!row) return ''
  return row.client_scope || clientMappedScope(row.client_ip)
})

const activeMenuScopeEligibility = computed(() => {
  const row = activeMenuRow.value
  if (!row) return { allowed: false, reason: '' }
  return clientScopeEligibility(row)
})

function openRowMenu(row: MetricsDPIDomainEvent & { count: number }, event: MouseEvent) {
  const trigger = event.currentTarget as HTMLElement | null
  if (!trigger) return
  if (menuOpen.value && activeMenuAnchor.value === trigger) {
    closeRowMenu()
    return
  }
  menuFrozenDomains.value = [...displayedDomains.value]
  activeMenuRow.value = { ...row }
  activeMenuAnchor.value = trigger
}

function closeRowMenu() {
  activeMenuRow.value = null
  activeMenuAnchor.value = null
  menuFrozenDomains.value = null
}

function filterByClient(ip: string) {
  closeRowMenu()
  searchQuery.value = ip
  domainsPage.value = 1
}

async function copyClientIP(ip: string) {
  closeRowMenu()
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(ip)
    } else {
      const ta = document.createElement('textarea')
      ta.value = ip
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      const copied = document.execCommand('copy')
      document.body.removeChild(ta)
      if (!copied) throw new Error('copy failed')
    }
    showToast(`IP ${ip} скопирован`, 'info')
  } catch {
    showToast('Не удалось скопировать IP в буфер обмена', 'error')
  }
}

function openClientScopeModal(row: MetricsDPIDomainEvent) {
  closeRowMenu()
  if (!row.client_ip) return
  scopeModalIP.value = row.client_ip
  scopeModalActive.value = row.client_scope || ''
  scopeModalOpen.value = true
}

function onClientScopeSaved() {
  void loadClientMappings()
  void refreshAll().catch(() => {})
  void pollMetricsNow()
}

function isRowBusy(row: MetricsDPIDomainEvent): boolean {
  const cur = rowBusy.value
  if (!cur) return false
  return cur === `netrogat:${row.host}` || cur === `custom_rkn:${row.host}` || cur === `check:${row.host}`
}

const availableProfileIds = computed(() => {
  const ids = new Set<number>()
  for (const p of status.value?.profiles || []) {
    const pid = Number(p.profile)
    if (Number.isFinite(pid) && pid > 0) ids.add(pid)
  }
  for (const d of tableSourceDomains.value) {
    if (d.profile > 0) ids.add(d.profile)
  }
  return Array.from(ids).sort((a, b) => a - b)
})

const filteredDomains = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  const pf = profileFilter.value
  const ef = eventFilter.value
  const out: Array<MetricsDPIDomainEvent & { count: number }> = []
  for (const row of tableSourceDomains.value) {
    if (q && !row.host.toLowerCase().includes(q) && !(row.client_ip || '').toLowerCase().includes(q)) continue
    if (pf !== 'all' && String(row.profile) !== pf) continue
    if (ef !== 'all' && row.event !== ef && row.action !== ef) continue
    const n = row.count && row.count > 0 ? row.count : 1
    const prev = out[out.length - 1]
    if (
      prev &&
      prev.host === row.host &&
      (prev.client_ip || '') === (row.client_ip || '') &&
      (prev.client_scope || '') === (row.client_scope || '') &&
      prev.profile === row.profile &&
      prev.proto === row.proto &&
      prev.strategy === row.strategy &&
      (prev.lock_source || '') === (row.lock_source || '') &&
      prev.action === row.action &&
      prev.event === row.event
    ) {
      prev.count += n
      if (row.ts > prev.ts) prev.ts = row.ts
    } else {
      out.push({ ...row, count: n })
    }
    if (out.length >= 128) break
  }
  return out
})

const totalDomainPages = computed(() => Math.max(1, Math.ceil(filteredDomains.value.length / domainsPageSize.value)))
const safeDomainsPage = computed(() => Math.min(domainsPage.value, totalDomainPages.value))
const paginatedDomains = computed(() => {
  const start = (safeDomainsPage.value - 1) * domainsPageSize.value
  return filteredDomains.value.slice(start, start + domainsPageSize.value)
})
const domainRangeLabel = computed(() => {
  const total = filteredDomains.value.length
  if (total === 0) return '0'
  const from = (safeDomainsPage.value - 1) * domainsPageSize.value + 1
  const to = Math.min(total, safeDomainsPage.value * domainsPageSize.value)
  return `${from}–${to} из ${total}`
})

watch([searchQuery, profileFilter, eventFilter, domainsPageSize], () => {
  domainsPage.value = 1
})

watch(totalDomainPages, (pages) => {
  if (domainsPage.value > pages) {
    domainsPage.value = pages
  }
})

const mergedProfiles = computed(() => {
  const luaMap = new Map<number, MetricsDPIProfileStat>()
  for (const lp of dpi.value?.profiles || []) {
    luaMap.set(lp.profile, lp)
  }
  return (status.value?.profiles || []).map((p) => {
    const pid = Number(p.profile)
    const lp = Number.isFinite(pid) ? luaMap.get(pid) : undefined
    return {
      profile: p.profile,
      label: p.label,
      lock: p.current_lock || 'auto',
      disabled: isProfileDisabled(p),
      hits: lp?.hits ?? null,
      desynced: lp?.desynced ?? null,
      excluded: lp?.excluded ?? null,
      lastStrategy: lp?.last_strategy ?? 0,
    }
  })
})

const activeProfiles = computed(() => mergedProfiles.value.filter((p) => !p.disabled))
const disabledProfiles = computed(() => mergedProfiles.value.filter((p) => p.disabled))

const rstReasons = computed(() => {
  return Object.entries(counters.value)
    .filter(([k, v]) => k.startsWith('rst_') && k !== 'rst_drop' && v > 0)
    .map(([k, v]) => ({ key: k.slice(4), count: v }))
})

const dpiCounterItems = computed(() => {
  const c = counters.value
  return [
    {
      key: 'rst_drop',
      label: 'Дроп RST (rst_guard)',
      val: c.rst_drop || 0,
      tone: c.rst_drop ? 'warn' : '',
      hint: 'Отброшенные поддельные TCP RST-пакеты от DPI провайдера (отличаются по TTL или параметрам соединения). Помогает не рвать соединение.',
    },
    {
      key: 'stall',
      label: 'Зависания / Silent drop',
      val: c.stall || 0,
      tone: c.stall ? 'warn' : '',
      hint: 'Обнаруженные «тихие» обрывы: исходящие пакеты уходят, но ответа от сервера нет (DPI молча отбрасывает трафик). При авторотации запускает смену стратегии.',
    },
    {
      key: 'tls_alert',
      label: 'TLS Alert',
      val: c.tls_alert || 0,
      tone: c.tls_alert ? 'bad' : '',
      hint: 'Полученные ошибки TLS Alert во время рукопожатия. Часто означают, что DPI оборвал или исказил HTTPS-соединение.',
    },
    {
      key: 'h2_err',
      label: 'HTTP/2 RST/GOAWAY',
      val: c.h2_err || 0,
      tone: c.h2_err ? 'bad' : '',
      hint: 'Ошибки протокола HTTP/2 (RST_STREAM / GOAWAY) в начале соединения — признак вмешательства DPI или неподходящей стратегии.',
    },
    {
      key: 'block_page',
      label: 'Блок-страница ISP',
      val: c.block_page || 0,
      tone: c.block_page ? 'bad' : '',
      hint: 'Обнаружены маркеры страницы-заглушки провайдера вместо целевого сайта.',
    },
    {
      key: 'dpi_stub',
      label: 'DPI-заглушка',
      val: c.dpi_stub || 0,
      tone: c.dpi_stub ? 'bad' : '',
      hint: 'Обнаружен подменённый ответ или служебная заглушка оборудования фильтрации (DPI).',
    },
    {
      key: 'dns_spoof',
      label: 'DNS спуф отброшен',
      val: c.dns_spoof || 0,
      tone: c.dns_spoof ? 'warn' : '',
      hint: 'Отброшенные поддельные DNS-ответы, перехваченные модулем антиспуфа DNS (dns-clone).',
    },
    {
      key: 'wssize_open',
      label: 'WSSIZE открыт',
      val: c.wssize_open || 0,
      tone: '',
      hint: 'Количество соединений, в которых успешно завершилось плавное раскрытие TCP-окна (wssize-ramp) после прохождения DPI.',
    },
    {
      key: 'auto_rotations',
      label: 'Авторотации стратегий',
      val: c.auto_rotations || 0,
      tone: '',
      hint: 'Сколько раз автоподбор (circular_quality) переключил домен на следующую стратегию после сбоя соединения.',
    },
    {
      key: 'clone_pq_cut',
      label: 'SNI-клон (PQ cut)',
      val: c.clone_pq_cut || 0,
      tone: '',
      hint: 'Число клонированных TLS ClientHello, у которых перед подстановкой обрезано расширение постквантового обмена ключами (PQ), чтобы пакет влез в лимит размера.',
    },
    {
      key: 'clone_sem_cut',
      label: 'SNI-клон (Sem cut)',
      val: c.clone_sem_cut || 0,
      tone: '',
      hint: 'Число клонированных TLS ClientHello, уменьшенных за счёт удаления необязательных расширений (семантическое усечение) при подмене SNI.',
    },
    {
      key: 'clone_fallback',
      label: 'SNI-клон (Fallback)',
      val: c.clone_fallback || 0,
      tone: '',
      hint: 'Переходы на резервный шаблон TLS ClientHello, когда клонировать оригинальный пакет с нужным SNI не удалось.',
    },
  ]
})

async function enableFullMode() {
  if (rowBusy.value) return
  rowBusy.value = 'mode-full'
  try {
    await switchMetricsMode('full')
    showToast('Включён полный мониторинг (без перезапуска zapret2)')
  } catch (e) {
    showToast((e as Error).message, 'error')
  } finally {
    rowBusy.value = ''
  }
}

async function restartZapret() {
  if (rowBusy.value) return
  rowBusy.value = 'svc-restart'
  try {
    await serviceAction('restart')
    await refreshAll()
    await pollMetricsNow()
    showToast('zapret2 перезапущен')
  } catch (e) {
    showToast((e as Error).message, 'error')
  } finally {
    rowBusy.value = ''
  }
}

async function addHost(list: 'netrogat' | 'custom_rkn', host: string) {
  const key = `${list}:${host}`
  if (rowBusy.value) return
  rowBusy.value = key
  try {
    const res = await domains.add(list, host, scope.value)
    const listName = list === 'netrogat' ? 'Исключения (netrogat)' : 'Список RKN (custom_rkn)'
    if (res.duplicate) {
      showToast(`${host} уже в списке «${listName}»`, 'info')
    } else {
      showToast(`${host} добавлен в «${listName}».${restartSuffix(res)}`)
    }
  } catch (e) {
    showToast((e as Error).message, 'error')
  } finally {
    rowBusy.value = ''
  }
}

async function checkHost(host: string) {
  const key = `check:${host}`
  if (rowBusy.value) return
  rowBusy.value = key
  try {
    const res = await domains.check(host)
    if (res.check) {
      statusCheck.value = res.check
      statusCheckRan.value = true
      statusCheckAt.value = Date.now()
      const first = res.check.results?.[0]
      if (first) {
        const verdict = String(first.verdict || 'ok').toUpperCase()
        showToast(`${host}: ${verdict} (${first.text || 'проверено'})`)
      } else {
        showToast(`Проверка ${host} завершена`)
      }
    } else {
      showToast(`Проверка ${host} завершена`)
    }
  } catch (e) {
    showToast((e as Error).message, 'error')
  } finally {
    rowBusy.value = ''
  }
}
</script>

<template>
  <section class="panel inspector-panel" aria-label="Детальный инспектор мониторинга">
    <div class="panel-h">
      <div>
        <h2>Инспектор трафика и DPI</h2>
        <p class="panel-sub">
          {{ effectiveMetricsMode === 'full' ? 'Лента Lua (в ОЗУ tmpfs) и счётчики ядра' : 'Счётчики ядра ОС и привязанных профилей' }}
        </p>
      </div>
      <div class="seg-group seg-sm" role="tablist" aria-label="Разделы инспектора">
        <button
          type="button"
          role="tab"
          :aria-selected="activeTab === 'domains'"
          :class="{ active: activeTab === 'domains' }"
          @click="activeTab = 'domains'"
        >
          Домены
          <span v-if="effectiveMetricsMode === 'full'" class="tab-count mono">{{ filteredDomains.length }}</span>
        </button>
        <button
          type="button"
          role="tab"
          :aria-selected="activeTab === 'dpi'"
          :class="{ active: activeTab === 'dpi' }"
          @click="activeTab = 'dpi'"
        >
          DPI и профили
        </button>
        <button
          type="button"
          role="tab"
          :aria-selected="activeTab === 'resources'"
          :class="{ active: activeTab === 'resources' }"
          @click="activeTab = 'resources'"
        >
          Интерфейсы и ресурсы
        </button>
      </div>
    </div>

    <div v-if="activeTab === 'domains'" class="inspector-body">
      <div v-if="effectiveMetricsMode !== 'full'" class="empty-state">
        <strong>Лента доменов доступна в режиме «Полный»</strong>
        <p>В базовом режиме инспекция SNI и кольцевой буфер Lua отключены, чтобы не нагружать роутер. События хранятся только в ОЗУ (/tmp) и только пока открыта эта вкладка.</p>
        <button
          type="button"
          class="primary compact-btn"
          :disabled="Boolean(rowBusy)"
          :class="{ 'is-busy': rowBusy === 'mode-full' }"
          @click="enableFullMode"
        >
          Включить «Полный» режим
        </button>
      </div>

      <template v-else>
        <div v-if="!authRequired" class="notice-banner is-warn">
          <div>
            <strong>Авторизация WebUI отключена</strong>
            <p>Лента последних посещённых доменов и IP-адреса устройств видны без пароля всем в локальной сети.</p>
          </div>
          <router-link class="text-button" to="/settings/system">Настройки</router-link>
        </div>

        <div v-if="dpi && !dpi.lua_ready" class="notice-banner is-info">
          <div>
            <strong>Модуль metrics-tap.lua ещё не загружен в nfqws2</strong>
            <p>Перезапустите службу один раз, чтобы активировать захват доменов и DPI-событий.</p>
          </div>
          <button
            type="button"
            class="primary compact-btn"
            :disabled="Boolean(rowBusy)"
            :class="{ 'is-busy': rowBusy === 'svc-restart' }"
            @click="restartZapret"
          >
            Перезапустить zapret2
          </button>
        </div>

        <div class="domains-toolbar">
          <div class="search-wrap">
            <Icon name="search" class="icon-sm search-ico" />
            <input
              v-model="searchQuery"
              type="search"
              placeholder="Поиск по домену или IP..."
              aria-label="Поиск по домену или IP"
            >
          </div>
          <select v-model="profileFilter" aria-label="Фильтр по профилю">
            <option value="all">Все профили</option>
            <option v-for="pid in availableProfileIds" :key="pid" :value="String(pid)">Профиль {{ pid }}</option>
          </select>
          <select v-model="eventFilter" aria-label="Фильтр по событию">
            <option value="all">Все события</option>
            <option value="desync">desync</option>
            <option value="excluded">исключён</option>
            <option value="rst_drop">RST drop</option>
            <option value="stall">stall</option>
            <option value="tls_alert">TLS alert</option>
            <option value="h2_err">H2 err</option>
            <option value="block_page">заглушка ISP</option>
            <option value="dpi_stub">DPI stub</option>
          </select>
          <button
            type="button"
            class="secondary-button compact-btn"
            :aria-pressed="domainsPaused"
            @click="toggleDomainsPause"
          >
            <Icon :name="domainsPaused ? 'play' : 'pause'" class="icon-sm" />
            <span>{{ domainsPaused ? 'Продолжить' : 'Пауза' }}</span>
          </button>
          <button
            type="button"
            class="ghost compact-btn"
            :aria-expanded="!domainsCollapsed"
            @click="domainsCollapsed = !domainsCollapsed"
          >
            <Icon name="chevron-down" class="icon-sm collapse-caret" :class="{ 'is-open': !domainsCollapsed }" />
            <span>{{ domainsCollapsed ? 'Развернуть' : 'Свернуть' }}</span>
          </button>
          <span v-if="dpi?.stale && !domainsPaused" class="chip is-warn">ожидание трафика</span>
        </div>

        <div v-if="domainsCollapsed" class="domains-collapsed-bar">
          <span>Лента доменов свёрнута · {{ filteredDomains.length }} записей</span>
          <button type="button" class="text-button" @click="domainsCollapsed = false">
            Показать
          </button>
        </div>
        <template v-else>
          <div v-if="filteredDomains.length" class="table-wrap">
            <table class="data-table domains-table">
              <thead>
                <tr>
                  <th>Время</th>
                  <th>Домен</th>
                  <th>Клиент</th>
                  <th>Профиль</th>
                  <th>Прото</th>
                  <th>Страт.</th>
                  <th>Статус</th>
                  <th class="col-actions">Действия</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(row, idx) in paginatedDomains" :key="`${row.ts}-${row.host}-${row.client_ip || ''}-${safeDomainsPage}-${idx}`">
                  <td class="mono muted-cell">{{ formatRelativeTime(row.ts, snap?.ts) }}</td>
                  <td class="mono host-cell">
                    <span class="host-wrap">
                      <span class="host-name" :title="row.host">{{ row.host }}</span>
                      <span
                        v-if="(row.count || 1) > 1"
                        class="chip mono host-count"
                        :title="`Повторов подряд: ${row.count}`"
                      >×{{ row.count }}</span>
                    </span>
                  </td>
                  <td class="client-cell">
                    <span class="client-wrap">
                      <span
                        v-if="row.client_ip"
                        class="mono client-ip"
                        :title="row.client_ip"
                      >{{ row.client_ip }}</span>
                      <span
                        v-else-if="dpi?.client_ip_postnat"
                        class="chip source-chip"
                        title="В режиме nftables POSTNAT=1 IPv4-пакеты перехватываются после NAT, поэтому LAN IP недоступен"
                      >post-NAT</span>
                      <span v-else class="mono muted-cell">—</span>
                      <span
                        v-if="row.client_ip && isRouterOrSpecialIP(row.client_ip)"
                        class="chip source-chip"
                        title="Трафик с самого роутера (OUTPUT)"
                      >роутер</span>
                      <span
                        v-if="rowClientBadge(row)"
                        class="chip source-chip"
                        :class="rowClientBadge(row)!.cls"
                        :title="rowClientBadge(row)!.title"
                      >{{ rowClientBadge(row)!.label }}</span>
                    </span>
                  </td>
                  <td class="mono">{{ row.profile ? `P${row.profile}` : '—' }}</td>
                  <td class="mono muted-cell">{{ row.proto || 'tls' }}</td>
                  <td class="mono">
                    <span class="strat-wrap">
                      <span>{{ row.strategy ? `#${row.strategy}` : '—' }}</span>
                      <span
                        v-if="lockSourceBadge(row.lock_source)"
                        class="chip source-chip"
                        :class="lockSourceBadge(row.lock_source)!.cls"
                        :title="lockSourceBadge(row.lock_source)!.title"
                      >{{ lockSourceBadge(row.lock_source)!.label }}</span>
                    </span>
                  </td>
                  <td>
                    <span class="chip mono" :class="eventBadge(row).cls">{{ eventBadge(row).label }}</span>
                  </td>
                  <td class="col-actions">
                    <button
                      type="button"
                      class="ghost icon-btn row-menu-trigger"
                      :class="{ 'is-busy': isRowBusy(row) }"
                      :disabled="Boolean(rowBusy)"
                      :aria-label="`Действия для ${row.host}`"
                      title="Действия"
                      aria-haspopup="menu"
                      :aria-expanded="menuOpen && activeMenuRow?.host === row.host && activeMenuRow?.ts === row.ts && (activeMenuRow?.client_ip || '') === (row.client_ip || '')"
                      @click="openRowMenu(row, $event)"
                    >
                      <Icon v-if="!isRowBusy(row)" name="more" class="icon-sm" />
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty-state">
            <strong>{{ tableSourceDomains.length ? 'Нет совпадений по фильтру' : 'Пока нет зафиксированных доменов' }}</strong>
            <p>{{ tableSourceDomains.length ? 'Сбросьте строку поиска или фильтр профиля.' : 'Новые HTTPS/QUIC-соединения появятся здесь автоматически.' }}</p>
          </div>

          <div v-if="filteredDomains.length" class="domains-pager">
            <span class="pager-info mono">Показано {{ domainRangeLabel }}</span>
            <div class="pager-controls">
              <select v-model.number="domainsPageSize" class="pager-size mono" aria-label="Строк на странице">
                <option :value="15">15 / стр</option>
                <option :value="30">30 / стр</option>
                <option :value="50">50 / стр</option>
              </select>
              <button
                type="button"
                class="ghost icon-btn"
                aria-label="Предыдущая страница"
                title="Предыдущая страница"
                :disabled="safeDomainsPage <= 1"
                @click="domainsPage = Math.max(1, safeDomainsPage - 1)"
              >
                <Icon name="arrow-left" class="icon-sm" />
              </button>
              <span class="pager-page mono">{{ safeDomainsPage }} / {{ totalDomainPages }}</span>
              <button
                type="button"
                class="ghost icon-btn"
                aria-label="Следующая страница"
                title="Следующая страница"
                :disabled="safeDomainsPage >= totalDomainPages"
                @click="domainsPage = Math.min(totalDomainPages, safeDomainsPage + 1)"
              >
                <Icon name="arrow-right" class="icon-sm" />
              </button>
            </div>
          </div>
        </template>
      </template>
    </div>

    <div v-else-if="activeTab === 'dpi'" class="inspector-body">
      <div class="dpi-summary-bar">
        <div class="dpi-meta-chips">
          <span v-if="dpi?.last_sni" class="chip mono">SNI клона: {{ dpi.last_sni }}</span>
          <span v-if="dpi?.auto_locked" class="chip mono">
            auto_locked: {{ dpi.auto_locked.learned }} обуч. · {{ dpi.auto_locked.seed }} seed
          </span>
          <span v-if="effectiveMetricsMode !== 'full'" class="chip">
            Счётчики Lua активны в «Полном» режиме
          </span>
        </div>
        <router-link class="text-button" to="/strategies">
          <span>Все профили</span>
          <Icon name="arrow-right" class="icon-sm" />
        </router-link>
      </div>

      <div v-if="activeProfiles.length" class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Профиль</th>
              <th>Фиксация</th>
              <th class="num">Попадания</th>
              <th class="num">Desync</th>
              <th class="num">Исключ.</th>
              <th class="num">Актив. страт.</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="p in activeProfiles" :key="p.profile">
              <td>
                <span class="prof-inline">
                  <span class="prof-id">{{ p.profile }}</span>
                  <span>{{ p.label }}</span>
                </span>
              </td>
              <td>
                <span
                  class="chip mono"
                  :class="p.lock !== 'auto' ? 'on' : ''"
                >
                  {{ p.lock !== 'auto' ? `#${p.lock}` : 'auto' }}
                </span>
              </td>
              <td class="num mono">{{ p.hits !== null ? formatCount(p.hits) : '—' }}</td>
              <td class="num mono">{{ p.desynced !== null ? formatCount(p.desynced) : '—' }}</td>
              <td class="num mono">{{ p.excluded !== null ? formatCount(p.excluded) : '—' }}</td>
              <td class="num mono">{{ p.lastStrategy ? `#${p.lastStrategy}` : '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="disabledProfiles.length" class="disabled-profiles-note">
        <div class="disabled-profiles-copy">
          <Icon name="info" class="icon-xs" />
          <span>
            Отключённые профили ({{ disabledProfiles.length }}):
            <template v-for="(p, idx) in disabledProfiles" :key="p.profile">
              <template v-if="idx > 0">, </template>
              <span class="mono">P{{ p.profile }}</span> {{ p.label }}
            </template>
          </span>
        </div>
        <router-link class="text-button" to="/settings/modes">Настроить</router-link>
      </div>

      <div v-if="effectiveMetricsMode === 'full'" class="counters-section">
        <div class="counters-head">
          <h3>Счётчики DPI-детекторов Lua</h3>
          <div v-if="rstReasons.length" class="rst-reasons">
            <span
              v-for="r in rstReasons"
              :key="r.key"
              class="chip is-warn mono"
              :title="`Причина отброса поддельного RST фильтром rst_guard: ${r.key} (${r.count})`"
            >
              rst:{{ r.key }}={{ r.count }}
            </span>
          </div>
        </div>
        <div class="counters-grid">
          <div v-for="item in dpiCounterItems" :key="item.key" class="counter-cell">
            <div class="counter-label-wrap">
              <span class="counter-label">{{ item.label }}</span>
              <button
                type="button"
                class="counter-tip"
                :aria-label="item.label"
                :aria-describedby="`dpi-tip-${item.key}`"
              >
                <Icon name="info" class="icon-xs" />
                <span :id="`dpi-tip-${item.key}`" role="tooltip" class="counter-popover">{{ item.hint }}</span>
              </button>
            </div>
            <strong class="mono" :class="item.tone">{{ formatCount(item.val) }}</strong>
          </div>
        </div>
      </div>
    </div>

    <div v-else class="inspector-body">
      <div v-if="snap?.network?.interfaces?.length" class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Интерфейс</th>
              <th>Тип</th>
              <th>Статус</th>
              <th class="num">RX / с</th>
              <th class="num">TX / с</th>
              <th class="num">PPS (R/T)</th>
              <th class="num">Потери</th>
              <th class="num">Всего RX / TX</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="iface in snap.network.interfaces"
              :key="iface.name"
              class="clickable-row"
              :class="{ 'is-selected': (selectedIface || snap.network.selected) === iface.name }"
              @click="setSelectedIface(iface.name)"
            >
              <td class="mono"><strong>{{ iface.name }}</strong></td>
              <td class="mono muted-cell">{{ iface.kind }}</td>
              <td>
                <span class="chip" :class="iface.up ? 'on' : 'is-warn'">{{ iface.up ? 'up' : 'down' }}</span>
              </td>
              <td class="num mono">{{ formatRate(iface.rx_bps) }}</td>
              <td class="num mono">{{ formatRate(iface.tx_bps) }}</td>
              <td class="num mono">{{ `${formatCount(iface.rx_pps)} / ${formatCount(iface.tx_pps)}` }}</td>
              <td class="num mono" :class="(iface.rx_drops + iface.tx_drops) > 0 ? 'warn' : ''">
                {{ formatCount(iface.rx_drops + iface.tx_drops) }}
              </td>
              <td class="num mono muted-cell">{{ `${formatBytes(iface.rx_bytes)} / ${formatBytes(iface.tx_bytes)}` }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="resources-grid">
        <div class="resource-box">
          <h3>Процессы</h3>
          <dl class="kv-list">
            <div>
              <dt>nfqws2</dt>
              <dd class="mono">
                {{ snap?.processes?.nfqws2?.running ? `PID ${snap.processes.nfqws2.pid} · CPU ${snap.processes.nfqws2.cpu_pct.toFixed(1)}% · RSS ${formatBytes(snap.processes.nfqws2.rss_b)} · up ${formatUptime(snap.processes.nfqws2.uptime_sec)}` : 'остановлен' }}
              </dd>
            </div>
            <div>
              <dt>zator</dt>
              <dd class="mono">
                {{ snap?.processes?.zator?.running ? `PID ${snap.processes.zator.pid} · CPU ${snap.processes.zator.cpu_pct.toFixed(1)}% · RSS ${formatBytes(snap.processes.zator.rss_b)} · up ${formatUptime(snap.processes.zator.uptime_sec)}` : '—' }}
              </dd>
            </div>
            <div v-if="snap?.processes?.zator?.heap_b || snap?.processes?.zator?.mem_limit_b">
              <dt>Go Heap / Limit</dt>
              <dd class="mono">
                {{ formatBytes(snap?.processes?.zator?.heap_b) }} / {{ (snap?.processes?.zator?.mem_limit_b || 0) > 0 ? formatBytes(snap?.processes?.zator?.mem_limit_b) : 'auto' }}
              </dd>
            </div>
          </dl>
        </div>

        <div class="resource-box">
          <h3>ОС и накопители</h3>
          <dl class="kv-list">
            <div>
              <dt>Load (1 / 5 / 15)</dt>
              <dd class="mono">
                {{ snap?.system?.available ? `${snap.system.load1.toFixed(2)} / ${snap.system.load5.toFixed(2)} / ${snap.system.load15.toFixed(2)} (${snap.system.num_cpu} CPU)` : '—' }}
              </dd>
            </div>
            <div>
              <dt>/tmp (RAM tmpfs)</dt>
              <dd class="mono">
                {{ snap?.storage?.available ? `свободно ${formatBytes(snap.storage.tmp_free_b)} из ${formatBytes(snap.storage.tmp_total_b)}` : '—' }}
              </dd>
            </div>
            <div>
              <dt>Flash (/opt/zator)</dt>
              <dd class="mono">
                {{ snap?.storage?.available && snap.storage.flash_total_b > 0 ? `свободно ${formatBytes(snap.storage.flash_free_b)} из ${formatBytes(snap.storage.flash_total_b)}` : '—' }}
              </dd>
            </div>
            <div v-if="(snap?.system?.swap_total_b || 0) > 0">
              <dt>Swap</dt>
              <dd class="mono">{{ `${formatBytes(snap?.system?.swap_used_b)} / ${formatBytes(snap?.system?.swap_total_b)}` }}</dd>
            </div>
          </dl>
        </div>
      </div>
    </div>

    <RowActionsMenu
      :open="menuOpen"
      :anchor-el="activeMenuAnchor"
      :row="activeMenuRow"
      :client-scope-label="activeMenuClientScope"
      :can-add-client-scope="activeMenuScopeEligibility.allowed"
      :client-scope-disabled-reason="activeMenuScopeEligibility.reason"
      :hostlist-auto="hostlistAuto"
      :busy="Boolean(rowBusy)"
      :is-post-nat-row="Boolean(dpi?.client_ip_postnat && !activeMenuRow?.client_ip)"
      @close="closeRowMenu"
      @add-netrogat="(h) => { closeRowMenu(); void addHost('netrogat', h) }"
      @add-rkn="(h) => { closeRowMenu(); void addHost('custom_rkn', h) }"
      @check-host="(h) => { closeRowMenu(); void checkHost(h) }"
      @sweep-domain="(r) => { closeRowMenu(); sweepDomain(r) }"
      @open-client-scope="openClientScopeModal"
      @filter-client="filterByClient"
      @copy-ip="copyClientIP"
    />

    <ClientScopeModal
      :open="scopeModalOpen"
      :ip="scopeModalIP"
      :current-scope="clientMappedScope(scopeModalIP)"
      :active-scope="scopeModalActive"
      :existing-scopes="existingMarkScopes"
      :max-scope="effectiveMaxScope"
      :scopes-enabled="Boolean(scopes?.enabled)"
      @close="scopeModalOpen = false"
      @saved="onClientScopeSaved"
    />
  </section>
</template>

<style scoped>
.inspector-body {
  display: grid;
  gap: 0.85rem;
}

.domains-toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem;
  align-items: center;
}

.domains-toolbar select {
  width: auto;
  flex: 0 1 auto;
  min-width: 8.5rem;
}

.search-wrap {
  position: relative;
  display: flex;
  align-items: center;
  flex: 1 1 13rem;
  min-width: 10rem;
}

.collapse-caret {
  color: var(--muted);
  transition: transform 180ms var(--ease);
}

.collapse-caret.is-open {
  transform: rotate(180deg);
}

.domains-collapsed-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  padding: 0.6rem 0.85rem;
  border: 1px solid var(--line);
  border-radius: var(--radius-md);
  background: var(--surface-2);
  color: var(--muted);
  font-size: 0.82rem;
}

.domains-pager {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem 0.85rem;
}

.pager-info {
  color: var(--muted);
  font-size: 0.78rem;
}

.pager-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.35rem;
}

.pager-size {
  width: auto;
  min-height: 2rem;
  padding: 0.25rem 0.55rem;
  font-size: 0.78rem;
}

.pager-page {
  min-width: 3.2rem;
  text-align: center;
  font-size: 0.78rem;
  color: var(--ink-2);
}

.search-ico {
  position: absolute;
  left: 0.65rem;
  color: var(--muted);
  pointer-events: none;
}

.search-wrap input {
  padding-left: 2rem;
}

.table-wrap {
  overflow-x: auto;
  border: 1px solid var(--line);
  border-radius: var(--radius-md);
  background: var(--surface);
}

.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.8rem;
}

.data-table th,
.data-table td {
  padding: 0.5rem 0.65rem;
  border-bottom: 1px solid var(--line);
  text-align: left;
  vertical-align: middle;
  white-space: nowrap;
}

.data-table tr:last-child td {
  border-bottom: 0;
}

.data-table th {
  background: var(--surface-2);
  color: var(--muted);
  font-size: 0.72rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.data-table th.num,
.data-table td.num {
  text-align: right;
}

.host-cell {
  max-width: 18rem;
}

.client-cell {
  max-width: 14rem;
}

.client-wrap {
  display: inline-flex;
  align-items: center;
  gap: 0.32rem;
  max-width: 100%;
}

.client-ip {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}

.host-wrap {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  max-width: 100%;
}

.host-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}

.host-count {
  flex: 0 0 auto;
  font-size: 0.72rem;
  padding: 0.08rem 0.4rem;
}

.muted-cell {
  color: var(--muted);
}

.strat-wrap {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
}

.source-chip {
  font-size: 0.7rem;
  padding: 0.06rem 0.38rem;
}

.col-actions {
  text-align: right;
  width: 1%;
}

.row-menu-trigger {
  min-width: 1.9rem;
  min-height: 1.9rem;
}

.dpi-summary-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
}

.dpi-meta-chips {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.4rem;
}

.prof-inline {
  display: inline-flex;
  align-items: center;
  gap: 0.5rem;
}

.disabled-profiles-note {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.45rem 0.75rem;
  margin: 0;
  padding: 0.5rem 0.72rem;
  border: 1px dashed var(--line-strong);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  color: var(--muted);
  font-size: 0.77rem;
  line-height: 1.45;
}

.disabled-profiles-copy {
  display: flex;
  align-items: flex-start;
  gap: 0.42rem;
  min-width: 0;
}

.disabled-profiles-copy .icon-xs {
  margin-top: 0.16rem;
  flex: 0 0 auto;
}

.counters-section {
  display: grid;
  gap: 0.55rem;
}

.counters-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.45rem;
}

.counters-head h3 {
  margin: 0;
  font-size: 0.84rem;
  font-weight: 650;
  color: var(--ink-2);
}

.rst-reasons {
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem;
}

.counters-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 0.45rem;
  background: transparent;
  border: 0;
  overflow: visible;
}

.counter-cell {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  padding: 0.55rem 0.72rem;
  border: 1px solid var(--line);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  font-size: 0.78rem;
}

.counter-label-wrap {
  display: flex;
  align-items: center;
  gap: 0.3rem;
  min-width: 0;
}

.counter-label {
  color: var(--muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.counter-tip {
  min-height: 0;
  min-width: 0;
  width: 1.2rem;
  height: 1.2rem;
  padding: 0;
  border: 0;
  border-radius: 50%;
  background: transparent;
  color: var(--muted);
  flex: 0 0 auto;
  display: inline-grid;
  place-items: center;
}

.counter-tip:hover:not(:disabled),
.counter-tip:focus-visible {
  background: var(--accent-soft);
  color: var(--accent);
}

.counter-tip:active:not(:disabled) {
  transform: none;
}

.icon-xs {
  width: 0.82rem;
  height: 0.82rem;
}

.counter-popover {
  position: absolute;
  bottom: calc(100% + 6px);
  left: 0;
  z-index: 25;
  width: max-content;
  max-width: min(19rem, calc(100vw - 2.5rem));
  padding: 0.52rem 0.68rem;
  border: 1px solid var(--line-strong);
  border-radius: var(--radius-sm);
  background: var(--surface);
  color: var(--ink-2);
  box-shadow: var(--shadow);
  font-size: 0.75rem;
  font-weight: 400;
  line-height: 1.45;
  white-space: normal;
  text-align: left;
  pointer-events: none;
  opacity: 0;
  visibility: hidden;
  transform: translateY(4px);
  transition: opacity 150ms var(--ease), transform 150ms var(--ease), visibility 150ms;
}

.counter-tip:hover .counter-popover,
.counter-tip:focus-visible .counter-popover,
.counter-tip:focus .counter-popover {
  opacity: 1;
  visibility: visible;
  transform: translateY(0);
}

.counter-cell:nth-child(4n) .counter-popover {
  left: auto;
  right: 0;
}

.counter-cell strong {
  font-size: 0.88rem;
}

.clickable-row {
  cursor: pointer;
}

.clickable-row:hover td {
  background: var(--surface-hover);
}

.clickable-row.is-selected td {
  background: var(--accent-soft);
}

.resources-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0.75rem;
}

.resource-box {
  border: 1px solid var(--line);
  border-radius: var(--radius-md);
  background: var(--surface-2);
  padding: 0.75rem 0.85rem;
}

.resource-box h3 {
  margin: 0 0 0.5rem;
  font-size: 0.84rem;
  font-weight: 650;
}

.kv-list {
  margin: 0;
  display: grid;
  gap: 0.38rem;
}

.kv-list div {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 0.4rem 0.8rem;
  padding-top: 0.38rem;
  border-top: 1px solid var(--line);
  font-size: 0.77rem;
}

.kv-list dt {
  color: var(--muted);
}

.kv-list dd {
  margin: 0;
  text-align: right;
  overflow-wrap: anywhere;
}

@media (max-width: 900px) {
  .counters-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .counter-cell:nth-child(2n) .counter-popover {
    left: auto;
    right: 0;
  }
  .resources-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 560px) {
  .domains-toolbar select {
    flex: 1 1 8rem;
  }
  .counters-grid {
    grid-template-columns: 1fr;
  }
  .counter-cell .counter-popover,
  .counter-cell:nth-child(4n) .counter-popover,
  .counter-cell:nth-child(2n) .counter-popover {
    left: 0;
    right: 0;
    width: auto;
    max-width: none;
  }
}
</style>
