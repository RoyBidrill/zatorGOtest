<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { runCheck, serviceAction } from '../api/endpoints'
import type { MetricsMode } from '../api/types'
import MetricsInspector from '../components/metrics/MetricsInspector.vue'
import MetricsStrip from '../components/metrics/MetricsStrip.vue'
import CheckResults from '../components/ui/CheckResults.vue'
import Icon from '../components/ui/Icon.vue'
import ZapretVersionManager from '../components/ui/ZapretVersionManager.vue'
import { busyActive, busyButton, withBusy } from '../stores/busy'
import { confirmDialog } from '../stores/confirm'
import {
  effectiveMetricsMode,
  formatUptime,
  metricsSnapshot,
  pollMetricsNow,
  startMetricsPolling,
  stopMetricsPolling,
  switchMetricsMode,
} from '../stores/metrics'
import { metricsSettings, provider, refreshMetricsSettings } from '../stores/settings'
import {
  refreshAll,
  scope,
  status,
  statusCheck,
  statusCheckAt,
  statusCheckRan,
  statusLoaded,
  versionInfo,
  versionInfoFresh,
} from '../stores/status'
import { showToast } from '../stores/toast'
import { loadZapretReleases, zapretBranchShort, zapretReleasesState } from '../stores/zapretReleases'

const running = computed(() => Boolean(status.value?.zapret2_running))
const health = computed(() => status.value?.health)
const overall = computed(() => health.value?.overall || 'unknown')
const overallLabel = computed(() => {
  if (running.value && overall.value === 'ok') return 'Служба запущена'
  if (running.value && overall.value !== 'ok') return 'Служба требует внимания'
  if (!running.value && overall.value === 'down') return 'Служба остановлена'
  return 'Состояние неизвестно'
})
const warnings = computed(() => status.value?.service_warnings || [])
const anomalies = computed(() => metricsSnapshot.value?.anomalies || [])
const profiles = computed(() => status.value?.profiles || [])
const pinnedCount = computed(() => profiles.value.filter((p) => {
  const lock = String(p.current_lock || 'auto')
  return lock !== 'auto' && lock !== '0'
}).length)
const disabledProfiles = computed(() => profiles.value.filter((p) => String(p.current_lock) === '0').length)
const autoMode = computed(() => status.value?.auto_mode || '-')
const watchdog = computed(() => health.value?.watchdog ?? status.value?.nfqws_watchdog)
const configPending = computed(() => Boolean(versionInfo.value?.config_update_pending))
const providerLabel = computed(() => provider.value?.provider || 'не определён')
const nfqwsUptimeLabel = computed(() => {
  const p = metricsSnapshot.value?.processes?.nfqws2
  if (!p?.running || !p.uptime_sec) return ''
  return formatUptime(p.uptime_sec)
})
const zapretVersionLabel = computed(() => {
  const v = versionInfo.value?.zapret2_version
  if (!v) return '-'
  const tag = v === 'self-built' ? v : `v${v}`
  const br = zapretBranchShort(versionInfo.value?.zapret2_source)
  return br ? `${tag} (${br})` : tag
})
const checkTime = computed(() => statusCheckAt.value)
const switchingMode = ref(false)

onMounted(() => {
  if (!metricsSettings.value) {
    void refreshMetricsSettings().catch(() => {})
  }
  startMetricsPolling()
})

onBeforeUnmount(() => {
  stopMetricsPolling()
})

function onDiagToggle(ev: Event) {
  if ((ev.target as HTMLDetailsElement).open && zapretReleasesState.value === 'idle') {
    void loadZapretReleases(false)
  }
}

function yn(value: boolean | undefined) {
  return value === true ? 'вкл' : value === false ? 'выкл' : '—'
}
function dateTime(value: number | null) {
  return value ? new Date(value).toLocaleString('ru-RU') : '-'
}

async function setMetricsMode(mode: MetricsMode) {
  if (switchingMode.value || effectiveMetricsMode.value === mode) return
  switchingMode.value = true
  try {
    await switchMetricsMode(mode)
  } catch (e) {
    showToast((e as Error).message, 'error')
  } finally {
    switchingMode.value = false
  }
}

async function refresh() {
  try {
    await withBusy('refresh-status', async () => {
      await Promise.all([
        refreshAll(),
        refreshMetricsSettings().catch(() => {}),
      ])
      if (effectiveMetricsMode.value !== 'off') {
        await pollMetricsNow()
      }
    })
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function check() {
  try {
    await withBusy('status-check', async () => {
      statusCheck.value = await runCheck()
      statusCheckRan.value = true
      statusCheckAt.value = Date.now()
    })
    showToast('Проверка доступности завершена')
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}

async function svc(action: 'start' | 'stop' | 'restart', skipConfirm = false) {
  if (action === 'restart' && !skipConfirm) {
    const ok = await confirmDialog({
      title: 'Перезапустить zapret2?',
      message: 'Служба будет остановлена и запущена заново.',
      confirmText: 'Перезапустить',
    })
    if (!ok) return
  }
  try {
    await withBusy(`svc-${action}`, async () => {
      await serviceAction(action)
      await Promise.all([
        refreshAll(),
        refreshMetricsSettings().catch(() => {}),
      ])
      if (effectiveMetricsMode.value !== 'off') {
        await pollMetricsNow()
      }
    })
    const labels = { start: 'запущена', stop: 'остановлена', restart: 'перезапущена' } as const
    showToast(`zapret2 ${labels[action]}`)
  } catch (e) {
    showToast((e as Error).message, 'error')
  }
}
</script>

<template>
  <section class="page-stack">
    <header class="page-head">
      <div>
        <span class="eyebrow">Главная панель</span>
        <h1>Обзор системы</h1>
        <p>Состояние службы, телеметрия нагрузки и инспектор трафика в реальном времени.</p>
      </div>
      <div class="actions">
        <button
          type="button"
          class="secondary-button"
          :disabled="busyActive"
          :class="{ 'is-busy': busyButton === 'refresh-status' }"
          @click="refresh"
        >
          <Icon name="refresh" class="icon-sm" />
          <span>Обновить</span>
        </button>
      </div>
    </header>

    <div v-if="!statusLoaded" class="skeleton-list" aria-label="Загружаем состояние устройства">
      <div class="skeleton-row is-tall" />
      <div v-for="i in 3" :key="i" class="skeleton-row" />
    </div>
    <template v-else>
      <article class="panel service-card" :class="overall">
        <div class="service-head">
          <div class="service-title-col">
            <div class="service-card-label">
              <span class="status-dot" />
              <span>Состояние zapret2</span>
              <span v-if="nfqwsUptimeLabel" class="chip mono">uptime {{ nfqwsUptimeLabel }}</span>
            </div>
            <h2>{{ overallLabel }}</h2>
            <p>{{ running ? 'Демон обхода работает в фоне.' : 'Служба не запущена.' }} Проверьте доступность сайтов отдельной кнопкой ниже.</p>
          </div>

          <div class="service-mode-box">
            <div class="mode-box-head">
              <span class="mode-box-label">
                <Icon name="activity" class="icon-sm" />
                <span>Мониторинг</span>
              </span>
              <router-link class="text-button" to="/settings/metrics">Настройки</router-link>
            </div>
            <div class="seg-group seg-sm" role="group" aria-label="Режим мониторинга">
              <button
                type="button"
                :disabled="switchingMode"
                :class="{ active: effectiveMetricsMode === 'off' }"
                @click="setMetricsMode('off')"
              >
                Выкл
              </button>
              <button
                type="button"
                :disabled="switchingMode"
                :class="{ active: effectiveMetricsMode === 'basic' }"
                @click="setMetricsMode('basic')"
              >
                Базовый
              </button>
              <button
                type="button"
                :disabled="switchingMode"
                :class="{ active: effectiveMetricsMode === 'full' }"
                @click="setMetricsMode('full')"
              >
                Полный
              </button>
            </div>
          </div>
        </div>

        <div class="service-chips">
          <span class="chip" :class="watchdog === true ? 'is-ok' : watchdog === false ? 'is-warn' : ''">
            Watchdog: {{ yn(watchdog) }}
          </span>
          <span class="chip">Авторотация: {{ autoMode }}</span>
          <span class="chip mono">
            Стратегии: {{ pinnedCount }}/{{ profiles.length }}<template v-if="disabledProfiles"> ({{ disabledProfiles }} выкл)</template>
          </span>
          <span class="chip">Провайдер: {{ providerLabel }}</span>
          <span v-if="warnings.length" class="chip is-warn mono">Предупреждения: {{ warnings.length }}</span>
        </div>

        <div class="service-actions">
          <button
            type="button"
            class="primary"
            :disabled="busyActive"
            :class="{ 'is-busy': busyButton === 'status-check' }"
            @click="check"
          >
            <Icon name="shield" class="icon-sm" />
            <span>Проверить доступность</span>
          </button>
          <button
            type="button"
            class="secondary-button"
            :disabled="busyActive"
            :class="{ 'is-busy': busyButton === (running ? 'svc-stop' : 'svc-start') }"
            @click="svc(running ? 'stop' : 'start')"
          >
            {{ running ? 'Остановить службу' : 'Запустить службу' }}
          </button>
          <button
            type="button"
            class="icon-btn"
            aria-label="Перезапустить zapret2"
            title="Перезапустить zapret2"
            :disabled="busyActive"
            :class="{ 'is-busy': busyButton === 'svc-restart' }"
            @click="svc('restart')"
          >
            <Icon name="refresh" class="icon-sm" />
          </button>
        </div>
      </article>

      <div v-if="configPending || anomalies.length || warnings.length" class="notice-stack">
        <div v-if="configPending" class="notice-banner is-info">
          <div class="banner-copy">
            <strong>Доступен новый шаблон конфигурации</strong>
            <p v-if="versionInfoFresh && versionInfo" class="mono">
              Активный: {{ versionInfo.config_date || '-' }} · Шаблон: {{ versionInfo.config_default_date || '-' }}
            </p>
          </div>
          <div class="actions">
            <router-link class="text-button" to="/settings/config">Открыть конфиг</router-link>
            <router-link class="text-button" to="/settings/updates">Обновления</router-link>
          </div>
        </div>

        <div
          v-for="item in anomalies"
          :key="item.code"
          class="notice-banner"
          :class="item.severity === 'danger' ? 'is-danger' : item.severity === 'info' ? 'is-info' : 'is-warn'"
        >
          <div class="banner-copy">
            <strong>{{ item.message }}</strong>
          </div>
          <button
            v-if="item.code === 'lua_not_loaded'"
            type="button"
            class="primary compact-btn"
            :disabled="busyActive"
            :class="{ 'is-busy': busyButton === 'svc-restart' }"
            @click="svc('restart', true)"
          >
            Перезапустить zapret2
          </button>
        </div>

        <div v-if="warnings.length" class="notice-banner is-warn">
          <div class="banner-copy">
            <strong>Предупреждения службы</strong>
            <p v-for="(warning, idx) in warnings" :key="idx">{{ warning }}</p>
          </div>
          <router-link class="text-button" to="/settings/errors">Ошибки nfqws2</router-link>
        </div>
      </div>

      <section v-if="statusCheckRan" class="panel">
        <div class="panel-h">
          <div>
            <h2>Проверка доступности</h2>
            <p class="panel-sub">Результаты последней проверки через текущую конфигурацию.</p>
          </div>
          <div class="actions">
            <span v-if="checkTime" class="chip mono">{{ dateTime(checkTime) }}</span>
            <button
              type="button"
              class="ghost icon-btn"
              aria-label="Скрыть результаты проверки"
              title="Скрыть"
              @click="statusCheckRan = false"
            >
              <Icon name="cross" class="icon-sm" />
            </button>
          </div>
        </div>
        <CheckResults :payload="statusCheck" :empty-hidden="false" empty-message="Проверка завершилась без подробных результатов." />
      </section>

      <template v-if="effectiveMetricsMode !== 'off'">
        <MetricsStrip />
        <MetricsInspector />
      </template>

      <article v-else class="panel">
        <div class="panel-h">
          <div>
            <h2>Основные профили</h2>
            <p class="panel-sub">Локальный мониторинг выключен. Включите «Базовый» или «Полный» режим выше для живых графиков.</p>
          </div>
          <router-link class="text-button" to="/strategies">
            <span>Все профили</span>
            <Icon name="arrow-right" class="icon-sm" />
          </router-link>
        </div>
        <div v-if="profiles.length" class="list-stack">
          <div v-for="profile in profiles.slice(0, 4)" :key="profile.profile" class="list-row profile-summary-row">
            <div class="profile-summary-main">
              <span class="prof-id">{{ profile.profile }}</span>
              <div class="profile-summary-text">
                <strong>{{ profile.label }}</strong>
                <small>макс. № {{ profile.max_strategy ?? '-' }}</small>
              </div>
            </div>
            <span
              class="chip"
              :class="profile.current_lock === '0' ? 'is-bad' : profile.current_lock && profile.current_lock !== 'auto' ? 'on' : ''"
            >
              {{ profile.current_lock === '0' ? 'Выключен' : profile.current_lock && profile.current_lock !== 'auto' ? `#${profile.current_lock}` : 'auto' }}
            </span>
          </div>
        </div>
        <div v-else class="empty-state">
          <strong>Профили пока не загружены</strong>
          <p>Данные появятся после инициализации состояния службы.</p>
        </div>
      </article>

      <details class="panel diagnostics-card" @toggle="onDiagToggle">
        <summary class="diag-summary">
          <span>
            <strong>Диагностика службы</strong>
            <small>Технические детали и управление версией zapret2</small>
          </span>
          <Icon name="chevron-down" class="icon-sm diag-caret" />
        </summary>
        <dl class="diag-dl">
          <div><dt>Scope</dt><dd class="mono">{{ scope }}</dd></div>
          <div><dt>Firewall ensure</dt><dd class="mono">{{ health?.fw_ensure || '-' }}</dd></div>
          <div><dt>Аргументы nfqws2</dt><dd class="mono">{{ health?.args_present ?? status?.args_present ?? '-' }}</dd></div>
          <div><dt>Firewall hook</dt><dd class="mono">{{ health?.fw_hook_present ?? status?.fw_hook_present ?? '-' }}</dd></div>
          <div><dt>Проверка после обновления</dt><dd class="mono">{{ health?.post_update_verify || status?.post_update_verify || '-' }}</dd></div>
          <div><dt>Версия ZatorGO</dt><dd class="mono">{{ versionInfo?.zator_version || '-' }}</dd></div>
          <div><dt>Версия zapret2</dt><dd class="mono">{{ zapretVersionLabel }}</dd></div>
        </dl>
        <ZapretVersionManager compact />
        <div class="diagnostics-links">
          <router-link class="text-button" to="/settings/zapret">
            <span>Все версии zapret2</span>
            <Icon name="arrow-right" class="icon-sm" />
          </router-link>
          <router-link class="text-button" to="/settings/errors">
            <span>Все сообщения службы</span>
            <Icon name="arrow-right" class="icon-sm" />
          </router-link>
        </div>
      </details>
    </template>
  </section>
</template>

<style scoped>
.service-card {
  background:
    radial-gradient(ellipse at 95% 0%, var(--accent-soft), transparent 52%),
    var(--surface);
  display: grid;
  gap: 0.9rem;
}

.service-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 1rem 1.25rem;
}

.service-title-col {
  min-width: 0;
  flex: 1 1 20rem;
}

.service-card-label {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
  color: var(--muted);
  font-size: 0.78rem;
  font-weight: 500;
}

.service-card-label .status-dot {
  margin-top: 0;
}

.service-card h2 {
  margin: 0.5rem 0 0.3rem;
  font-size: clamp(1.35rem, 2.4vw, 1.8rem);
  font-weight: 750;
  letter-spacing: -0.035em;
  line-height: 1.15;
}

.service-card p {
  margin: 0;
  color: var(--muted);
  font-size: 0.85rem;
  line-height: 1.48;
}

.service-mode-box {
  display: grid;
  gap: 0.38rem;
  justify-items: end;
}

.mode-box-head {
  display: flex;
  align-items: center;
  gap: 0.45rem;
}

.mode-box-label {
  display: inline-flex;
  align-items: center;
  gap: 0.32rem;
  color: var(--muted);
  font-size: 0.76rem;
  font-weight: 600;
}

.service-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
}

.service-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
}

.notice-stack {
  display: grid;
  gap: 0.6rem;
}

.banner-copy {
  display: grid;
  gap: 0.2rem;
  min-width: 0;
}

.banner-copy p {
  margin: 0;
  font-size: 0.8rem;
}

.profile-summary-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
}

.profile-summary-main {
  display: flex;
  align-items: center;
  gap: 0.65rem;
  min-width: 0;
}

.profile-summary-text {
  display: grid;
  gap: 0.1rem;
  min-width: 0;
}

.profile-summary-text strong {
  font-size: 0.88rem;
}

.profile-summary-text small {
  color: var(--muted);
  font-size: 0.76rem;
}

.diag-summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.6rem;
  cursor: pointer;
  list-style: none;
}

.diag-summary::-webkit-details-marker {
  display: none;
}

.diag-summary span {
  display: grid;
  gap: 0.18rem;
}

.diag-summary strong {
  font-size: 0.96rem;
}

.diag-summary small {
  color: var(--muted);
  font-size: 0.78rem;
}

.diag-caret {
  color: var(--muted);
  transition: transform 180ms var(--ease);
}

.diagnostics-card[open] .diag-caret {
  transform: rotate(180deg);
}

.diag-dl {
  margin: 0.85rem 0 0;
}

.diag-dl div {
  display: flex;
  justify-content: space-between;
  gap: 0.8rem;
  padding: 0.42rem 0;
  border-top: 1px solid var(--line);
  font-size: 0.78rem;
}

.diag-dl dt {
  color: var(--muted);
}

.diag-dl dd {
  margin: 0;
  text-align: right;
  overflow-wrap: anywhere;
}

.diagnostics-links {
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 0.45rem;
  margin-top: 0.65rem;
}

@media (max-width: 720px) {
  .service-mode-box {
    justify-items: start;
  }
}

@media (max-width: 600px) {
  .service-actions > button {
    flex: 1 1 auto;
  }
}
</style>
