<script setup lang="ts">
import { computed } from 'vue'
import {
  formatBytes,
  formatCount,
  formatRate,
  metricsSnapshot,
  selectedIface,
  setSelectedIface,
} from '../../stores/metrics'
import SparklineChart from './SparklineChart.vue'

const snap = computed(() => metricsSnapshot.value)
const net = computed(() => snap.value?.network)
const ifaces = computed(() => net.value?.interfaces || [])
const activeIfaceName = computed(() => selectedIface.value || net.value?.selected || ifaces.value[0]?.name || '')
const activeIface = computed(() => {
  const list = ifaces.value
  return list.find((i) => i.name === activeIfaceName.value) || list[0] || null
})

const nfq = computed(() => snap.value?.nfqueue)
const sys = computed(() => snap.value?.system)
const procs = computed(() => snap.value?.processes)
const ct = computed(() => snap.value?.conntrack)
const store = computed(() => snap.value?.storage)
const history = computed(() => snap.value?.history || [])

const rxSeries = computed(() => history.value.map((p) => p.rx))
const txSeries = computed(() => history.value.map((p) => p.tx))
const ppsSeries = computed(() => history.value.map((p) => p.pps))
const cpuSeries = computed(() => history.value.map((p) => p.cpu))
const softirqSeries = computed(() => history.value.map((p) => p.softirq))
const memSeries = computed(() => history.value.map((p) => p.mem))

const ifaceDrops = computed(() => (activeIface.value?.rx_drops || 0) + (activeIface.value?.tx_drops || 0))
const nfqDrops = computed(() => (nfq.value?.queue_dropped || 0) + (nfq.value?.user_dropped || 0))

const cpuWidth = computed(() => Math.min(100, Math.max(0, sys.value?.cpu_pct || 0)))
const softirqWidth = computed(() => Math.min(cpuWidth.value, Math.max(0, sys.value?.softirq_pct || 0)))

const ctTone = computed(() => {
  const pct = ct.value?.pct || 0
  if (pct >= 90) return 'is-bad'
  if (pct >= 75) return 'is-warn'
  return ''
})

function onIfaceChange(ev: Event) {
  setSelectedIface((ev.target as HTMLSelectElement).value)
}
</script>

<template>
  <section class="panel metrics-tray" aria-label="Ключевые показатели системы и трафика">
    <div class="tray-grid">
      <article class="tray-cell">
        <div class="tray-head">
          <span class="tray-title">Сеть</span>
          <select
            v-if="ifaces.length"
            class="tray-select mono"
            :value="activeIfaceName"
            aria-label="Интерфейс для графика сети"
            @change="onIfaceChange"
          >
            <option v-for="item in ifaces" :key="item.name" :value="item.name">
              {{ item.name }} ({{ item.kind }})
            </option>
          </select>
          <span v-else class="tray-hint mono">—</span>
        </div>
        <div class="tray-main mono">
          <span>↓ {{ activeIface ? formatRate(activeIface.rx_bps) : '—' }}</span>
          <span class="tray-sep">/</span>
          <span class="tray-subval">↑ {{ activeIface ? formatRate(activeIface.tx_bps) : '—' }}</span>
        </div>
        <div class="tray-meta">
          <span v-if="activeIface" class="chip mono" :class="activeIface.up ? 'on' : 'is-warn'">
            {{ activeIface.kind }} · {{ activeIface.up ? 'up' : 'down' }}
          </span>
          <span v-if="ifaceDrops > 0" class="chip is-warn mono">потери {{ formatCount(ifaceDrops) }}</span>
          <span v-else-if="activeIface" class="tray-hint mono">
            {{ formatCount(activeIface.rx_pps + activeIface.tx_pps) }} pkt/с
          </span>
        </div>
        <SparklineChart
          :values="rxSeries"
          :secondary-values="txSeries"
          color="var(--accent)"
          secondary-color="var(--warn)"
        />
      </article>

      <article class="tray-cell">
        <div class="tray-head">
          <span class="tray-title">NFQUEUE</span>
          <span class="chip mono">Q{{ nfq?.qnum ?? 300 }}</span>
        </div>
        <div class="tray-main mono">
          <span>{{ nfq?.available ? `${formatCount(nfq.pps)} pkt/с` : '—' }}</span>
        </div>
        <div class="tray-meta">
          <span class="tray-hint mono">всего {{ nfq?.available ? formatCount(nfq.packets) : '—' }}</span>
          <span class="tray-hint mono">очередь {{ nfq?.available ? nfq.queue_len : '—' }}</span>
          <span v-if="nfqDrops > 0" class="chip is-bad mono">дроп {{ formatCount(nfqDrops) }}</span>
        </div>
        <SparklineChart :values="ppsSeries" color="var(--accent)" />
      </article>

      <article class="tray-cell">
        <div class="tray-head">
          <span class="tray-title">CPU и softirq</span>
          <span class="tray-hint mono">load {{ sys?.available ? sys.load1.toFixed(2) : '—' }}</span>
        </div>
        <div class="tray-main mono">
          <span>{{ sys?.available ? `${sys.cpu_pct.toFixed(1)}%` : '—' }}</span>
          <span class="tray-subval">softirq {{ sys?.available ? `${sys.softirq_pct.toFixed(1)}%` : '—' }}</span>
        </div>
        <div class="cpu-bar" :title="sys?.available ? `CPU ${sys.cpu_pct.toFixed(1)}%, softirq ${sys.softirq_pct.toFixed(1)}%` : ''">
          <span class="cpu-bar-total" :style="{ width: `${cpuWidth}%` }" />
          <span class="cpu-bar-softirq" :style="{ width: `${softirqWidth}%` }" />
        </div>
        <div class="tray-meta">
          <span class="tray-hint mono">
            nfqws2 {{ procs?.nfqws2?.running ? `${procs.nfqws2.cpu_pct.toFixed(1)}%` : 'выкл' }}
          </span>
          <span class="tray-hint mono">
            zator {{ procs?.zator?.running ? `${procs.zator.cpu_pct.toFixed(1)}%` : '—' }}
          </span>
        </div>
        <SparklineChart
          :values="cpuSeries"
          :secondary-values="softirqSeries"
          :max="100"
          color="var(--accent)"
          secondary-color="var(--warn)"
        />
      </article>

      <article class="tray-cell">
        <div class="tray-head">
          <span class="tray-title">Память и conntrack</span>
          <span class="tray-hint mono">/tmp {{ store?.available ? formatBytes(store.tmp_free_b) : '—' }}</span>
        </div>
        <div class="tray-main mono">
          <span>{{ sys?.available ? `${sys.mem_pct.toFixed(0)}%` : '—' }}</span>
          <span class="tray-subval">
            {{ sys?.available ? `${formatBytes(sys.mem_used_b)} / ${formatBytes(sys.mem_total_b)}` : '—' }}
          </span>
        </div>
        <div class="tray-meta">
          <span class="tray-hint mono">nfq {{ formatBytes(procs?.nfqws2?.rss_b) }}</span>
          <span class="tray-hint mono">zator {{ formatBytes(procs?.zator?.rss_b) }}</span>
          <span class="chip mono" :class="ctTone">
            {{ ct?.available ? `ct ${formatCount(ct.count)}/${formatCount(ct.max)}` : 'ct —' }}
          </span>
        </div>
        <SparklineChart :values="memSeries" :max="100" color="var(--ok)" />
      </article>
    </div>
  </section>
</template>

<style scoped>
.metrics-tray {
  padding: 0;
  overflow: hidden;
}

.tray-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  background: var(--line);
  gap: 1px;
}

.tray-cell {
  background: var(--surface);
  padding: 0.85rem 0.95rem 0.72rem;
  display: grid;
  gap: 0.42rem;
  min-width: 0;
}

.tray-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.45rem;
  min-height: 1.6rem;
}

.tray-title {
  color: var(--muted);
  font-size: 0.74rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}

.tray-select {
  width: auto;
  max-width: 9.5rem;
  min-height: 1.55rem;
  padding: 0.14rem 0.45rem;
  font-size: 0.73rem;
}

.tray-main {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 0.3rem 0.42rem;
  font-size: 1.05rem;
  font-weight: 700;
  line-height: 1.2;
}

.tray-sep {
  color: var(--muted);
  font-weight: 400;
}

.tray-subval {
  color: var(--ink-2);
  font-size: 0.8rem;
  font-weight: 500;
}

.tray-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.35rem 0.5rem;
  min-height: 1.3rem;
}

.tray-hint {
  color: var(--muted);
  font-size: 0.73rem;
}

.cpu-bar {
  position: relative;
  height: 5px;
  border-radius: var(--radius-pill);
  background: var(--bg-subtle);
  overflow: hidden;
}

.cpu-bar-total,
.cpu-bar-softirq {
  position: absolute;
  top: 0;
  left: 0;
  bottom: 0;
  border-radius: var(--radius-pill);
  transition: width 240ms var(--ease);
}

.cpu-bar-total {
  background: var(--accent);
  opacity: 0.72;
}

.cpu-bar-softirq {
  background: var(--warn);
}

@media (max-width: 960px) {
  .tray-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 560px) {
  .tray-grid {
    grid-template-columns: 1fr;
  }
}
</style>
