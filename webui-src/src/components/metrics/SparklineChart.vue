<script lang="ts">
let sparkSeq = 0
</script>

<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(defineProps<{
  values: number[]
  secondaryValues?: number[]
  color?: string
  secondaryColor?: string
  max?: number
  height?: number
}>(), {
  color: 'var(--accent)',
  secondaryColor: 'var(--warn)',
  height: 42,
})

const gradId = `z2r-spark-${++sparkSeq}`
const W = 180
const H = 42
const PAD_TOP = 4
const PAD_BOT = 2

const ceiling = computed(() => {
  if (props.max !== undefined && props.max > 0) return props.max
  let peak = 0
  for (const v of props.values) {
    if (Number.isFinite(v) && v > peak) peak = v
  }
  if (props.secondaryValues) {
    for (const v of props.secondaryValues) {
      if (Number.isFinite(v) && v > peak) peak = v
    }
  }
  return peak > 0 ? peak * 1.12 : 1
})

function buildPath(series: number[]): { line: string; area: string } {
  const usableH = H - PAD_TOP - PAD_BOT
  if (!series || series.length < 2) {
    const y = (H - PAD_BOT - usableH * 0.08).toFixed(1)
    return {
      line: `M0 ${y} L${W} ${y}`,
      area: `M0 ${H} L0 ${y} L${W} ${y} L${W} ${H} Z`,
    }
  }
  const maxVal = ceiling.value
  const step = W / (series.length - 1)
  const pts: Array<[string, string]> = series.map((raw, i) => {
    const val = Number.isFinite(raw) ? Math.max(0, raw) : 0
    const ratio = Math.min(1, val / maxVal)
    const x = (i * step).toFixed(1)
    const y = (H - PAD_BOT - ratio * usableH).toFixed(1)
    return [x, y]
  })
  const line = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x} ${y}`).join(' ')
  const area = `${line} L${W} ${H} L0 ${H} Z`
  return { line, area }
}

const primary = computed(() => buildPath(props.values))
const secondary = computed(() => (props.secondaryValues ? buildPath(props.secondaryValues) : null))
</script>

<template>
  <svg
    class="sparkline"
    :style="{ height: `${height}px` }"
    :viewBox="`0 0 ${W} ${H}`"
    preserveAspectRatio="none"
    aria-hidden="true"
  >
    <defs>
      <linearGradient :id="gradId" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" :stop-color="color" stop-opacity="0.26" />
        <stop offset="100%" :stop-color="color" stop-opacity="0.01" />
      </linearGradient>
    </defs>
    <path :d="primary.area" :fill="`url(#${gradId})`" />
    <path
      :d="primary.line"
      fill="none"
      :stroke="color"
      stroke-width="1.65"
      stroke-linecap="round"
      stroke-linejoin="round"
    />
    <path
      v-if="secondary"
      :d="secondary.line"
      fill="none"
      :stroke="secondaryColor"
      stroke-width="1.35"
      stroke-dasharray="3 2.5"
      stroke-linecap="round"
      stroke-linejoin="round"
    />
  </svg>
</template>

<style scoped>
.sparkline {
  display: block;
  width: 100%;
  overflow: visible;
}
</style>
