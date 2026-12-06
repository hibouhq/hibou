<template>
  <div
    v-if="points.length >= 2"
    class="rounded-lg border border-surface-border-subtle bg-surface-overlay/40 px-3 py-2"
  >
    <div class="flex items-center justify-between gap-2 text-[11px]">
      <span class="font-medium text-gray-400">
        Score trend ({{ points.length }} changes)
      </span>
      <span
        v-if="activeDeltaText"
        class="truncate text-gray-300"
      >
        {{ activeDeltaText }}
      </span>
      <span
        v-else-if="netDeltaText"
        class="font-mono tabular-nums text-gray-400"
      >
        {{ netDeltaText }}
      </span>
    </div>

    <div class="mt-1.5 flex items-center gap-3">
      <svg
        :viewBox="`0 0 ${WIDTH} ${HEIGHT}`"
        class="h-10 w-full overflow-visible"
        role="img"
        :aria-label="trendAriaLabel"
        @mouseleave="activeIndex = null"
      >
        <line
          x1="0"
          :y1="yFor(7)"
          :x2="WIDTH"
          :y2="yFor(7)"
          stroke="#39c5cf"
          stroke-opacity="0.2"
          stroke-dasharray="2 2"
        />
        <path
          :d="stepPath"
          fill="none"
          stroke="#39c5cf"
          stroke-width="1.75"
        />
        <g
          v-for="(pt, idx) in plotPoints"
          :key="pt.raw.scored_at"
        >
          <circle
            :cx="pt.x"
            :cy="pt.y"
            :r="activeIndex === idx ? 4 : 2.75"
            :fill="pt.raw.score < 4 ? '#e6edf3' : '#39c5cf'"
            stroke="#0d1117"
            stroke-width="1"
            class="cursor-pointer"
            tabindex="0"
            :aria-label="`${shortDate(pt.raw.scored_at)}: ${pt.raw.score.toFixed(1)}`"
            @mouseenter="activeIndex = idx"
            @focus="activeIndex = idx"
            @blur="activeIndex = activeIndex === idx ? null : activeIndex"
          />
        </g>
      </svg>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'

import type { ScorecardHistoryPoint } from '@/api/client'

const WIDTH = 240
const HEIGHT = 36
const PAD_X = 6
const PAD_Y = 4

const props = defineProps<{
  history: ScorecardHistoryPoint[]
}>()

const activeIndex = ref<number | null>(null)

const points = computed(() =>
  [...props.history].sort((a, b) => new Date(a.scored_at).getTime() - new Date(b.scored_at).getTime()),
)

function yFor(score: number): number {
  const clamped = Math.max(0, Math.min(10, score))
  const innerH = HEIGHT - PAD_Y * 2
  return PAD_Y + innerH * (1 - clamped / 10)
}

const plotPoints = computed(() => {
  const list = points.value
  if (list.length === 0) return []
  const innerW = WIDTH - PAD_X * 2
  return list.map((raw, idx) => ({
    raw,
    x: list.length === 1 ? WIDTH / 2 : PAD_X + (idx / (list.length - 1)) * innerW,
    y: yFor(raw.score),
  }))
})

const stepPath = computed(() => {
  const pts = plotPoints.value
  if (pts.length === 0) return ''
  let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`
  for (let i = 1; i < pts.length; i++) {
    // Step path reflects that history records only changed states
    d += ` H ${pts[i].x.toFixed(1)} V ${pts[i].y.toFixed(1)}`
  }
  return d
})

const netDeltaText = computed(() => {
  const list = points.value
  if (list.length < 2) return ''
  const first = list[0].score
  const last = list[list.length - 1].score
  const diff = last - first
  if (Math.abs(diff) < 0.05) return `${last.toFixed(1)} steady`
  return `${first.toFixed(1)} → ${last.toFixed(1)}`
})

const activeDeltaText = computed(() => {
  if (activeIndex.value === null) return ''
  const idx = activeIndex.value
  const list = points.value
  const current = list[idx]
  if (!current) return ''
  const dateLabel = shortDate(current.scored_at)
  if (idx === 0) {
    return `${dateLabel}: ${current.score.toFixed(1)}`
  }
  const prev = list[idx - 1]
  const changes: string[] = []
  for (const [name, score] of Object.entries(current.check_scores ?? {})) {
    const old = prev.check_scores?.[name]
    if (typeof old === 'number' && old !== score) {
      changes.push(`${name} ${old} → ${score}`)
    }
  }
  const summary = changes.slice(0, 2).join(', ')
  return `${dateLabel}: ${current.score.toFixed(1)}${summary ? ` (${summary})` : ''}`
})

const trendAriaLabel = computed(() => {
  if (points.value.length < 2) return 'OpenSSF Scorecard history'
  const first = points.value[0]
  const last = points.value[points.value.length - 1]
  return `Scorecard trend from ${first.score.toFixed(1)} to ${last.score.toFixed(1)} across ${points.value.length} recorded changes`
})

function shortDate(iso: string): string {
  return new Date(iso).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
}
</script>
