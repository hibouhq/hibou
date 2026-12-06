<template>
  <component
    :is="interactive ? 'button' : 'span'"
    :type="interactive ? 'button' : undefined"
    :role="interactive ? undefined : 'img'"
    :aria-label="ariaText"
    :aria-expanded="interactive ? ariaExpanded : undefined"
    :aria-haspopup="interactive ? 'dialog' : undefined"
    class="inline-flex shrink-0 items-center justify-center rounded-md transition select-none"
    :class="[
      containerClass,
      interactive
        ? 'cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-1 focus-visible:ring-offset-surface'
        : '',
      active ? 'ring-1 ring-posture/70 bg-posture/10' : '',
    ]"
  >
    <!-- md: 10-segment radial gauge + numeric score + band label -->
    <template v-if="size === 'md'">
      <span class="relative inline-flex h-9 w-9 shrink-0 items-center justify-center">
        <svg
          viewBox="0 0 36 36"
          class="h-9 w-9 -rotate-90"
          aria-hidden="true"
        >
          <template v-if="scored">
            <circle
              v-for="seg in 10"
              :key="seg"
              cx="18"
              cy="18"
              r="14"
              fill="none"
              :stroke="segmentColor(seg)"
              stroke-width="3.2"
              stroke-dasharray="6.8 81.2"
              :stroke-dashoffset="0"
              :transform="`rotate(${(seg - 1) * 36} 18 18)`"
              stroke-linecap="butt"
            />
          </template>
          <circle
            v-else
            cx="18"
            cy="18"
            r="14"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-dasharray="3 3"
            class="text-gray-600"
          />
        </svg>
        <span
          v-if="scored"
          class="absolute font-mono text-[11px] font-semibold tabular-nums"
          :class="band === 'weak' ? 'text-gray-100' : 'text-posture'"
        >{{ formattedScore }}</span>
        <component
          :is="missingIcon"
          v-else
          class="absolute h-4 w-4 text-gray-500"
          aria-hidden="true"
        />
      </span>
      <span class="flex flex-col text-left leading-tight">
        <span
          class="text-xs font-semibold"
          :class="band === 'weak' ? 'text-gray-100' : scored ? 'text-posture' : 'text-gray-400'"
        >{{ bandLabel }}</span>
        <span
          v-if="stale && ageDays !== null"
          class="text-[11px] text-gray-400 tabular-nums"
        >
          {{ ageDays }}d ago · stale
        </span>
        <span
          v-else-if="scored && ageDays !== null"
          class="text-[11px] text-gray-500 tabular-nums"
        >
          {{ ageDays === 0 ? 'today' : `${ageDays}d ago` }}
        </span>
      </span>
    </template>

    <!-- xs / sm: crisp continuous ring + tabular score or distinct missing glyph -->
    <template v-else>
      <span
        class="relative inline-flex shrink-0 items-center justify-center"
        :class="ringBoxClass"
      >
        <svg
          v-if="scored"
          viewBox="0 0 20 20"
          class="h-full w-full -rotate-90"
          aria-hidden="true"
        >
          <circle
            cx="10"
            cy="10"
            r="7.5"
            fill="none"
            stroke="#30363d"
            stroke-width="2.4"
          />
          <circle
            cx="10"
            cy="10"
            r="7.5"
            fill="none"
            :stroke="arcStroke"
            stroke-width="2.4"
            stroke-linecap="round"
            :stroke-dasharray="CIRCUMFERENCE"
            :stroke-dashoffset="dashOffset"
          />
        </svg>
        <component
          :is="missingIcon"
          v-else
          class="text-gray-500"
          :class="size === 'xs' ? 'h-3.5 w-3.5' : 'h-4 w-4'"
          aria-hidden="true"
        />
        <!-- Stale or cached-with-error indicator dot -->
        <span
          v-if="hasErrorOverlay"
          class="absolute -right-0.5 -top-0.5 flex h-2.5 w-2.5 items-center justify-center rounded-full bg-surface text-[8px] font-bold text-gray-200 ring-1 ring-gray-400"
          aria-hidden="true"
        >!</span>
        <span
          v-else-if="stale"
          class="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full border border-gray-300 bg-surface"
          aria-hidden="true"
        />
      </span>
      <span
        v-if="scored"
        class="font-mono tabular-nums leading-none"
        :class="scoreTextClass"
      >{{ formattedScore }}</span>
      <span
        v-else
        class="leading-none text-gray-500"
        :class="size === 'xs' ? 'text-[11px]' : 'text-xs'"
      >{{ compactMissingLabel }}</span>
      <span
        v-if="stale && ageDays !== null && size !== 'xs'"
        class="text-[10px] text-gray-400 tabular-nums"
      >· {{ ageDays }}d</span>
    </template>
  </component>
</template>

<script setup lang="ts">
import { AlertCircle, CircleDashed, CircleHelp, CircleOff, CircleSlash, Clock } from 'lucide-vue-next'
import { computed } from 'vue'

import type { ComponentScorecard } from '@/api/client'
import {
  SCORECARD_DEPENDENCY_STALE_DAYS,
  hasScore,
  isScorecardStale,
  scorecardAgeDays,
  scorecardAriaLabel,
  scorecardBand,
  scorecardBandLabel,
} from '@/lib/openssf/scorecard'

const CIRCUMFERENCE = 2 * Math.PI * 7.5

const props = withDefaults(
  defineProps<{
    scorecard?: ComponentScorecard | null
    size?: 'xs' | 'sm' | 'md'
    interactive?: boolean
    staleDays?: number
    active?: boolean
    ariaExpanded?: boolean
  }>(),
  {
    scorecard: undefined,
    size: 'xs',
    interactive: false,
    staleDays: SCORECARD_DEPENDENCY_STALE_DAYS,
    active: false,
    ariaExpanded: undefined,
  },
)

const band = computed(() => scorecardBand(props.scorecard))
const bandLabel = computed(() => scorecardBandLabel(band.value))
const scored = computed(() => hasScore(props.scorecard))
const stale = computed(() => isScorecardStale(props.scorecard, props.staleDays))
const ageDays = computed(() => scorecardAgeDays(props.scorecard))
const hasErrorOverlay = computed(() => scored.value && props.scorecard?.status === 'error')
const formattedScore = computed(() => (hasScore(props.scorecard) ? props.scorecard.score.toFixed(1) : '—'))
const ariaText = computed(() => scorecardAriaLabel(props.scorecard, props.staleDays))

const filledSegments = computed(() => {
  if (!hasScore(props.scorecard)) return 0
  return Math.max(1, Math.min(10, Math.round(props.scorecard.score)))
})

function segmentColor(index: number): string {
  if (index > filledSegments.value) return '#262c34'
  if (band.value === 'weak') return '#d0d7de'
  if (band.value === 'fair') return '#56b6c2'
  return '#39c5cf'
}

const arcStroke = computed(() => {
  if (band.value === 'weak') return '#e6edf3'
  if (band.value === 'fair') return '#56b6c2'
  return '#39c5cf'
})

const dashOffset = computed(() => {
  if (!hasScore(props.scorecard)) return CIRCUMFERENCE
  const pct = Math.max(0.06, Math.min(1, props.scorecard.score / 10))
  return CIRCUMFERENCE * (1 - pct)
})

const missingIcon = computed(() => {
  switch (band.value) {
    case 'not_published': return CircleDashed
    case 'pending': return Clock
    case 'unknown_source': return CircleHelp
    case 'unsupported_host': return CircleOff
    case 'error': return AlertCircle
    default: return CircleSlash
  }
})

const compactMissingLabel = computed(() => {
  switch (band.value) {
    case 'not_published': return '—'
    case 'pending': return 'Queued'
    case 'unknown_source': return 'No repo'
    case 'unsupported_host': return 'Host'
    case 'error': return 'Error'
    default: return 'N/A'
  }
})

const ringBoxClass = computed(() => (props.size === 'xs' ? 'h-4 w-4' : 'h-5 w-5'))

const scoreTextClass = computed(() => {
  const sizePart = props.size === 'xs' ? 'text-xs' : 'text-[13px]'
  if (band.value === 'weak') return `${sizePart} font-semibold text-gray-100`
  if (band.value === 'fair') return `${sizePart} font-medium text-gray-200`
  return `${sizePart} font-medium text-gray-200`
})

const containerClass = computed(() => {
  if (props.size === 'md') {
    return 'gap-2.5 rounded-lg border border-surface-border bg-surface-overlay/60 px-2.5 py-1.5'
  }
  const minWidth = props.size === 'xs' ? 'min-w-[3.75rem]' : 'min-w-[4.25rem]'
  const touchMin = props.interactive ? 'min-h-[24px] px-1.5 py-0.5' : 'px-1 py-0.5'
  if (band.value === 'weak') {
    return `${minWidth} ${touchMin} gap-1.5 border border-dashed border-gray-400/70 bg-white/[0.04] hover:border-gray-200 hover:bg-white/[0.08]`
  }
  if (scored.value) {
    return `${minWidth} ${touchMin} gap-1.5 border border-transparent hover:border-posture/40 hover:bg-posture/10`
  }
  return `${minWidth} ${touchMin} gap-1 border border-transparent hover:border-surface-border hover:bg-surface-overlay/60`
})
</script>
