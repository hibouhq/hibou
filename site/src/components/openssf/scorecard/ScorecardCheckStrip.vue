<template>
  <div
    class="space-y-1.5"
    @mouseleave="hoveredName = null"
  >
    <div
      class="flex flex-wrap items-center gap-1"
      role="group"
      aria-label="OpenSSF Scorecard check fingerprint"
    >
      <template
        v-for="(group, gIndex) in groupedChecks"
        :key="group.tier"
      >
        <span
          v-if="gIndex > 0"
          class="mx-0.5 h-3 w-px bg-surface-border"
          aria-hidden="true"
        />
        <div class="inline-flex items-end gap-[2px]">
          <button
            v-for="check in group.checks"
            :key="check.name"
            type="button"
            class="group relative flex items-end rounded-[1px] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent"
            :class="compact ? 'h-3 w-1.5' : 'h-4 w-2'"
            :aria-label="`${check.name} (${group.label}): ${check.score < 0 ? 'not applicable' : `${check.score} of 10`}`"
            @mouseenter="hoveredName = check.name"
            @focus="hoveredName = check.name"
            @blur="hoveredName = hoveredName === check.name ? null : hoveredName"
            @click.stop="hoveredName = check.name"
          >
            <span
              class="block w-full rounded-[1px] transition-all"
              :class="cellClass(check.score, hoveredName === check.name)"
              :style="cellStyle(check.score)"
            />
          </button>
        </div>
      </template>
    </div>

    <div
      v-if="!compact"
      class="flex items-center justify-between gap-2 text-[10px] text-gray-500"
    >
      <span
        v-if="activeCheck"
        class="truncate text-gray-300"
      >
        <span class="font-medium text-gray-100">{{ activeCheck.name }}</span>
        <span> · {{ activeTierLabel }} · </span>
        <span class="font-mono tabular-nums">{{ activeCheck.score < 0 ? 'N/A' : `${activeCheck.score}/10` }}</span>
        <span
          v-if="activeCheck.reason"
          class="text-gray-400"
        > — {{ activeCheck.reason }}</span>
      </span>
      <span
        v-else
        class="text-gray-500"
      >
        Hover or focus any bar to inspect check · grouped Critical → Low
      </span>
    </div>
    <div
      v-else-if="activeCheck"
      class="truncate text-[11px] text-gray-300"
    >
      <span class="font-medium text-gray-100">{{ activeCheck.name }}</span>
      <span class="font-mono tabular-nums"> {{ activeCheck.score < 0 ? 'N/A' : `${activeCheck.score}/10` }}</span>
      <span
        v-if="activeCheck.reason"
        class="text-gray-400"
      > — {{ activeCheck.reason }}</span>
    </div>

    <ul class="sr-only">
      <li
        v-for="check in sortedChecks"
        :key="`sr-${check.name}`"
      >
        {{ check.name }}: {{ check.score < 0 ? 'not applicable' : `${check.score} of 10` }}{{ check.reason ? ` (${check.reason})` : '' }}
      </li>
    </ul>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'

import type { ScorecardCheck } from '@/api/client'
import { RISK_TIER_LABELS, checkRiskTier, sortChecksByRisk, type ScorecardRiskTier } from '@/lib/openssf/scorecard'

const props = withDefaults(
  defineProps<{
    checks: ScorecardCheck[]
    compact?: boolean
  }>(),
  {
    compact: false,
  },
)

const hoveredName = ref<string | null>(null)
const sortedChecks = computed(() => sortChecksByRisk(props.checks))

const groupedChecks = computed(() => {
  const order: ScorecardRiskTier[] = ['critical', 'high', 'medium', 'low', 'other']
  const buckets = new Map<ScorecardRiskTier, ScorecardCheck[]>()
  for (const check of sortedChecks.value) {
    const tier = checkRiskTier(check.name)
    const list = buckets.get(tier) ?? []
    list.push(check)
    buckets.set(tier, list)
  }
  return order
    .filter((tier) => (buckets.get(tier)?.length ?? 0) > 0)
    .map((tier) => ({
      tier,
      label: RISK_TIER_LABELS[tier],
      checks: buckets.get(tier) ?? [],
    }))
})

const activeCheck = computed(() =>
  hoveredName.value ? sortedChecks.value.find((c) => c.name === hoveredName.value) ?? null : null,
)
const activeTierLabel = computed(() =>
  activeCheck.value ? RISK_TIER_LABELS[checkRiskTier(activeCheck.value.name)] : '',
)

function cellClass(score: number, active: boolean): string {
  const ring = active ? 'ring-1 ring-white/80' : ''
  if (score < 0) {
    return `h-full border border-dashed border-gray-600/80 bg-transparent ${ring}`
  }
  if (score === 0) {
    return `h-full border border-gray-400/70 bg-[repeating-linear-gradient(-45deg,#30363d,#30363d_2px,transparent_2px,transparent_4px)] ${ring}`
  }
  if (score < 5) {
    return `bg-gray-300/80 ${ring}`
  }
  if (score < 7) {
    return `bg-posture-soft ${ring}`
  }
  return `bg-posture ${ring}`
}

function cellStyle(score: number): Record<string, string> | undefined {
  if (score <= 0) return undefined
  const pct = Math.max(25, Math.min(100, score * 10))
  return { height: `${pct}%` }
}
</script>
