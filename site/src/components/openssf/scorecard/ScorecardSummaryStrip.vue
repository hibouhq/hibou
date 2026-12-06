<template>
  <div
    v-if="summary.hasAnyScorecardSignal"
    class="flex flex-wrap items-center gap-2 rounded-xl border border-surface-border-subtle bg-surface-overlay/30 px-3 py-2 text-xs text-gray-400"
  >
    <span class="font-medium text-gray-300">
      OpenSSF Scorecard: <span class="tabular-nums text-white">{{ summary.scored }}</span> of <span class="tabular-nums">{{ summary.total }}</span> scored
    </span>
    <button
      v-for="chip in chips"
      :key="chip.key"
      type="button"
      class="rounded-full border px-2 py-0.5 text-[11px] transition"
      :class="chipClass(chip)"
      :aria-pressed="isChipActive(chip)"
      :title="chip.title"
      @click="toggleChip(chip)"
    >
      {{ chip.label }}
    </button>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'

import { OPENSSF_SCORE_FILTER_KEY, type PostureSummary } from '@/lib/openssf/scorecard'

interface SummaryChip {
  key: string
  label: string
  scoreValue: string
  relationship?: 'direct' | 'indirect'
  clearRelationship?: boolean
  dashed?: boolean
  muted?: boolean
  title: string
}

const props = withDefaults(defineProps<{
  summary: PostureSummary
  filters: Record<string, string>
  showRelationshipSplit?: boolean
}>(), {
  showRelationshipSplit: false,
})

const emit = defineEmits<{
  (event: 'update:filters', value: Record<string, string>): void
}>()

const chips = computed<SummaryChip[]>(() => {
  const list: SummaryChip[] = []
  const { summary, showRelationshipSplit } = props

  if (showRelationshipSplit && summary.weakDirect > 0) {
    list.push({
      key: 'weak-direct',
      label: `${summary.weakDirect} weak direct`,
      scoreValue: 'weak',
      relationship: 'direct',
      dashed: true,
      title: 'Direct dependencies with an overall OpenSSF Scorecard score below 4.0 / 10',
    })
  } else if (summary.weak > 0) {
    list.push({
      key: 'weak',
      label: `${summary.weak} weak`,
      scoreValue: 'weak',
      clearRelationship: showRelationshipSplit,
      dashed: true,
      title: 'Dependencies with an overall OpenSSF Scorecard score below 4.0 / 10',
    })
  }

  if (showRelationshipSplit && summary.weakIndirect > 0) {
    list.push({
      key: 'weak-indirect',
      label: `${summary.weakIndirect} weak indirect`,
      scoreValue: 'weak',
      relationship: 'indirect',
      title: 'Transitive dependencies with an overall OpenSSF Scorecard score below 4.0 / 10',
    })
  }

  if (summary.maintainedZero > 0) {
    list.push({
      key: 'inactive',
      label: `${summary.maintainedZero} inactive (90d)`,
      scoreValue: 'inactive',
      title: 'OpenSSF Scorecard Maintained check is 0/10 (0 default-branch commits and 0 maintainer issue comments in the last 90 days; stable projects without recent commits can also score 0)',
    })
  }

  if (summary.dangerousWorkflowZero > 0) {
    list.push({
      key: 'dangerous-workflow',
      label: `${summary.dangerousWorkflowZero} dangerous workflow`,
      scoreValue: 'dangerous-workflow',
      title: 'OpenSSF Scorecard Dangerous-Workflow check is 0/10 (unsafe GitHub Actions patterns such as untrusted checkout or script injection)',
    })
  }

  if (summary.notPublished > 0) {
    list.push({
      key: 'not-published',
      label: `${summary.notPublished} not published`,
      scoreValue: 'not-published',
      muted: true,
      title: 'OpenSSF Scorecard has no published result for these upstream repositories; this says nothing about their quality',
    })
  }

  return list
})

function isChipActive(chip: SummaryChip): boolean {
  const activeScore = props.filters[OPENSSF_SCORE_FILTER_KEY]
  if (activeScore !== chip.scoreValue) return false
  if (chip.relationship) return props.filters.relationship === chip.relationship
  if (chip.clearRelationship) return !props.filters.relationship
  return true
}

function chipClass(chip: SummaryChip): string {
  if (isChipActive(chip)) {
    return 'border-posture bg-posture/15 text-posture'
  }
  if (chip.dashed) {
    return 'border-dashed border-gray-500/70 bg-white/[0.04] text-gray-200 hover:border-gray-300'
  }
  return chip.muted
    ? 'border-surface-border text-gray-400 hover:border-gray-400'
    : 'border-surface-border text-gray-300 hover:border-gray-400'
}

function toggleChip(chip: SummaryChip) {
  const next = { ...props.filters }
  if (isChipActive(chip)) {
    delete next[OPENSSF_SCORE_FILTER_KEY]
    if (chip.relationship) delete next.relationship
    emit('update:filters', next)
    return
  }

  next[OPENSSF_SCORE_FILTER_KEY] = chip.scoreValue
  if (chip.relationship) {
    next.relationship = chip.relationship
  } else if (chip.clearRelationship) {
    delete next.relationship
  }
  emit('update:filters', next)
}
</script>
