<template>
  <div class="space-y-3">
    <div
      v-if="attentionChecks.length > 0"
      class="space-y-1.5"
    >
      <div class="flex items-center justify-between text-[11px] font-semibold uppercase tracking-[0.14em] text-gray-400">
        <span>Needs attention ({{ attentionChecks.length }})</span>
        <span
          v-if="detailsError"
          class="font-normal normal-case tracking-normal text-gray-500"
        >
          Live check details unavailable: {{ detailsError }}
        </span>
      </div>

      <div class="divide-y divide-surface-border-subtle overflow-hidden rounded-xl border border-surface-border-subtle bg-surface-overlay/30">
        <div
          v-for="check in attentionChecks"
          :key="check.name"
          class="px-3 py-2.5 text-xs"
        >
          <div class="flex flex-wrap items-center gap-2">
            <span class="font-medium text-gray-100">{{ check.name }}</span>
            <span
              class="rounded border px-1.5 py-px text-[10px] font-medium uppercase tracking-wide"
              :class="tierBadgeClass(check.name)"
            >{{ tierLabel(check.name) }}</span>
            <div class="ml-auto flex items-center gap-2.5">
              <div
                class="h-1.5 w-16 overflow-hidden rounded-full bg-surface-border"
                aria-hidden="true"
              >
                <div
                  class="h-full rounded-full"
                  :class="check.score === 0 ? 'bg-gray-500/40' : 'bg-gray-300'"
                  :style="{ width: `${Math.max(check.score * 10, check.score === 0 ? 0 : 8)}%` }"
                />
              </div>
              <span class="w-8 text-right font-mono font-semibold tabular-nums text-gray-100">{{ check.score }}/10</span>
              <a
                :href="checkDocUrl(check.name, scorecard.scorecard_version)"
                target="_blank"
                rel="noopener noreferrer"
                class="inline-flex items-center gap-0.5 text-[11px] text-accent hover:underline"
              >
                Docs
                <ExternalLink class="h-3 w-3" />
              </a>
            </div>
          </div>

          <p
            v-if="check.reason"
            class="mt-1 text-gray-400"
          >
            {{ check.reason }}
          </p>
          <p
            v-if="isCrawlBranchProtectionCaveat(check)"
            class="mt-1 text-[11px] text-gray-500"
          >
            Note: weekly OpenSSF crawl runs without repository admin permissions and often under-reports Branch-Protection.
          </p>

          <div
            v-if="canShowDetails"
            class="mt-1.5"
          >
            <button
              type="button"
              class="inline-flex items-center gap-1 text-[11px] text-gray-400 transition hover:text-gray-200"
              :aria-expanded="expandedChecks.has(check.name)"
              @click="toggleCheckDetails(check.name)"
            >
              <ChevronRight
                class="h-3 w-3 transition-transform"
                :class="expandedChecks.has(check.name) ? 'rotate-90' : ''"
              />
              {{ expandedChecks.has(check.name) ? 'Hide evidence' : 'Inspect evidence' }}
            </button>
            <div
              v-if="expandedChecks.has(check.name)"
              class="mt-1.5 rounded-lg border border-surface-border-subtle bg-surface px-2.5 py-2 font-mono text-[11px] text-gray-400"
            >
              <p v-if="loadingDetails && !detailsByCheck">
                Fetching check details from OpenSSF Scorecard…
              </p>
              <ul
                v-else-if="detailsFor(check.name).length > 0"
                class="space-y-1"
              >
                <li
                  v-for="(line, idx) in detailsFor(check.name)"
                  :key="idx"
                  class="break-all"
                >
                  {{ line }}
                </li>
              </ul>
              <p v-else>
                No extra detail lines reported for this check.
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>

    <div
      v-if="passingChecks.length > 0"
      class="space-y-1.5"
    >
      <button
        type="button"
        class="inline-flex items-center gap-1.5 rounded-md border border-surface-border px-2.5 py-1 text-xs text-gray-300 transition hover:border-posture/50 hover:text-white"
        :aria-expanded="showAllChecks"
        @click="showAllChecks = !showAllChecks"
      >
        <ChevronRight
          class="h-3.5 w-3.5 transition-transform"
          :class="showAllChecks ? 'rotate-90' : ''"
        />
        {{ showAllChecks ? `Hide ${passingChecks.length} stronger checks` : `Show all ${totalEvaluatedCount} evaluated checks` }}
      </button>

      <div
        v-if="showAllChecks"
        class="divide-y divide-surface-border-subtle overflow-hidden rounded-xl border border-surface-border-subtle bg-surface-overlay/20"
      >
        <div
          v-for="check in passingChecks"
          :key="check.name"
          class="px-3 py-2 text-xs"
        >
          <div class="flex flex-wrap items-center gap-2">
            <span class="font-medium text-gray-200">{{ check.name }}</span>
            <span
              class="rounded border px-1.5 py-px text-[10px] font-medium uppercase tracking-wide"
              :class="tierBadgeClass(check.name)"
            >{{ tierLabel(check.name) }}</span>
            <div class="ml-auto flex items-center gap-2.5">
              <div
                class="h-1.5 w-16 overflow-hidden rounded-full bg-surface-border"
                aria-hidden="true"
              >
                <div
                  class="h-full rounded-full"
                  :class="check.score >= 7 ? 'bg-posture' : 'bg-posture-soft'"
                  :style="{ width: `${check.score * 10}%` }"
                />
              </div>
              <span class="w-8 text-right font-mono tabular-nums text-posture">{{ check.score }}/10</span>
              <a
                :href="checkDocUrl(check.name, scorecard.scorecard_version)"
                target="_blank"
                rel="noopener noreferrer"
                class="inline-flex items-center gap-0.5 text-[11px] text-accent hover:underline"
              >
                Docs
                <ExternalLink class="h-3 w-3" />
              </a>
            </div>
          </div>
          <p
            v-if="check.reason"
            class="mt-0.5 text-gray-400"
          >
            {{ check.reason }}
          </p>
        </div>
      </div>
    </div>

    <details
      v-if="notApplicableChecks.length > 0"
      class="rounded-xl border border-surface-border-subtle bg-surface-overlay/20 px-3 py-2 text-xs text-gray-400"
    >
      <summary class="cursor-pointer select-none font-medium text-gray-300 hover:text-white">
        Not applicable ({{ notApplicableChecks.length }}) — could not run or does not apply
      </summary>
      <ul class="mt-2 divide-y divide-surface-border-subtle">
        <li
          v-for="check in notApplicableChecks"
          :key="check.name"
          class="py-1.5"
        >
          <div class="flex items-center justify-between gap-2">
            <span class="font-medium text-gray-300">{{ check.name }}</span>
            <span class="font-mono text-[11px] text-gray-500">N/A (-1)</span>
          </div>
          <p
            v-if="check.reason"
            class="mt-0.5 text-[11px] text-gray-500"
          >
            {{ check.reason }}
          </p>
        </li>
      </ul>
    </details>

    <p class="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-gray-500">
      <span>OpenSSF Scorecard reports</span>
      <span v-if="scorecard.scored_commit">
        · commit <span class="font-mono text-gray-400">{{ scorecard.scored_commit.slice(0, 7) }}</span>
      </span>
      <span v-if="scorecard.scorecard_version">
        · Scorecard {{ scorecard.scorecard_version }}
      </span>
      <span v-if="scorecard.scored_at">
        · scored <DateTime :value="scorecard.scored_at" />
      </span>
    </p>
  </div>
</template>

<script setup lang="ts">
import { ChevronRight, ExternalLink } from 'lucide-vue-next'
import { computed, ref } from 'vue'

import type { ComponentScorecard } from '@/api/client'
import DateTime from '@/components/DateTime.vue'
import {
  RISK_TIER_LABELS,
  checkDocUrl,
  checkRiskTier,
  isCrawlBranchProtectionCaveat,
  sortChecksByRisk,
} from '@/lib/openssf/scorecard'

const props = defineProps<{
  scorecard: ComponentScorecard
  canShowDetails?: boolean
  detailsByCheck?: Record<string, string[]>
  loadingDetails?: boolean
  detailsError?: string
}>()

const emit = defineEmits<{
  (event: 'request-details'): void
}>()

const showAllChecks = ref(false)
const expandedChecks = ref(new Set<string>())
let detailsRequested = false

const checks = computed(() => props.scorecard.checks ?? [])

const attentionChecks = computed(() => {
  const weak = checks.value.filter((c) => c.score >= 0 && c.score < 5)
  const sortedByRisk = sortChecksByRisk(weak)
  return sortedByRisk.sort((a, b) => a.score - b.score)
})

const passingChecks = computed(() =>
  sortChecksByRisk(checks.value.filter((c) => c.score >= 5)),
)

const notApplicableChecks = computed(() =>
  sortChecksByRisk(checks.value.filter((c) => c.score < 0)),
)

const totalEvaluatedCount = computed(() => attentionChecks.value.length + passingChecks.value.length)

function tierLabel(name: string): string {
  return RISK_TIER_LABELS[checkRiskTier(name)]
}

function tierBadgeClass(name: string): string {
  const tier = checkRiskTier(name)
  if (tier === 'critical') return 'border-gray-400/60 bg-white/10 text-gray-200'
  if (tier === 'high') return 'border-surface-border bg-surface-overlay text-gray-300'
  return 'border-surface-border-subtle text-gray-500'
}

function detailsFor(name: string): string[] {
  return props.detailsByCheck?.[name] ?? []
}

function toggleCheckDetails(name: string) {
  const next = new Set(expandedChecks.value)
  if (next.has(name)) {
    next.delete(name)
  } else {
    next.add(name)
    if (!detailsRequested && !props.detailsByCheck) {
      detailsRequested = true
      emit('request-details')
    }
  }
  expandedChecks.value = next
}
</script>
