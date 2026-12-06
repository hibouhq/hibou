<template>
  <div
    class="rounded-lg border border-surface-border bg-surface-overlay/50 text-xs text-gray-300"
    :class="compact ? 'px-2.5 py-2' : 'px-3.5 py-3'"
  >
    <div class="flex items-start gap-2">
      <component
        :is="iconComponent"
        class="mt-0.5 h-4 w-4 shrink-0 text-gray-400"
        aria-hidden="true"
      />
      <div class="min-w-0 space-y-1">
        <p class="font-medium text-gray-200">
          {{ heading }}
        </p>
        <p class="leading-relaxed text-gray-400">
          {{ body }}
        </p>
        <a
          v-if="actionUrl"
          :href="actionUrl"
          target="_blank"
          rel="noopener noreferrer"
          class="inline-flex items-center gap-1 text-accent hover:underline"
        >
          {{ actionLabel }}
          <ExternalLink class="h-3 w-3" />
        </a>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { AlertCircle, CircleDashed, CircleHelp, CircleOff, CircleSlash, Clock, ExternalLink } from 'lucide-vue-next'
import { computed } from 'vue'

import type { ComponentScorecard } from '@/api/client'
import { projectRepoUrl, scorecardBand } from '@/lib/openssf/scorecard'

const props = withDefaults(
  defineProps<{
    scorecard?: ComponentScorecard | null
    compact?: boolean
    sourceRepo?: string
  }>(),
  {
    scorecard: undefined,
    compact: false,
    sourceRepo: undefined,
  },
)

const band = computed(() => scorecardBand(props.scorecard))

const iconComponent = computed(() => {
  switch (band.value) {
    case 'not_published': return CircleDashed
    case 'pending': return Clock
    case 'unknown_source': return CircleHelp
    case 'unsupported_host': return CircleOff
    case 'error': return AlertCircle
    default: return CircleSlash
  }
})

const heading = computed(() => {
  switch (band.value) {
    case 'not_published': return 'Not published on OpenSSF Scorecard'
    case 'pending': return 'Queued for Scorecard evaluation'
    case 'unknown_source': return 'Unknown source repository'
    case 'unsupported_host': return 'Unsupported source host'
    case 'error': return 'Scorecard lookup failed'
    default: return 'Not evaluated'
  }
})

const body = computed(() => {
  switch (band.value) {
    case 'not_published':
      return 'OpenSSF has no published Scorecard result for this project. A missing result says nothing about its quality.'
    case 'pending':
      return 'This upstream repository has not been fetched yet and is queued within the instance daily lookup budget.'
    case 'unknown_source':
      return 'The package registry did not declare a source repository, so Hibou cannot link it to an OpenSSF Scorecard project.'
    case 'unsupported_host':
      return props.sourceRepo
        ? `Public Scorecard lookups only cover github.com repositories (${props.sourceRepo}).`
        : 'Public Scorecard lookups only cover github.com repositories.'
    case 'error':
      return 'The last refresh from api.scorecard.dev failed. Hibou will retry automatically.'
    default:
      return 'Scorecard lookups are disabled on this instance or no package signal is available yet.'
  }
})

const actionUrl = computed(() => {
  if (band.value === 'not_published' && props.scorecard?.project_key) {
    return projectRepoUrl(props.scorecard.project_key)
  }
  return undefined
})
const actionLabel = computed(() => 'Inspect repository on GitHub')
</script>
