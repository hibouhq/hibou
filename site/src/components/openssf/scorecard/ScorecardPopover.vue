<template>
  <span
    ref="anchorRef"
    v-bind="$attrs"
    class="inline-flex"
    @mouseenter="scheduleOpen"
    @mouseleave="scheduleClose"
    @click.stop="togglePinned"
    @keydown.enter.stop.prevent="togglePinned"
    @keydown.space.stop.prevent="togglePinned"
  >
    <slot
      :open="isOpen"
      :toggle="togglePinned"
    />
  </span>

  <Teleport to="body">
    <div
      v-if="isOpen"
      ref="panelRef"
      role="dialog"
      :aria-labelledby="headingId"
      class="z-[75]"
      :class="isMobile
        ? 'fixed inset-x-0 bottom-0 rounded-t-2xl border-t border-surface-border bg-surface-raised p-4 shadow-2xl'
        : 'fixed w-[22rem] max-w-[calc(100vw-1rem)] rounded-xl border border-surface-border bg-surface-raised p-3.5 shadow-2xl'"
      :style="isMobile ? undefined : panelStyle"
      @click.stop
      @mouseenter="cancelClose"
      @mouseleave="scheduleClose"
      @keydown.esc.stop="closePopover(true)"
    >
      <div class="flex items-start justify-between gap-2">
        <div class="min-w-0">
          <p
            :id="headingId"
            class="text-[11px] font-semibold uppercase tracking-[0.14em] text-gray-400"
          >
            OpenSSF Scorecard reports
          </p>
          <a
            v-if="repoHref"
            :href="repoHref"
            target="_blank"
            rel="noopener noreferrer"
            class="mt-0.5 inline-flex max-w-full items-center gap-1 truncate font-mono text-xs text-accent hover:underline"
          >
            <span class="truncate">{{ projectKey }}</span>
            <ExternalLink class="h-3 w-3 shrink-0" />
          </a>
          <p
            v-else-if="projectKey"
            class="mt-0.5 truncate font-mono text-xs text-gray-300"
          >
            {{ projectKey }}
          </p>
        </div>

        <button
          type="button"
          class="rounded p-1 text-gray-500 transition hover:bg-white/5 hover:text-gray-200"
          aria-label="Close Scorecard details"
          @click="closePopover(true)"
        >
          <X class="h-3.5 w-3.5" />
        </button>
      </div>

      <template v-if="scored && scorecard">
        <div class="mt-2.5 flex items-center justify-between gap-3 rounded-lg border border-surface-border-subtle bg-surface-overlay/50 px-2.5 py-2">
          <div class="flex items-baseline gap-2">
            <span
              class="font-mono text-lg font-semibold tabular-nums"
              :class="band === 'weak' ? 'text-gray-100' : 'text-posture'"
            >{{ scorecard.score?.toFixed(1) }}</span>
            <span class="text-xs text-gray-400">/ 10 · {{ bandLabel }}</span>
          </div>
          <span
            v-if="scorecard.scored_at"
            class="text-[11px] text-gray-500"
          >
            <DateTime :value="scorecard.scored_at" />
          </span>
        </div>

        <div
          v-if="scorecard.checks?.length"
          class="mt-2.5"
        >
          <ScorecardCheckStrip
            :checks="scorecard.checks"
            compact
          />
        </div>

        <div
          v-if="weakestChecks.length > 0"
          class="mt-2.5 space-y-1.5"
        >
          <p class="text-[10px] font-semibold uppercase tracking-[0.14em] text-gray-500">
            Weakest evaluated checks
          </p>
          <ul class="space-y-1 text-xs">
            <li
              v-for="check in weakestChecks"
              :key="check.name"
              class="flex items-baseline gap-2"
            >
              <span class="shrink-0 font-mono text-[11px] font-semibold tabular-nums text-gray-200">{{ check.score }}/10</span>
              <span class="shrink-0 font-medium text-gray-200">{{ check.name }}</span>
              <span
                v-if="check.reason"
                class="min-w-0 truncate text-[11px] text-gray-400"
              >{{ check.reason }}</span>
            </li>
          </ul>
        </div>
        <p
          v-else-if="scorecard.checks?.length"
          class="mt-2.5 text-xs text-gray-400"
        >
          All evaluated checks scored 5/10 or higher.
        </p>

        <p
          v-if="repoCount && repoCount > 0"
          class="mt-2.5 text-[11px] text-gray-400"
        >
          Used by <span class="font-medium text-gray-200">{{ repoCount }}</span> {{ repoCount === 1 ? 'repository' : 'repositories' }} in this organization
        </p>
      </template>

      <div
        v-else
        class="mt-2.5"
      >
        <ScorecardStateNote
          :scorecard="scorecard"
          :source-repo="sourceRepo"
          compact
        />
      </div>

      <div class="mt-3 flex items-center justify-between gap-2 border-t border-surface-border-subtle pt-2.5 text-xs">
        <button
          type="button"
          class="font-medium text-accent hover:underline"
          @click="handleOpenDetails"
        >
          Full Scorecard details →
        </button>
        <a
          v-if="viewerHref"
          :href="viewerHref"
          target="_blank"
          rel="noopener noreferrer"
          class="inline-flex items-center gap-1 text-gray-400 transition hover:text-gray-200"
        >
          scorecard.dev
          <ExternalLink class="h-3 w-3" />
        </a>
      </div>
    </div>

    <div
      v-if="isOpen && isMobile"
      class="fixed inset-0 z-[74] bg-black/50"
      @click="closePopover(true)"
    />
  </Teleport>
</template>

<script setup lang="ts">
import { ExternalLink, X } from 'lucide-vue-next'
import { computed, nextTick, onMounted, onUnmounted, ref, useId } from 'vue'

import type { ComponentScorecard } from '@/api/client'
import DateTime from '@/components/DateTime.vue'
import ScorecardCheckStrip from '@/components/openssf/scorecard/ScorecardCheckStrip.vue'
import ScorecardStateNote from '@/components/openssf/scorecard/ScorecardStateNote.vue'
import {
  hasScore,
  projectRepoUrl,
  scorecardBand,
  scorecardBandLabel,
  scorecardViewerUrl,
  weakestEvaluatedChecks,
} from '@/lib/openssf/scorecard'

defineOptions({ inheritAttrs: false })

const props = defineProps<{
  scorecard?: ComponentScorecard | null
  sourceRepo?: string
  repoCount?: number
}>()

const emit = defineEmits<{
  (event: 'open-details'): void
}>()

const headingId = useId()
const anchorRef = ref<HTMLElement | null>(null)
const panelRef = ref<HTMLElement | null>(null)
const isOpen = ref(false)
const isPinned = ref(false)
const isMobile = ref(false)
const panelStyle = ref<Record<string, string>>({})

let openTimer: ReturnType<typeof setTimeout> | undefined
let closeTimer: ReturnType<typeof setTimeout> | undefined

const scored = computed(() => hasScore(props.scorecard))
const band = computed(() => scorecardBand(props.scorecard))
const bandLabel = computed(() => scorecardBandLabel(band.value))
const projectKey = computed(() => props.scorecard?.project_key)
const repoHref = computed(() => projectRepoUrl(projectKey.value))
const viewerHref = computed(() => scorecardViewerUrl(projectKey.value))
const weakestChecks = computed(() => weakestEvaluatedChecks(props.scorecard?.checks, 3))

function updateViewport() {
  if (typeof window === 'undefined') return
  isMobile.value = window.innerWidth < 640
}

function updatePosition() {
  if (typeof window === 'undefined' || !anchorRef.value || isMobile.value) return
  const rect = anchorRef.value.getBoundingClientRect()
  const panelWidth = 352
  const panelHeight = panelRef.value?.offsetHeight || 260
  const margin = 8
  const gap = 6

  let top = rect.bottom + gap
  if (top + panelHeight > window.innerHeight - margin && rect.top - panelHeight - gap >= margin) {
    top = rect.top - panelHeight - gap
  }
  const left = Math.min(
    Math.max(rect.left, margin),
    Math.max(margin, window.innerWidth - panelWidth - margin),
  )
  panelStyle.value = {
    top: `${Math.round(top)}px`,
    left: `${Math.round(left)}px`,
  }
}

function clearTimers() {
  if (openTimer) clearTimeout(openTimer)
  if (closeTimer) clearTimeout(closeTimer)
}

function scheduleOpen() {
  if (isMobile.value) return
  clearTimers()
  openTimer = setTimeout(() => {
    isOpen.value = true
    void nextTick(updatePosition)
  }, 250)
}

function scheduleClose() {
  if (isPinned.value) return
  clearTimers()
  closeTimer = setTimeout(() => {
    isOpen.value = false
  }, 150)
}

function cancelClose() {
  if (closeTimer) clearTimeout(closeTimer)
}

function togglePinned() {
  clearTimers()
  updateViewport()
  if (isOpen.value && isPinned.value) {
    closePopover(false)
    return
  }
  isPinned.value = true
  isOpen.value = true
  void nextTick(updatePosition)
}

function closePopover(restoreFocus: boolean) {
  clearTimers()
  isOpen.value = false
  isPinned.value = false
  if (restoreFocus && anchorRef.value) {
    const btn = anchorRef.value.querySelector('button')
    btn?.focus()
  }
}

function handleOpenDetails() {
  closePopover(false)
  emit('open-details')
}

function onDocumentClick(event: MouseEvent) {
  if (!isOpen.value) return
  const target = event.target as Node | null
  if (anchorRef.value?.contains(target) || panelRef.value?.contains(target)) return
  closePopover(false)
}

function onDocumentKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape' && isOpen.value) {
    closePopover(true)
  }
}

onMounted(() => {
  updateViewport()
  window.addEventListener('resize', updateViewport)
  document.addEventListener('click', onDocumentClick)
  document.addEventListener('keydown', onDocumentKeydown)
})

onUnmounted(() => {
  clearTimers()
  if (typeof window !== 'undefined') {
    window.removeEventListener('resize', updateViewport)
  }
  if (typeof document !== 'undefined') {
    document.removeEventListener('click', onDocumentClick)
    document.removeEventListener('keydown', onDocumentKeydown)
  }
})
</script>
