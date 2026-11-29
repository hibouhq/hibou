<template>
  <section
    ref="sectionEl"
    class="runs-panel min-w-0 overflow-hidden rounded-xl border border-surface-border bg-surface-raised/40"
  >
    <div class="flex flex-wrap items-center justify-between gap-2 px-4 pt-4">
      <h3 class="flex items-center gap-2 text-sm font-semibold text-white">
        <ListOrdered class="h-4 w-4 text-gray-500" />
        Runs
      </h3>
      <div class="flex min-w-0 flex-wrap items-center gap-2">
        <select
          v-model="kindFilter"
          class="rounded-lg border border-surface-border bg-surface-overlay px-2 py-1 text-xs text-gray-300 focus:border-accent/50 focus:outline-none"
        >
          <option value="">
            All kinds
          </option>
          <option
            v-for="kind in kinds"
            :key="kind"
            :value="kind"
          >
            {{ jobKindLabel(kind) }}
          </option>
        </select>
        <select
          v-model="statusFilter"
          class="rounded-lg border border-surface-border bg-surface-overlay px-2 py-1 text-xs text-gray-300 focus:border-accent/50 focus:outline-none"
        >
          <option value="">
            All statuses
          </option>
          <option
            v-for="status in statuses"
            :key="status"
            :value="status"
          >
            {{ status }}
          </option>
        </select>
        <input
          v-model="search"
          type="search"
          placeholder="Filter by repo, detail, error…"
          class="w-full rounded-lg border border-surface-border bg-surface-overlay px-2 py-1 text-xs text-gray-300 placeholder:text-gray-600 focus:border-accent/50 focus:outline-none sm:w-56"
        >
      </div>
    </div>

    <div class="mt-3 min-w-0">
      <table class="runs-table w-full table-fixed text-sm">
        <colgroup>
          <col class="w-[23%]">
          <col class="w-[14%]">
          <col class="w-[12%]">
          <col class="w-[11%]">
          <col class="w-[7%]">
          <col class="w-[7%]">
          <col class="w-[9%]">
          <col class="w-[17%]">
        </colgroup>
        <thead>
          <tr class="border-b border-surface-border text-left text-[11px] uppercase tracking-wide text-gray-500">
            <th class="px-3 py-2 font-medium">
              Job
            </th>
            <th class="px-2 py-2 font-medium">
              Kind
            </th>
            <th class="px-2 py-2 font-medium">
              Status
            </th>
            <th class="px-2 py-2 font-medium">
              Queued
            </th>
            <th class="px-2 py-2 text-right font-medium">
              Waited
            </th>
            <th class="px-2 py-2 text-right font-medium">
              Ran
            </th>
            <th class="px-2.5 py-2 text-right font-medium">
              Attempts
            </th>
            <th class="px-3 py-2 font-medium">
              Error
            </th>
          </tr>
        </thead>
        <tbody class="divide-y divide-surface-border-subtle">
          <template
            v-for="run in visible"
            :key="runKey(run)"
          >
            <tr
              :ref="(el) => setRowRef(runKey(run), el)"
              class="run-row cursor-pointer text-gray-300 transition hover:bg-surface-overlay/50"
              :class="[
                isExpanded(run) ? 'bg-surface-overlay/40' : '',
                isHighlighted(run) ? 'run-row-selected bg-accent/10' : '',
                flashKey === runKey(run) ? 'run-row-flash' : '',
              ]"
              :data-selected="isHighlighted(run) ? 'true' : undefined"
              @click="toggleExpanded(run)"
            >
              <td class="run-job min-w-0 px-3 py-2.5 align-middle">
                <div class="flex min-w-0 items-center gap-2">
                  <button
                    type="button"
                    class="flex h-5 w-5 shrink-0 items-center justify-center rounded text-gray-500 hover:text-gray-200"
                    :aria-expanded="isExpanded(run)"
                    :aria-label="`${isExpanded(run) ? 'Hide' : 'Show'} details for ${run.label}`"
                    @click.stop="toggleExpanded(run)"
                  >
                    <ChevronDown
                      v-if="isExpanded(run)"
                      class="h-3.5 w-3.5"
                    />
                    <ChevronRight
                      v-else
                      class="h-3.5 w-3.5"
                    />
                  </button>
                  <div class="min-w-0 flex-1">
                    <div class="flex min-w-0 items-center gap-1.5">
                      <span
                        class="truncate font-mono text-xs"
                        :title="run.label"
                      >
                        {{ run.label }}
                      </span>
                      <span
                        v-if="isHighlighted(run)"
                        class="shrink-0 rounded-full border border-accent/40 bg-accent/15 px-1.5 py-0.5 text-[10px] font-medium leading-none text-accent"
                      >
                        Selected
                      </span>
                    </div>
                    <div
                      v-if="run.detail"
                      class="truncate text-[10px] text-gray-600"
                      :title="run.detail"
                    >
                      {{ run.detail }}
                    </div>
                  </div>
                </div>
              </td>
              <td class="min-w-0 break-words px-2 py-2.5 text-xs text-gray-400">
                <span class="run-cell-label mb-0.5 text-[10px] uppercase tracking-wide text-gray-500">Kind</span>
                {{ jobKindLabel(run.kind) }}
              </td>
              <td class="run-status min-w-0 px-2 py-2.5">
                <span class="run-cell-label mb-0.5 text-[10px] uppercase tracking-wide text-gray-500">Status</span>
                <span
                  class="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-surface-border-subtle px-2 py-0.5 text-[10px] font-medium text-gray-300"
                >
                  <span
                    class="h-1.5 w-1.5 shrink-0 rounded-full"
                    :style="{ backgroundColor: statusColor(run.status) }"
                  />
                  <span>{{ run.status }}</span>
                </span>
              </td>
              <td
                class="min-w-0 break-words px-2 py-2.5 text-xs text-gray-400"
                :title="run.queued_at"
              >
                <span class="run-cell-label mb-0.5 text-[10px] uppercase tracking-wide text-gray-500">Queued</span>
                {{ relativeTime(run.queued_at) }}
              </td>
              <td class="run-metric min-w-0 break-words px-2 py-2.5 text-right font-mono text-xs">
                <span class="run-cell-label mb-0.5 text-[10px] uppercase tracking-wide text-gray-500">Waited</span>
                {{ waited(run) }}
              </td>
              <td class="run-metric min-w-0 break-words px-2 py-2.5 text-right font-mono text-xs">
                <span class="run-cell-label mb-0.5 text-[10px] uppercase tracking-wide text-gray-500">Ran</span>
                {{ ran(run) }}
              </td>
              <td class="run-metric min-w-0 px-2.5 py-2.5 text-right font-mono text-xs">
                <span class="run-cell-label mb-0.5 text-[10px] uppercase tracking-wide text-gray-500">Attempts</span>
                {{ run.attempts > 0 ? run.attempts : '—' }}
              </td>
              <td class="run-error min-w-0 px-3 py-2.5">
                <span class="run-cell-label mb-0.5 text-[10px] uppercase tracking-wide text-gray-500">Error</span>
                <span
                  v-if="run.error"
                  class="line-clamp-2 break-words text-xs text-danger/90 [overflow-wrap:anywhere]"
                  :title="run.error"
                >{{ run.error }}</span>
                <span
                  v-else
                  class="text-xs text-gray-600"
                >—</span>
              </td>
            </tr>
            <tr
              v-if="isExpanded(run)"
              class="run-detail-row bg-surface-overlay/25"
              :class="isHighlighted(run) ? 'run-row-selected bg-accent/5' : ''"
            >
              <td
                colspan="8"
                class="min-w-0 px-3 py-3"
              >
                <div class="min-w-0 space-y-3 sm:pl-7">
                  <!-- Full error message -->
                  <div
                    v-if="run.error"
                    class="min-w-0 rounded-md border border-danger/30 bg-danger/10 p-3"
                  >
                    <div class="flex flex-wrap items-center justify-between gap-2">
                      <span class="text-[11px] font-medium uppercase tracking-wide text-red-200">
                        Failure reason
                      </span>
                      <button
                        type="button"
                        class="inline-flex shrink-0 items-center gap-1 rounded border border-danger/30 px-2 py-0.5 text-[11px] text-red-200 transition hover:bg-danger/20"
                        @click.stop="copyError(run)"
                      >
                        <Check
                          v-if="copiedKey === runKey(run)"
                          class="h-3 w-3"
                        />
                        <Copy
                          v-else
                          class="h-3 w-3"
                        />
                        {{ copiedKey === runKey(run) ? 'Copied' : 'Copy' }}
                      </button>
                    </div>
                    <pre class="mt-1.5 min-w-0 whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-red-200 [overflow-wrap:anywhere]">{{ run.error }}</pre>
                  </div>

                  <!-- Per-provider breakdown for advisory scans -->
                  <div
                    v-if="run.providers && run.providers.length > 0"
                    class="min-w-0 rounded-md border border-surface-border bg-surface-raised/60"
                  >
                    <div class="border-b border-surface-border-subtle px-3 py-1.5 text-[11px] font-medium uppercase tracking-wide text-gray-400">
                      Advisory providers
                    </div>
                    <div class="divide-y divide-surface-border-subtle">
                      <div
                        v-for="prov in run.providers"
                        :key="prov.provider"
                        class="min-w-0 px-3 py-2 text-xs"
                      >
                        <div class="flex flex-wrap items-center justify-between gap-2">
                          <div class="flex min-w-0 items-center gap-2">
                            <span
                              class="h-1.5 w-1.5 shrink-0 rounded-full"
                              :style="{ backgroundColor: providerDotColor(run, prov) }"
                            />
                            <span class="truncate font-mono font-medium text-gray-200">{{ prov.provider }}</span>
                            <span
                              class="text-[11px]"
                              :class="isInitializingProvider(run, prov) ? 'text-amber-300/90' : 'text-gray-500'"
                            >{{ providerStatusLabel(run, prov) }}</span>
                          </div>
                          <div class="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-gray-400">
                            <span v-if="prov.response_time_ms !== undefined">{{ formatProviderMs(prov.response_time_ms) }}</span>
                            <span>{{ prov.advisories_found ?? 0 }} advisories</span>
                            <span v-if="(prov.cache_hits ?? 0) > 0 || (prov.cache_misses ?? 0) > 0">
                              {{ prov.cache_hits ?? 0 }} hit · {{ prov.cache_misses ?? 0 }} miss
                            </span>
                          </div>
                        </div>
                        <p
                          v-if="prov.error"
                          class="mt-1.5 whitespace-pre-wrap break-words font-mono text-[11px] [overflow-wrap:anywhere]"
                          :class="isInitializingProvider(run, prov) ? 'text-amber-200/80' : 'text-red-300'"
                        >
                          {{ prov.error }}
                        </p>
                      </div>
                    </div>
                  </div>

                  <!-- Metadata strip -->
                  <dl class="flex flex-wrap gap-x-6 gap-y-2 text-xs">
                    <div class="min-w-0">
                      <dt class="text-[10px] uppercase tracking-wide text-gray-500">
                        Run ID
                      </dt>
                      <dd class="break-all font-mono text-gray-300">
                        {{ run.id }}
                      </dd>
                    </div>
                    <div
                      v-if="run.detail"
                      class="min-w-0"
                    >
                      <dt class="text-[10px] uppercase tracking-wide text-gray-500">
                        Detail
                      </dt>
                      <dd class="break-words font-mono text-gray-300 [overflow-wrap:anywhere]">
                        {{ run.detail }}
                      </dd>
                    </div>
                    <div
                      v-if="run.worker_id"
                      class="min-w-0"
                    >
                      <dt class="text-[10px] uppercase tracking-wide text-gray-500">
                        Worker
                      </dt>
                      <dd class="break-all font-mono text-gray-300">
                        {{ run.worker_id }}
                      </dd>
                    </div>
                    <div>
                      <dt class="text-[10px] uppercase tracking-wide text-gray-500">
                        Queued at
                      </dt>
                      <dd class="font-mono text-gray-400">
                        {{ formatTimestamp(run.queued_at) }}
                      </dd>
                    </div>
                    <div v-if="run.started_at">
                      <dt class="text-[10px] uppercase tracking-wide text-gray-500">
                        Started at
                      </dt>
                      <dd class="font-mono text-gray-400">
                        {{ formatTimestamp(run.started_at) }}
                      </dd>
                    </div>
                    <div v-if="run.finished_at">
                      <dt class="text-[10px] uppercase tracking-wide text-gray-500">
                        Finished at
                      </dt>
                      <dd class="font-mono text-gray-400">
                        {{ formatTimestamp(run.finished_at) }}
                      </dd>
                    </div>
                  </dl>
                </div>
              </td>
            </tr>
          </template>
          <tr v-if="visible.length === 0">
            <td
              colspan="8"
              class="px-4 py-6 text-center text-sm text-gray-500"
            >
              No runs match the current filters.
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div
      v-if="filtered.length > visible.length"
      class="border-t border-surface-border-subtle px-4 py-2 text-center"
    >
      <button
        type="button"
        class="text-xs text-gray-400 transition hover:text-white"
        @click="limit += PAGE"
      >
        Show more ({{ filtered.length - visible.length }} remaining)
      </button>
    </div>
  </section>
</template>

<script setup lang="ts">
import { Check, ChevronDown, ChevronRight, Copy, ListOrdered } from 'lucide-vue-next'
import type { ComponentPublicInstance } from 'vue'
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'

import type { InstanceJobProviderRun, InstanceJobRun } from '@/api/client'
import { formatDuration, relativeTime } from '@/lib/datetime'
import { jobKindLabel } from '@/lib/jobStats'

// The flat, filterable complement to the timeline: same runs payload, newest
// first, nothing hidden behind per-kind row caps.
const props = defineProps<{
  runs: InstanceJobRun[]
  nowMs: number
  selectedRun?: { key: string, seq: number }
  statusFilterRequest?: { status: string, seq: number }
}>()

const emit = defineEmits<{
  activeChange: [key: string | undefined]
}>()

const PAGE = 25

const sectionEl = ref<HTMLElement | null>(null)
const rowEls = new Map<string, HTMLElement>()
const kindFilter = ref('')
const statusFilter = ref('')
const search = ref('')
const limit = ref(PAGE)
const expanded = ref(new Set<string>())
const highlightedKey = ref('')
const flashKey = ref('')
const copiedKey = ref('')
let suppressLimitReset = false
let flashTimer: ReturnType<typeof setTimeout> | undefined

onUnmounted(() => {
  if (flashTimer !== undefined) clearTimeout(flashTimer)
})

function setRowRef(key: string, el: Element | ComponentPublicInstance | null) {
  if (el && '$el' in el) {
    if (el.$el instanceof HTMLElement) rowEls.set(key, el.$el)
    else rowEls.delete(key)
    return
  }
  if (el) rowEls.set(key, el as HTMLElement)
  else rowEls.delete(key)
}

// New filters reset pagination — page 3 of a different result set is nonsense.
watch([kindFilter, statusFilter, search], () => {
  if (suppressLimitReset) return
  limit.value = PAGE
})

function runKey(run: InstanceJobRun): string {
  return `${run.kind}-${run.id}`
}

function isExpanded(run: InstanceJobRun): boolean {
  return expanded.value.has(runKey(run))
}

function isHighlighted(run: InstanceJobRun): boolean {
  return highlightedKey.value === runKey(run)
}

function toggleExpanded(run: InstanceJobRun) {
  const key = runKey(run)
  const next = new Set(expanded.value)
  if (next.has(key)) {
    next.delete(key)
    if (highlightedKey.value === key) {
      highlightedKey.value = ''
      emit('activeChange', undefined)
    }
  } else {
    next.add(key)
    highlightedKey.value = key
    emit('activeChange', key)
  }
  expanded.value = next
}

async function copyError(run: InstanceJobRun) {
  if (!run.error || !navigator.clipboard) return
  try {
    await navigator.clipboard.writeText(run.error)
    const key = runKey(run)
    copiedKey.value = key
    setTimeout(() => {
      if (copiedKey.value === key) copiedKey.value = ''
    }, 1500)
  } catch {
    // Clipboard access may be denied in insecure contexts.
  }
}

const kinds = computed(() => [...new Set(props.runs.map((run) => run.kind))].sort())
const statuses = computed(() => [...new Set(props.runs.map((run) => run.status))].sort())

const filtered = computed(() => {
  const needle = search.value.trim().toLowerCase()
  const matches = props.runs.filter((run) => {
    if (kindFilter.value && run.kind !== kindFilter.value) return false
    if (statusFilter.value && run.status !== statusFilter.value) return false
    if (needle) {
      const providerText = (run.providers ?? []).map(p => `${p.provider} ${p.error ?? ''}`).join(' ')
      const haystack = `${run.label} ${run.detail ?? ''} ${run.error ?? ''} ${run.worker_id ?? ''} ${run.id} ${providerText}`.toLowerCase()
      if (!haystack.includes(needle)) return false
    }
    return true
  })
  return matches.sort((a, b) => Date.parse(b.queued_at) - Date.parse(a.queued_at))
})

const visible = computed(() => filtered.value.slice(0, limit.value))

watch(() => props.statusFilterRequest, (req) => {
  if (!req) return
  statusFilter.value = req.status
  void nextTick(() => sectionEl.value?.scrollIntoView?.({ behavior: 'smooth', block: 'start' }))
}, { immediate: true })

watch(() => props.selectedRun, async (selection) => {
  if (!selection?.key) return
  const key = selection.key
  suppressLimitReset = true
  kindFilter.value = ''
  statusFilter.value = ''
  search.value = ''
  await nextTick()
  suppressLimitReset = false

  const next = new Set(expanded.value)
  next.add(key)
  expanded.value = next
  highlightedKey.value = key
  emit('activeChange', key)

  const index = filtered.value.findIndex(run => runKey(run) === key)
  if (index >= limit.value) {
    limit.value = index + PAGE
  }

  // Trigger a brief flash even when clicking an already-selected bar.
  flashKey.value = ''
  await nextTick()
  flashKey.value = key
  if (flashTimer !== undefined) clearTimeout(flashTimer)
  flashTimer = setTimeout(() => {
    if (flashKey.value === key) flashKey.value = ''
  }, 1600)

  const rowEl = rowEls.get(key)
  if (rowEl?.scrollIntoView) {
    rowEl.scrollIntoView({ behavior: 'smooth', block: 'center' })
  } else {
    sectionEl.value?.scrollIntoView?.({ behavior: 'smooth', block: 'start' })
  }
}, { immediate: true })

// Mirrors the timeline's status palette so one status is one colour everywhere.
const STATUS_COLORS: Record<string, string> = {
  queued: '#6e7681',
  running: '#58a6ff',
  complete: '#3fb950',
  failed: '#f85149',
  cancelled: '#d29922',
}

function statusColor(status: string): string {
  return STATUS_COLORS[status] ?? '#6e7681'
}

// When the parent scan completed cleanly, a provider that was still running
// its one-time initial import was skipped rather than failing the scan.
function isInitializingProvider(run: InstanceJobRun, prov: InstanceJobProviderRun): boolean {
  return run.status === 'complete'
    && prov.status === 'failed'
    && /provider is initializing/i.test(prov.error ?? '')
}

function providerDotColor(run: InstanceJobRun, prov: InstanceJobProviderRun): string {
  if (isInitializingProvider(run, prov)) return '#d29922'
  return statusColor(prov.status)
}

function providerStatusLabel(run: InstanceJobRun, prov: InstanceJobProviderRun): string {
  if (isInitializingProvider(run, prov)) return 'skipped · initializing'
  return prov.status
}

function waited(run: InstanceJobRun): string {
  const queued = Date.parse(run.queued_at)
  const started = run.started_at ? Date.parse(run.started_at) : props.nowMs
  if (!Number.isFinite(queued) || !Number.isFinite(started) || started < queued) return '—'
  return formatDuration((started - queued) / 1000)
}

function ran(run: InstanceJobRun): string {
  if (!run.started_at) return '—'
  const started = Date.parse(run.started_at)
  const finished = run.finished_at ? Date.parse(run.finished_at) : props.nowMs
  if (!Number.isFinite(started) || !Number.isFinite(finished) || finished < started) return '—'
  return formatDuration((finished - started) / 1000)
}

function formatProviderMs(ms: number): string {
  if (ms < 1000) return `${ms}ms`
  return formatDuration(ms / 1000)
}

function formatTimestamp(value: string): string {
  const date = new Date(value)
  if (!Number.isFinite(date.getTime())) return value
  return date.toLocaleString(undefined, {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
  })
}
</script>

<style scoped>
.runs-panel {
  container-type: inline-size;
}

.run-cell-label {
  display: none;
}

.run-row-selected td:first-child {
  box-shadow: inset 3px 0 0 #58a6ff;
}

.run-row-flash {
  animation: run-row-pulse 1.5s ease-out;
}

@keyframes run-row-pulse {
  0% {
    background-color: rgba(88, 166, 255, 0.32);
  }
  100% {
    background-color: rgba(88, 166, 255, 0.1);
  }
}

@container (max-width: 960px) {
  .runs-table,
  .runs-table tbody,
  .runs-table tr:not(.run-row),
  .runs-table td {
    display: block;
  }

  .runs-table colgroup,
  .runs-table thead {
    display: none;
  }

  .runs-table .run-row {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.5rem 1rem;
    padding: 0.75rem 1rem;
  }

  .run-row td {
    padding: 0;
  }

  .run-job,
  .run-error {
    grid-column: 1 / -1;
  }

  .run-metric {
    text-align: left;
  }

  .run-cell-label {
    display: block;
  }

  .run-row-selected {
    box-shadow: inset 3px 0 0 #58a6ff;
  }

  .run-row-selected td:first-child {
    box-shadow: none;
  }
}
</style>
