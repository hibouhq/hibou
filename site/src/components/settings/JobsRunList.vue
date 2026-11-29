<template>
  <section
    ref="sectionEl"
    class="overflow-hidden rounded-xl border border-surface-border bg-surface-raised/40"
  >
    <div class="flex flex-wrap items-center justify-between gap-2 px-4 pt-4">
      <h3 class="flex items-center gap-2 text-sm font-semibold text-white">
        <ListOrdered class="h-4 w-4 text-gray-500" />
        Runs
      </h3>
      <div class="flex flex-wrap items-center gap-2">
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
          class="w-56 rounded-lg border border-surface-border bg-surface-overlay px-2 py-1 text-xs text-gray-300 placeholder:text-gray-600 focus:border-accent/50 focus:outline-none"
        >
      </div>
    </div>

    <div class="mt-3 overflow-x-auto">
      <table class="w-full text-sm">
        <thead>
          <tr class="border-b border-surface-border text-left text-[11px] uppercase tracking-wide text-gray-500">
            <th class="w-8 py-2 pl-3 pr-1 font-medium">
              <span class="sr-only">Details</span>
            </th>
            <th class="px-3 py-2 font-medium">
              Job
            </th>
            <th class="px-4 py-2 font-medium">
              Kind
            </th>
            <th class="px-4 py-2 font-medium">
              Status
            </th>
            <th class="px-4 py-2 font-medium">
              Queued
            </th>
            <th class="px-4 py-2 text-right font-medium">
              Waited
            </th>
            <th class="px-4 py-2 text-right font-medium">
              Ran
            </th>
            <th class="px-4 py-2 text-right font-medium">
              Attempts
            </th>
            <th class="px-4 py-2 font-medium">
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
              class="cursor-pointer text-gray-300 transition hover:bg-surface-overlay/50"
              :class="isExpanded(run) ? 'bg-surface-overlay/40' : ''"
              @click="toggleExpanded(run)"
            >
              <td class="py-2 pl-3 pr-1 align-middle">
                <button
                  type="button"
                  class="flex h-5 w-5 items-center justify-center rounded text-gray-500 hover:text-gray-200"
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
              </td>
              <td class="max-w-[18rem] px-3 py-2">
                <div class="truncate font-mono text-xs">
                  {{ run.label }}
                </div>
                <div
                  v-if="run.detail"
                  class="truncate text-[10px] text-gray-600"
                  :title="run.detail"
                >
                  {{ run.detail }}
                </div>
              </td>
              <td class="whitespace-nowrap px-4 py-2 text-xs text-gray-400">
                {{ jobKindLabel(run.kind) }}
              </td>
              <td class="px-4 py-2">
                <span
                  class="inline-flex items-center gap-1.5 rounded-full border border-surface-border-subtle px-2 py-0.5 text-[10px] font-medium text-gray-300"
                >
                  <span
                    class="h-1.5 w-1.5 rounded-full"
                    :style="{ backgroundColor: statusColor(run.status) }"
                  />
                  {{ run.status }}
                </span>
              </td>
              <td
                class="whitespace-nowrap px-4 py-2 text-xs text-gray-400"
                :title="run.queued_at"
              >
                {{ relativeTime(run.queued_at) }}
              </td>
              <td class="whitespace-nowrap px-4 py-2 text-right font-mono text-xs">
                {{ waited(run) }}
              </td>
              <td class="whitespace-nowrap px-4 py-2 text-right font-mono text-xs">
                {{ ran(run) }}
              </td>
              <td class="px-4 py-2 text-right font-mono text-xs">
                {{ run.attempts > 0 ? run.attempts : '—' }}
              </td>
              <td class="max-w-[28rem] px-4 py-2">
                <span
                  v-if="run.error"
                  class="line-clamp-2 break-words text-xs text-danger/90"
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
              class="bg-surface-overlay/25"
            >
              <td
                colspan="9"
                class="px-4 py-3"
              >
                <div class="space-y-3 pl-5">
                  <!-- Full error message -->
                  <div
                    v-if="run.error"
                    class="rounded-md border border-danger/30 bg-danger/10 p-3"
                  >
                    <div class="flex items-center justify-between gap-2">
                      <span class="text-[11px] font-medium uppercase tracking-wide text-red-200">
                        Failure reason
                      </span>
                      <button
                        type="button"
                        class="inline-flex items-center gap-1 rounded border border-danger/30 px-2 py-0.5 text-[11px] text-red-200 transition hover:bg-danger/20"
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
                    <pre class="mt-1.5 whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-red-200">{{ run.error }}</pre>
                  </div>

                  <!-- Per-provider breakdown for advisory scans -->
                  <div
                    v-if="run.providers && run.providers.length > 0"
                    class="rounded-md border border-surface-border bg-surface-raised/60"
                  >
                    <div class="border-b border-surface-border-subtle px-3 py-1.5 text-[11px] font-medium uppercase tracking-wide text-gray-400">
                      Advisory providers
                    </div>
                    <div class="divide-y divide-surface-border-subtle">
                      <div
                        v-for="prov in run.providers"
                        :key="prov.provider"
                        class="px-3 py-2 text-xs"
                      >
                        <div class="flex flex-wrap items-center justify-between gap-2">
                          <div class="flex items-center gap-2">
                            <span
                              class="h-1.5 w-1.5 rounded-full"
                              :style="{ backgroundColor: statusColor(prov.status) }"
                            />
                            <span class="font-mono font-medium text-gray-200">{{ prov.provider }}</span>
                            <span class="text-[11px] text-gray-500">{{ prov.status }}</span>
                          </div>
                          <div class="flex flex-wrap items-center gap-3 font-mono text-[11px] text-gray-400">
                            <span v-if="prov.response_time_ms !== undefined">{{ formatProviderMs(prov.response_time_ms) }}</span>
                            <span>{{ prov.advisories_found ?? 0 }} advisories</span>
                            <span v-if="(prov.cache_hits ?? 0) > 0 || (prov.cache_misses ?? 0) > 0">
                              {{ prov.cache_hits ?? 0 }} hit · {{ prov.cache_misses ?? 0 }} miss
                            </span>
                          </div>
                        </div>
                        <p
                          v-if="prov.error"
                          class="mt-1.5 whitespace-pre-wrap break-words font-mono text-[11px] text-red-300"
                        >
                          {{ prov.error }}
                        </p>
                      </div>
                    </div>
                  </div>

                  <!-- Metadata strip -->
                  <dl class="flex flex-wrap gap-x-6 gap-y-2 text-xs">
                    <div>
                      <dt class="text-[10px] uppercase tracking-wide text-gray-500">
                        Run ID
                      </dt>
                      <dd class="font-mono text-gray-300">
                        {{ run.id }}
                      </dd>
                    </div>
                    <div v-if="run.detail">
                      <dt class="text-[10px] uppercase tracking-wide text-gray-500">
                        Detail
                      </dt>
                      <dd class="font-mono text-gray-300">
                        {{ run.detail }}
                      </dd>
                    </div>
                    <div v-if="run.worker_id">
                      <dt class="text-[10px] uppercase tracking-wide text-gray-500">
                        Worker
                      </dt>
                      <dd class="font-mono text-gray-300">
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
              colspan="9"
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
import { computed, nextTick, ref, watch } from 'vue'

import type { InstanceJobRun } from '@/api/client'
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

const PAGE = 25

const sectionEl = ref<HTMLElement | null>(null)
const kindFilter = ref('')
const statusFilter = ref('')
const search = ref('')
const limit = ref(PAGE)
const expanded = ref(new Set<string>())
const copiedKey = ref('')

// New filters reset pagination — page 3 of a different result set is nonsense.
watch([kindFilter, statusFilter, search], () => {
  limit.value = PAGE
})

function runKey(run: InstanceJobRun): string {
  return `${run.kind}-${run.id}`
}

function isExpanded(run: InstanceJobRun): boolean {
  return expanded.value.has(runKey(run))
}

function toggleExpanded(run: InstanceJobRun) {
  const key = runKey(run)
  const next = new Set(expanded.value)
  if (next.has(key)) {
    next.delete(key)
  } else {
    next.add(key)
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

watch(() => props.selectedRun, (selection) => {
  if (!selection?.key) return
  kindFilter.value = ''
  statusFilter.value = ''
  search.value = ''
  const next = new Set(expanded.value)
  next.add(selection.key)
  expanded.value = next
  const index = filtered.value.findIndex(run => runKey(run) === selection.key)
  if (index >= limit.value) {
    limit.value = index + PAGE
  }
  void nextTick(() => sectionEl.value?.scrollIntoView?.({ behavior: 'smooth', block: 'start' }))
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
