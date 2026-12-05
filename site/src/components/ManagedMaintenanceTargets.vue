<template>
  <section
    class="rounded-lg border border-surface-border bg-surface-overlay/40 p-5"
    aria-labelledby="target-picker-heading"
  >
    <div class="flex flex-wrap items-center justify-between gap-3 border-b border-surface-border pb-3">
      <div>
        <h2
          id="target-picker-heading"
          class="text-sm font-semibold text-white"
        >
          Choose target for {{ suggestions?.source.version || 'release' }}
        </h2>
        <p
          v-if="suggestions"
          class="mt-0.5 font-mono text-[11px] text-gray-500"
        >
          Tag {{ suggestions.source.tag }} · {{ suggestions.source.sha.slice(0, 10) }}
        </p>
      </div>
      <div class="flex items-center gap-3">
        <RouterLink
          :to="{ name: 'org-settings-remediation', params: { provider, slug } }"
          class="text-xs text-gray-400 hover:text-accent"
        >
          Mappings &amp; consent ↗
        </RouterLink>
        <button
          type="button"
          class="action"
          :disabled="busy"
          @click="load"
        >
          Refresh
        </button>
      </div>
    </div>

    <p
      v-if="error"
      class="mt-3 text-xs text-danger"
      role="alert"
    >
      {{ error }}
    </p>
    <p
      v-if="!suggestions && !error"
      class="mt-4 text-xs text-gray-500"
      role="status"
    >
      Loading target options…
    </p>

    <div
      v-if="suggestions"
      class="mt-4 space-y-2"
    >
      <label
        v-for="candidate in suggestions.suggestions"
        :key="candidate.mapping.id"
        class="block cursor-pointer rounded-md border px-3.5 py-2.5 transition"
        :class="selectedOption === candidateKey(candidate) ? 'border-accent/60 bg-accent/5' : 'border-surface-border hover:border-gray-600'"
      >
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex items-center gap-2.5">
            <input
              v-model="selectedOption"
              type="radio"
              :value="candidateKey(candidate)"
              class="accent-accent"
              @change="syncSelection"
            >
            <span class="font-mono text-xs font-medium text-gray-100">
              {{ candidate.target_branch || candidate.mapping.target_template }}
            </span>
            <span
              class="rounded-full px-2 py-0.5 text-[10px] font-medium"
              :class="candidateStatusClass(candidate)"
            >
              {{ candidateStatusLabel(candidate) }}
            </span>
          </div>
          <span
            v-if="candidate.evidence?.head_sha"
            class="font-mono text-[11px] text-gray-500"
          >
            {{ candidate.evidence.head_sha.slice(0, 10) }}
          </span>
        </div>

        <p
          v-if="candidate.reason"
          class="mt-1.5 pl-6 text-[11px] text-gray-400"
        >
          {{ candidate.reason }}
        </p>

        <div
          v-if="selectedOption === candidateKey(candidate) && candidate.can_create"
          class="mt-2.5 flex flex-wrap items-center gap-3 border-t border-surface-border/70 pt-2.5"
          @click.stop
        >
          <label class="flex items-center gap-2 text-xs text-gray-300">
            <input
              v-model="confirmCreate"
              type="checkbox"
              class="accent-accent"
            >
            <span>Create <code>{{ candidate.target_branch }}</code> at <code>{{ suggestions.source.sha.slice(0, 10) }}</code></span>
          </label>
          <button
            type="button"
            class="action ml-auto"
            :disabled="busy || !confirmCreate"
            @click="create(candidate)"
          >
            {{ busy ? 'Creating…' : 'Create branch' }}
          </button>
        </div>
      </label>

      <label
        class="flex cursor-pointer items-center justify-between gap-2 rounded-md border px-3.5 py-2.5 transition"
        :class="selectedOption === 'exact' ? 'border-accent/60 bg-accent/5' : 'border-surface-border hover:border-gray-600'"
      >
        <div class="flex items-center gap-2.5">
          <input
            v-model="selectedOption"
            type="radio"
            value="exact"
            class="accent-accent"
            @change="syncSelection"
          >
          <span class="text-xs font-medium text-gray-200">
            Exact release snapshot ({{ suggestions.source.tag }})
          </span>
          <span class="rounded-full bg-surface-overlay px-2 py-0.5 text-[10px] text-gray-400">
            Patch download only
          </span>
        </div>
      </label>

      <label
        class="block cursor-pointer rounded-md border px-3.5 py-2.5 transition"
        :class="selectedOption === 'custom' ? 'border-accent/60 bg-accent/5' : 'border-surface-border hover:border-gray-600'"
      >
        <div class="flex flex-wrap items-center gap-2.5">
          <input
            v-model="selectedOption"
            type="radio"
            value="custom"
            class="accent-accent"
            @change="syncSelection"
          >
          <span class="text-xs font-medium text-gray-200">Other existing branch</span>
          <input
            v-if="selectedOption === 'custom'"
            v-model="customBranch"
            type="text"
            placeholder="main"
            class="field ml-2 w-48"
            @click.stop
            @input="syncSelection"
          >
        </div>
      </label>
    </div>

    <p
      v-if="suggestions?.creation_reason"
      class="mt-3 text-xs text-amber-300/90"
    >
      {{ suggestions.creation_reason }}
    </p>
    <p
      v-if="suggestions?.reason"
      class="mt-2 text-xs text-gray-500"
    >
      {{ suggestions.reason }}
    </p>
  </section>
</template>

<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { maintenanceApi } from '@/api/remediation'
import type { MaintenanceSource, MaintenanceSuggestion, MaintenanceSuggestions } from '@/api/remediation'

export interface TargetChoice {
  targetBranch: string
  maintenanceTarget: boolean
  headSHA?: string
  needsCreate?: boolean
  canCreate?: boolean
  blockedReason?: string
  invalidCustom?: boolean
}

const props = defineProps<{
  repoBase: string
  releaseId: string
  provider: string
  slug: string
}>()

const emit = defineEmits<{
  'update:target': [choice: TargetChoice]
  'source-loaded': [source: MaintenanceSource]
}>()

const busy = ref(false)
const error = ref('')
const suggestions = ref<MaintenanceSuggestions>()
const selectedOption = ref('exact')
const customBranch = ref('')
const confirmCreate = ref(false)
let loadSeq = 0

const candidateKey = (c: MaintenanceSuggestion) => `cand:${c.mapping.id}`

function isCandidateReady(c: MaintenanceSuggestion): boolean {
  return !!(c.evidence?.exists && c.evidence.tag_confirmed && c.evidence.source_ancestor)
}

function candidateStatusClass(c: MaintenanceSuggestion): string {
  if (!c.evidence?.exists) return 'bg-surface-overlay text-gray-400'
  if (isCandidateReady(c)) return 'bg-emerald-500/15 text-emerald-300'
  return 'bg-amber-500/15 text-amber-300'
}

function candidateStatusLabel(c: MaintenanceSuggestion): string {
  if (!c.evidence?.exists) return 'Not created yet'
  if (!c.evidence.tag_confirmed) return 'Exists (unconfirmed)'
  if (!c.evidence.source_ancestor) return 'Diverged (not ancestor)'
  return 'PR target ready'
}

function syncSelection() {
  confirmCreate.value = false
  if (selectedOption.value === 'exact') {
    emit('update:target', { targetBranch: '', maintenanceTarget: false })
    return
  }
  if (selectedOption.value === 'custom') {
    const branch = customBranch.value.trim()
    emit('update:target', { targetBranch: branch, maintenanceTarget: branch !== '', invalidCustom: branch === '' })
    return
  }
  const id = selectedOption.value.slice('cand:'.length)
  const cand = suggestions.value?.suggestions.find((s) => s.mapping.id === id)
  if (!cand || !cand.target_branch) {
    emit('update:target', { targetBranch: '', maintenanceTarget: false })
    return
  }
  if (cand.evidence?.exists && cand.evidence.head_sha) {
    emit('update:target', {
      targetBranch: cand.target_branch,
      maintenanceTarget: true,
      headSHA: cand.evidence.head_sha,
    })
    return
  }
  emit('update:target', {
    targetBranch: cand.target_branch,
    maintenanceTarget: true,
    needsCreate: true,
    canCreate: cand.can_create,
    blockedReason: cand.reason || suggestions.value?.creation_reason,
  })
}

async function load() {
  const seq = ++loadSeq
  const repoBase = props.repoBase
  const releaseId = props.releaseId
  busy.value = true
  error.value = ''
  try {
    const targets = await maintenanceApi.suggestions(repoBase, releaseId)
    if (seq !== loadSeq || props.repoBase !== repoBase || props.releaseId !== releaseId) return
    suggestions.value = targets
    emit('source-loaded', targets.source)
    const preferred = targets.suggestions.find((c) => isCandidateReady(c))
    selectedOption.value = preferred ? candidateKey(preferred) : 'exact'
    syncSelection()
  } catch (e) {
    if (seq !== loadSeq || props.repoBase !== repoBase || props.releaseId !== releaseId) return
    error.value = e instanceof Error ? e.message : 'Unable to load release target options.'
  } finally {
    if (seq === loadSeq) busy.value = false
  }
}

async function create(candidate: MaintenanceSuggestion) {
  if (!suggestions.value || !confirmCreate.value) return
  const seq = ++loadSeq
  const repoBase = props.repoBase
  const releaseId = props.releaseId
  busy.value = true
  error.value = ''
  try {
    await maintenanceApi.create(repoBase, suggestions.value.source, candidate)
    const targets = await maintenanceApi.suggestions(repoBase, releaseId)
    if (seq !== loadSeq || props.repoBase !== repoBase || props.releaseId !== releaseId) return
    suggestions.value = targets
    selectedOption.value = candidateKey(candidate)
    syncSelection()
  } catch (e) {
    if (seq !== loadSeq || props.repoBase !== repoBase || props.releaseId !== releaseId) return
    error.value = e instanceof Error ? e.message : 'Unable to create maintenance branch.'
  } finally {
    if (seq === loadSeq) busy.value = false
  }
}

watch(() => [props.repoBase, props.releaseId], () => {
  suggestions.value = undefined
  selectedOption.value = 'exact'
  customBranch.value = ''
  void load()
})

onMounted(() => {
  void load()
})
</script>

<style scoped>
.action { @apply rounded border border-surface-border px-2.5 py-1 text-xs text-gray-300 hover:border-accent/50 hover:text-accent disabled:cursor-not-allowed disabled:opacity-40; }
.field { @apply rounded border border-surface-border bg-surface-overlay px-2.5 py-1 text-xs text-gray-200 outline-none focus:border-accent; }
</style>
