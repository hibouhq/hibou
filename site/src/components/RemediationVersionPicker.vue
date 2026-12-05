<template>
  <div
    ref="rootRef"
    class="relative inline-block text-left"
    :class="open ? 'z-40' : ''"
  >
    <button
      ref="triggerRef"
      type="button"
      class="inline-flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs transition"
      :class="triggerClass"
      :disabled="disabled"
      :aria-expanded="open"
      aria-haspopup="dialog"
      :aria-label="`Select target version for ${pkg.name}`"
      @click="toggleOpen"
    >
      <template v-if="mode === 'skip'">
        <span class="font-mono text-gray-400">Keep {{ pkg.version }}</span>
        <span class="rounded bg-surface-overlay px-1.5 py-0.5 text-[10px] font-medium text-gray-400">Skipped</span>
      </template>
      <template v-else>
        <span class="font-mono text-gray-400">{{ pkg.version }}</span>
        <span class="text-gray-500">→</span>
        <span class="font-mono font-medium text-gray-100">{{ targetSummary }}</span>
        <span
          v-if="targetBump"
          class="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide"
          :class="bumpClass(targetBump)"
        >
          {{ targetBump }}
        </span>
        <span class="text-[11px] text-gray-400">{{ modeTag }}</span>
        <span
          v-if="mode === 'exact' && remainingCount"
          class="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-medium text-amber-300"
        >{{ remainingCount }} remain</span>
      </template>
      <span class="text-[10px] text-gray-500">▾</span>
    </button>

    <div
      v-if="open"
      role="dialog"
      :aria-label="`Version options for ${pkg.name}`"
      class="absolute right-0 top-full z-50 mt-1.5 w-[min(25rem,calc(100vw-2rem))] rounded-lg border border-surface-border bg-surface-raised p-2.5 shadow-2xl"
    >
      <div class="flex items-center gap-2">
        <input
          ref="filterInputRef"
          v-model="search"
          type="text"
          autocomplete="off"
          placeholder="Filter or type exact version…"
          :aria-label="`Filter versions for ${pkg.name}`"
          class="w-full rounded border border-surface-border bg-surface-overlay px-2.5 py-1.5 font-mono text-xs text-gray-200 outline-none focus:border-accent"
        >
      </div>

      <!-- Curated Quick Picks -->
      <div class="mt-2 space-y-1 border-b border-surface-border/80 pb-2">
        <button
          type="button"
          class="flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-xs transition hover:bg-surface-overlay"
          :class="mode === 'automatic' ? 'bg-accent/10 text-accent' : 'text-gray-200'"
          @click="selectAutomatic"
        >
          <div>
            <div class="font-medium">
              Automatic solver
              <span
                v-if="pkg.min_safe_version"
                class="ml-1 font-mono text-[11px] text-gray-400"
              >(min {{ pkg.min_safe_version }})</span>
            </div>
            <div class="text-[11px] text-gray-500">
              Minimal safe upgrade solving dependencies
            </div>
          </div>
          <span
            v-if="minSafeBump"
            class="shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase"
            :class="bumpClass(minSafeBump)"
          >{{ minSafeBump }}</span>
        </button>

        <button
          v-if="pkg.recommended_version && pkg.can_select_version !== false"
          type="button"
          class="flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-xs transition hover:bg-surface-overlay"
          :class="mode === 'gossip' ? 'bg-accent/10 text-accent' : 'text-gray-200'"
          @click="selectRecommended"
        >
          <div>
            <div class="font-medium">
              Recommended · <span class="font-mono">{{ pkg.recommended_version }}</span>
            </div>
            <div class="text-[11px] text-gray-500">
              Latest policy-checked safe release
            </div>
          </div>
          <span
            v-if="recBump"
            class="shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase"
            :class="bumpClass(recBump)"
          >{{ recBump }}</span>
        </button>

        <button
          type="button"
          class="flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-xs transition hover:bg-surface-overlay"
          :class="mode === 'skip' ? 'bg-warn/10 text-warn' : 'text-gray-300'"
          @click="selectSkip"
        >
          <div>
            <div class="font-medium">
              Keep current (<span class="font-mono">{{ pkg.version }}</span>) · Skip
            </div>
            <div class="text-[11px] text-gray-500">
              Leave package untouched and defer its advisories
            </div>
          </div>
        </button>
      </div>

      <!-- Registry Versions -->
      <div
        v-if="pkg.can_select_version !== false"
        class="mt-2"
      >
        <div class="mb-1.5 flex items-center justify-between px-1 text-[11px] text-gray-500">
          <span class="uppercase tracking-wider">Available versions ({{ manager }})</span>
          <label class="flex cursor-pointer items-center gap-1.5 text-gray-400 hover:text-gray-200">
            <input
              :checked="includePre"
              type="checkbox"
              class="accent-accent"
              @change="onTogglePrereleases(($event.target as HTMLInputElement).checked)"
            >
            <span>Prereleases</span>
          </label>
        </div>

        <p
          v-if="loadingVersions"
          class="px-2 py-3 text-center text-xs text-gray-400"
          role="status"
        >
          Loading published versions…
        </p>
        <p
          v-else-if="loadError"
          class="px-2 py-2 text-xs text-warn"
        >
          {{ loadError }}
        </p>
        <template v-else>
          <p
            v-if="registryWarning"
            class="mb-1 rounded bg-warn/10 px-2 py-1 text-[11px] text-warn"
          >
            {{ registryWarning }}
          </p>
          <div class="max-h-52 space-y-0.5 overflow-y-auto pr-0.5">
            <button
              v-for="cand in filteredCandidates"
              :key="cand.version"
              type="button"
              :disabled="isCandidateDisabled(cand)"
              class="flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-xs transition"
              :class="rowClass(cand)"
              :title="candidateTooltip(cand)"
              @click="selectCandidate(cand)"
            >
              <div class="flex min-w-0 items-center gap-1.5">
                <span class="truncate font-mono font-medium">{{ cand.version }}</span>
                <span
                  v-if="cand.bump !== 'current'"
                  class="shrink-0 rounded px-1 py-0.5 text-[9px] font-semibold uppercase"
                  :class="bumpClass(cand.bump)"
                >{{ cand.bump }}</span>
                <span
                  v-if="cand.minimal_fix"
                  class="shrink-0 rounded bg-emerald-500/15 px-1 py-0.5 text-[9px] font-medium text-emerald-300"
                >Min fix</span>
                <span
                  v-if="cand.recommended"
                  class="shrink-0 rounded bg-accent/15 px-1 py-0.5 text-[9px] font-medium text-accent"
                >Recommended</span>
                <span
                  v-if="cand.prerelease"
                  class="shrink-0 rounded bg-surface-overlay px-1 py-0.5 text-[9px] text-gray-400"
                >pre</span>
              </div>
              <div class="shrink-0 text-[11px]">
                <span
                  v-if="cand.policy_decision === 'hold'"
                  class="text-warn"
                >Cooldown</span>
                <span
                  v-else-if="cand.policy_decision === 'deny'"
                  class="text-danger"
                >Blocked</span>
                <span
                  v-else-if="cand.bump === 'current'"
                  class="text-gray-500"
                >Current</span>
                <span
                  v-else-if="(cand.introduced_vulns ?? 0) > 0"
                  class="text-rose-300"
                >+{{ cand.introduced_vulns }} new CVE{{ cand.introduced_vulns === 1 ? '' : 's' }}</span>
                <span
                  v-else-if="(cand.remaining_ids?.length ?? 0) > 0"
                  class="text-amber-300"
                >◐ {{ cand.remaining_ids!.length }} remain</span>
                <span
                  v-else-if="cand.remaining_vulns === 0"
                  class="text-emerald-400"
                >✓ Safe</span>
                <span
                  v-else
                  class="text-amber-300"
                >⚠ {{ cand.remaining_vulns }} CVE{{ cand.remaining_vulns === 1 ? '' : 's' }}</span>
              </div>
            </button>
            <p
              v-if="filteredCandidates.length === 0"
              class="px-2 py-2 text-center text-xs text-gray-500"
            >
              No matching published versions.
            </p>
          </div>
        </template>

        <button
          v-if="showCustomExactAction"
          type="button"
          class="mt-1.5 flex w-full items-center justify-between rounded border border-accent/30 bg-accent/10 px-2.5 py-1.5 text-xs font-medium text-accent transition hover:bg-accent/20"
          @click="selectCustomExact"
        >
          <span>Use exact version <code class="font-mono">{{ search.trim() }}</code></span>
          <span class="text-[10px]">Pin →</span>
        </button>
      </div>
      <p
        v-else
        class="mt-2 px-1 text-[11px] text-gray-500"
      >
        This dependency uses a complex declared range; automatic solver or skip only.
      </p>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import type { RemediationDirectPackage, RemediationPackageVersion, RemediationVersionsResponse } from '@/api/remediation'
import { classifyBump, type PackageVersionImpact } from '@/composables/useRemediationJob'

const props = defineProps<{
  unitId: string
  manager: string
  pkg: RemediationDirectPackage
  disabled?: boolean
  mode: string
  exactVersion: string
  allowPrerelease: boolean
  remainingCount?: number
  fetchVersions?: (unitID: string, pkgName: string, prereleases: boolean) => Promise<RemediationVersionsResponse>
}>()

const emit = defineEmits<{
  'update:mode': [value: string]
  'update:exactVersion': [value: string]
  'update:allowPrerelease': [value: boolean]
  'update:impact': [value: PackageVersionImpact | undefined]
}>()

const open = ref(false)
const rootRef = ref<HTMLElement | null>(null)
const triggerRef = ref<HTMLButtonElement | null>(null)
const filterInputRef = ref<HTMLInputElement | null>(null)
const search = ref('')
const includePre = ref(props.allowPrerelease)
const loadingVersions = ref(false)
const loadError = ref('')
const registryWarning = ref('')
const candidates = ref<RemediationPackageVersion[]>([])
let loadSeq = 0

const minSafeBump = computed(() => (props.pkg.min_safe_version ? classifyBump(props.pkg.version, props.pkg.min_safe_version) : null))
const recBump = computed(() => (props.pkg.recommended_version ? classifyBump(props.pkg.version, props.pkg.recommended_version) : null))

const targetSummary = computed(() => {
  if (props.mode === 'gossip') return props.pkg.recommended_version || 'Recommended'
  if (props.mode === 'exact') return props.exactVersion || 'Choose version'
  if (props.pkg.min_safe_version) return props.pkg.min_safe_version
  if (props.pkg.recommended_version) return props.pkg.recommended_version
  return 'Auto safe'
})

const targetBump = computed(() => {
  if (props.mode === 'skip') return null
  if (props.mode === 'gossip' && props.pkg.recommended_version) {
    return classifyBump(props.pkg.version, props.pkg.recommended_version)
  }
  if (props.mode === 'exact' && props.exactVersion) {
    return classifyBump(props.pkg.version, props.exactVersion)
  }
  if (props.pkg.min_safe_version) return minSafeBump.value
  return null
})

const modeTag = computed(() => {
  if (props.mode === 'gossip') return 'Recommended'
  if (props.mode === 'exact') return 'Pinned'
  return 'Auto'
})

const triggerClass = computed(() => {
  if (props.mode === 'skip') return 'border-surface-border/70 bg-surface-overlay/30 hover:border-surface-border'
  if (props.mode === 'exact' || props.mode === 'gossip') return 'border-accent/40 bg-accent/5 hover:border-accent'
  return 'border-surface-border bg-surface-overlay hover:border-accent/50'
})

const filteredCandidates = computed(() => {
  const q = search.value.trim().toLowerCase()
  if (!q) return candidates.value
  return candidates.value.filter((c) => c.version.toLowerCase().includes(q))
})

const showCustomExactAction = computed(() => {
  const typed = search.value.trim()
  if (!typed || /\s/.test(typed) || typed === props.pkg.version) return false
  return !candidates.value.some((c) => c.version === typed)
})

function bumpClass(bump: string): string {
  switch (bump) {
    case 'patch':
      return 'bg-emerald-500/15 text-emerald-300'
    case 'minor':
      return 'bg-sky-500/15 text-sky-300'
    case 'major':
      return 'bg-amber-500/15 text-amber-300'
    default:
      return 'bg-surface-overlay text-gray-400'
  }
}

function isCandidateDisabled(cand: RemediationPackageVersion): boolean {
  return cand.bump === 'current' || cand.policy_decision === 'hold' || cand.policy_decision === 'deny' || (cand.introduced_vulns ?? 0) > 0
}

function candidateTooltip(cand: RemediationPackageVersion): string | undefined {
  const parts: string[] = []
  if (cand.policy_reason) parts.push(cand.policy_reason)
  if (cand.remaining_ids?.length) parts.push(`Remaining: ${cand.remaining_ids.join(', ')}`)
  if (cand.introduced_ids?.length) parts.push(`Introduces new: ${cand.introduced_ids.join(', ')}`)
  return parts.length > 0 ? parts.join(' · ') : undefined
}

function rowClass(cand: RemediationPackageVersion): string {
  if (isCandidateDisabled(cand)) {
    return 'cursor-not-allowed opacity-50 text-gray-400'
  }
  if (props.mode === 'exact' && props.exactVersion === cand.version) {
    return 'bg-accent/15 text-accent'
  }
  return 'text-gray-200 hover:bg-surface-overlay'
}

async function loadVersions(pre: boolean) {
  if (!props.fetchVersions || props.pkg.can_select_version === false) return
  const seq = ++loadSeq
  const targetUnit = props.unitId
  const targetPkg = props.pkg.name
  loadingVersions.value = true
  loadError.value = ''
  try {
    const resp = await props.fetchVersions(targetUnit, targetPkg, pre)
    if (seq !== loadSeq || props.unitId !== targetUnit || props.pkg.name !== targetPkg) return
    candidates.value = resp.versions ?? []
    registryWarning.value = resp.warning ?? ''
  } catch (e) {
    if (seq !== loadSeq || props.unitId !== targetUnit || props.pkg.name !== targetPkg) return
    loadError.value = e instanceof Error ? e.message : 'Unable to load available versions.'
  } finally {
    if (seq === loadSeq) loadingVersions.value = false
  }
}

function toggleOpen() {
  if (props.disabled) return
  open.value = !open.value
  if (open.value) {
    if (candidates.value.length === 0 && !loadingVersions.value) {
      void loadVersions(includePre.value)
    }
    void nextTick(() => {
      filterInputRef.value?.focus()
    })
  }
}

function onTogglePrereleases(checked: boolean) {
  includePre.value = checked
  void loadVersions(checked)
}

function selectAutomatic() {
  emit('update:mode', 'automatic')
  emit('update:allowPrerelease', false)
  emit('update:impact', undefined)
  open.value = false
}

function selectRecommended() {
  if (!props.pkg.recommended_version) return
  emit('update:mode', 'gossip')
  emit('update:allowPrerelease', false)
  emit('update:impact', undefined)
  open.value = false
}

function selectSkip() {
  emit('update:mode', 'skip')
  emit('update:impact', undefined)
  open.value = false
}

function selectCandidate(cand: RemediationPackageVersion) {
  emit('update:mode', 'exact')
  emit('update:exactVersion', cand.version)
  emit('update:allowPrerelease', !!cand.prerelease)
  emit('update:impact', {
    remainingIDs: cand.remaining_ids ?? [],
    introducedIDs: cand.introduced_ids ?? [],
  })
  open.value = false
}

const PEP440_PRE_RE = /(?:^|[.\-_])(?:a|alpha|b|beta|rc|c|pre|preview|dev)\d*/i

function isTypedPrerelease(version: string): boolean {
  return version.includes('-') || (props.manager === 'python' && PEP440_PRE_RE.test(version))
}

function selectCustomExact() {
  const typed = search.value.trim()
  if (!typed) return
  emit('update:mode', 'exact')
  emit('update:exactVersion', typed)
  emit('update:allowPrerelease', isTypedPrerelease(typed))
  emit('update:impact', undefined)
  open.value = false
}

function handleDocumentPointer(event: MouseEvent) {
  const target = event.target as Node | null
  if (target && rootRef.value && !rootRef.value.contains(target)) open.value = false
}

function handleKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape') {
    open.value = false
    void nextTick(() => {
      triggerRef.value?.focus()
    })
  }
}

function attachListeners() {
  document.addEventListener('pointerdown', handleDocumentPointer)
  document.addEventListener('keydown', handleKeydown)
}

function detachListeners() {
  document.removeEventListener('pointerdown', handleDocumentPointer)
  document.removeEventListener('keydown', handleKeydown)
}

watch(open, (isOpen) => {
  if (isOpen) attachListeners()
  else detachListeners()
})

watch(() => props.allowPrerelease, (val) => {
  includePre.value = val
})

watch(() => [props.unitId, props.pkg.name], () => {
  loadSeq++
  open.value = false
  search.value = ''
  candidates.value = []
  loadError.value = ''
  registryWarning.value = ''
  loadingVersions.value = false
})

onBeforeUnmount(() => {
  loadSeq++
  detachListeners()
})
</script>
