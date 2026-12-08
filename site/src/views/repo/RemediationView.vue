<template>
  <section
    class="remediation mx-auto max-w-5xl px-4 pb-10"
    aria-labelledby="remediation-heading"
  >
    <header class="flex flex-wrap items-center justify-between gap-4 border-b border-surface-border pb-4">
      <div class="flex flex-wrap items-center gap-3">
        <RouterLink
          :to="backRoute"
          class="text-xs text-gray-400 hover:text-accent"
        >
          {{ releaseID ? '← Releases' : '← Vulnerabilities' }}
        </RouterLink>
        <span class="text-surface-border">/</span>
        <h1
          id="remediation-heading"
          class="text-lg font-semibold text-white"
        >
          {{ heading }}
        </h1>
      </div>
      <ol
        class="flex items-center gap-2 text-xs"
        aria-label="Workflow step"
      >
        <li
          v-for="s in steps"
          :key="s.num"
          class="rounded-full px-2.5 py-0.5"
          :class="activeStep === s.num
            ? 'bg-accent/15 font-medium text-accent'
            : activeStep > s.num
              ? 'text-emerald-300'
              : 'text-gray-500'"
        >
          {{ s.num }}. {{ s.label }}
        </li>
      </ol>
    </header>

    <p
      v-if="error"
      role="alert"
      class="mt-4 rounded border border-danger/40 bg-danger/5 px-4 py-2.5 text-sm text-danger"
    >
      {{ error }}
    </p>

    <div
      v-if="!capabilities && !error"
      class="mt-6 text-sm text-gray-400"
      role="status"
    >
      Checking remediation availability…
    </div>

    <aside
      v-else-if="capabilities && !capabilities.available && !job"
      class="mt-5 rounded border border-warn/40 bg-warn/5 px-4 py-4"
    >
      <p class="text-sm font-medium text-warn">
        Managed remediation unavailable
      </p>
      <p class="mt-1 text-xs text-gray-400">
        {{ capabilities.reason }}
      </p>
    </aside>

    <!-- Step 1: Choose source / target -->
    <template v-else-if="capabilities?.available && !job">
      <div
        v-if="busyAction === 'prepare'"
        class="mt-6 flex items-center gap-2.5 text-sm text-accent"
        role="status"
      >
        <span class="inline-block h-2 w-2 animate-pulse rounded-full bg-accent" />
        Preparing workspace for {{ targetChoice.targetBranch || releaseSource?.version || branchQuery || 'default branch' }}…
      </div>

      <form
        v-else-if="releaseID"
        class="mt-5 space-y-4"
        @submit.prevent="onPrepare"
      >
        <ManagedMaintenanceTargets
          :repo-base="repoBase"
          :release-id="releaseID"
          :provider="provider"
          :slug="slug"
          @update:target="targetChoice = $event"
          @source-loaded="releaseSource = $event"
        />
        <div class="flex flex-wrap items-center justify-between gap-3">
          <p
            v-if="!capabilities.can_generate"
            class="text-xs text-warn"
          >
            {{ capabilities.generation_reason }}
          </p>
          <p
            v-else-if="targetChoice.needsCreate"
            class="text-xs text-warn"
          >
            {{ targetChoice.canCreate === false
              ? (targetChoice.blockedReason || 'Selected maintenance branch cannot be created here; pick an existing target.')
              : 'Create the selected branch above before preparing, or pick an existing target.' }}
          </p>
          <p
            v-else-if="targetChoice.invalidCustom"
            class="text-xs text-warn"
          >
            Enter an existing branch name to prepare a remediation draft.
          </p>
          <span v-else />
          <button
            type="submit"
            class="primary"
            :disabled="busy || !capabilities.can_generate || !!targetChoice.needsCreate || !!targetChoice.invalidCustom"
          >
            Find fixable dependencies →
          </button>
        </div>
        <details
          v-if="multiRegistryGroups.length > 0"
          class="rounded border border-surface-border/70 bg-surface-overlay/30 px-3 py-2 text-xs text-gray-400"
        >
          <summary class="cursor-pointer select-none font-medium text-gray-300 hover:text-white">
            Registry fallback (optional)
          </summary>
          <p class="mt-1.5 text-[11px] text-gray-500">
            Repositories automatically use the approved registry matching their lockfile or manifest. Select a fallback only when an empty lockfile or unpinned manifest is ambiguous.
          </p>
          <div class="mt-2 grid gap-2 sm:grid-cols-3">
            <label
              v-for="group in multiRegistryGroups"
              :key="group.type"
              class="text-[11px] text-gray-400"
            >
              <span class="uppercase">{{ group.type }}</span>
              <select
                v-model="selectedFallbacks[group.type]"
                class="field mt-1 w-full"
              >
                <option value="">Automatic (detect from repo)</option>
                <option
                  v-for="reg in group.registries"
                  :key="reg.id"
                  :value="reg.id"
                >{{ reg.id }} ({{ reg.url }})</option>
              </select>
            </label>
          </div>
        </details>
      </form>

      <form
        v-else
        class="mt-5 space-y-3 rounded-lg border border-surface-border bg-surface-overlay/40 p-4"
        @submit.prevent="onPrepare"
      >
        <div class="flex flex-wrap items-end gap-3">
          <label class="min-w-56 flex-1 text-xs text-gray-400">
            Target branch (leave blank for repository default)
            <input
              v-model="manualBranch"
              type="text"
              autocomplete="off"
              placeholder="main"
              class="field mt-1.5 w-full"
            >
          </label>
          <button
            type="submit"
            class="primary"
            :disabled="busy || !capabilities.can_generate"
          >
            Find fixable dependencies →
          </button>
        </div>
        <details
          v-if="multiRegistryGroups.length > 0"
          class="rounded border border-surface-border/70 bg-surface-overlay/30 px-3 py-2 text-xs text-gray-400"
        >
          <summary class="cursor-pointer select-none font-medium text-gray-300 hover:text-white">
            Registry fallback (optional)
          </summary>
          <p class="mt-1.5 text-[11px] text-gray-500">
            Repositories automatically use the approved registry matching their lockfile or manifest. Select a fallback only when an empty lockfile or unpinned manifest is ambiguous.
          </p>
          <div class="mt-2 grid gap-2 sm:grid-cols-3">
            <label
              v-for="group in multiRegistryGroups"
              :key="group.type"
              class="text-[11px] text-gray-400"
            >
              <span class="uppercase">{{ group.type }}</span>
              <select
                v-model="selectedFallbacks[group.type]"
                class="field mt-1 w-full"
              >
                <option value="">Automatic (detect from repo)</option>
                <option
                  v-for="reg in group.registries"
                  :key="reg.id"
                  :value="reg.id"
                >{{ reg.id }} ({{ reg.url }})</option>
              </select>
            </label>
          </div>
        </details>
        <p
          v-if="!capabilities.can_generate && capabilities.generation_reason"
          class="text-xs text-warn"
        >
          {{ capabilities.generation_reason }}
        </p>
      </form>
    </template>

    <!-- Active job (Step 2 or Step 3 or pending) -->
    <template v-if="job">
      <div
        class="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-surface-border bg-surface-overlay/50 px-4 py-3"
        aria-live="polite"
      >
        <div class="flex flex-wrap items-center gap-3 text-xs">
          <span class="font-mono text-gray-200">{{ job.target_branch }}</span>
          <span class="text-gray-600">·</span>
          <span
            class="flex items-center gap-1.5"
            :class="verified ? 'text-emerald-300' : 'text-accent'"
          >
            <span
              v-if="pending"
              class="inline-block h-2 w-2 animate-pulse rounded-full bg-accent"
            />
            {{ phaseLabel }}
          </span>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <template v-if="job.state === 'awaiting_selection' || canRetryFailed">
            <span class="mr-1 text-xs text-gray-400">{{ selectedCount }}/{{ selectableCount }} selected</span>
            <button
              v-if="canRetryFailed || selectableCount === 0"
              type="button"
              class="secondary"
              :disabled="busy"
              @click="restart"
            >
              Start over
            </button>
            <button
              v-else
              type="button"
              class="secondary"
              :disabled="busy"
              @click="cancel"
            >
              Cancel
            </button>
            <button
              v-if="selectableCount > 0"
              type="button"
              class="primary"
              :disabled="busy || selectedCount === 0 || !capabilities?.can_generate"
              @click="generate"
            >
              {{ busyAction === 'generate' ? 'Generating…' : `${canRetryFailed ? 'Retry generate & verify' : 'Generate & verify'} (${selectedCount}) →` }}
            </button>
          </template>
          <template v-else-if="verified">
            <button
              type="button"
              class="secondary"
              :disabled="busy"
              @click="downloadPatch"
            >
              {{ busyAction === 'download' ? 'Downloading…' : 'Download .patch' }}
            </button>
            <button
              v-if="capabilities?.publication_available && !pullRequest"
              type="button"
              class="primary"
              :disabled="busy"
              @click="onPublish"
            >
              {{ busyAction === 'publish' ? 'Creating PR…' : 'Create PR' }}
            </button>
            <template v-else-if="pullRequest">
              <span class="rounded-full bg-emerald-500/15 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
                PR #{{ pullRequest.number }} created
              </span>
              <a
                v-if="safePRURL"
                :href="safePRURL"
                class="primary inline-flex items-center gap-1"
                target="_blank"
                rel="noopener noreferrer"
              >View PR #{{ pullRequest.number }} ↗</a>
            </template>
            <button
              type="button"
              class="secondary"
              :disabled="busy"
              @click="restart"
            >
              New draft
            </button>
          </template>
          <template v-else>
            <button
              v-if="capabilities?.can_generate && pending"
              type="button"
              class="secondary"
              :disabled="busy"
              @click="cancel"
            >
              Cancel
            </button>
            <button
              v-if="['failed', 'cancelled', 'expired'].includes(job.state)"
              type="button"
              class="secondary"
              :disabled="busy"
              @click="restart"
            >
              Start over
            </button>
          </template>
        </div>
      </div>

      <div
        v-if="job.error"
        role="alert"
        class="mt-3 rounded-lg border border-danger/40 bg-danger/5 px-4 py-2.5 text-sm text-danger"
      >
        <p>{{ job.error }}</p>
        <p
          v-if="canRetryFailed"
          class="mt-1 text-xs text-gray-300"
        >
          Adjust your package selections or target versions below and click Retry — your prepared draft is preserved.
        </p>
      </div>
      <p
        v-if="job.result.unavailable"
        class="mt-3 text-sm text-warn"
        role="status"
      >
        {{ job.result.unavailable }}
      </p>

      <!-- Step 2: Module & package picker (also kept open on retryable failures) -->
      <RemediationUnitPicker
        v-if="(job.state === 'awaiting_selection' && selectableCount > 0) || canRetryFailed"
        v-model:selected="selected"
        v-model:levels="levels"
        v-model:choices="choices"
        v-model:versions="versions"
        v-model:prereleases="prereleases"
        v-model:version-impacts="versionImpacts"
        :modules="modules"
        :strategy="strategy"
        :failed-error="canRetryFailed ? job.error : undefined"
        :provider="provider"
        :slug="slug"
        :repo-slug="repoSlug"
        :fetch-versions="fetchPackageVersions"
        @apply-strategy="applyStrategy"
      />

      <!-- Step 3: Scorecard + Direct/Transitive upgrades + Diff -->
      <div
        v-if="verified"
        class="mt-4 space-y-4"
      >
        <div
          v-if="capabilities && !capabilities.publication_available"
          class="flex flex-wrap items-center justify-between gap-2 rounded border border-surface-border bg-surface-overlay/40 px-3.5 py-2 text-xs text-gray-400"
        >
          <span>{{ capabilities.publication_reason }}</span>
          <RouterLink
            v-if="capabilities.can_consent"
            :to="{ name: 'org-settings-remediation', params: { provider, slug } }"
            class="text-accent hover:underline"
          >
            Configure consent in Org Settings ↗
          </RouterLink>
        </div>

        <!-- Impact Scorecard -->
        <div class="grid gap-2.5 sm:grid-cols-3">
          <div class="rounded-lg border border-emerald-500/30 bg-emerald-500/5 px-3.5 py-2.5">
            <div class="text-[11px] uppercase tracking-wider text-emerald-300/80">
              Advisories resolved
            </div>
            <div class="mt-0.5 text-lg font-semibold text-emerald-200">
              {{ reviewScorecard.resolvedVulns }}
              <span class="text-xs font-normal text-emerald-300/80">
                across {{ reviewScorecard.directCount }} direct upgrade{{ reviewScorecard.directCount === 1 ? '' : 's' }}
              </span>
            </div>
          </div>
          <div class="rounded-lg border border-surface-border bg-surface-overlay/50 px-3.5 py-2.5">
            <div class="text-[11px] uppercase tracking-wider text-gray-400">
              Verification checks
            </div>
            <div class="mt-0.5 text-sm font-medium text-gray-100">
              Lockfiles consistent · 0 introduced CVEs
            </div>
          </div>
          <div
            class="rounded-lg border px-3.5 py-2.5"
            :class="reviewScorecard.deferredVulns > 0 ? 'border-warn/30 bg-warn/5' : 'border-surface-border bg-surface-overlay/50'"
          >
            <div class="text-[11px] uppercase tracking-wider text-gray-400">
              Deferred
            </div>
            <div class="mt-0.5 text-sm font-medium text-gray-200">
              <template v-if="reviewScorecard.deferredVulns > 0">
                {{ reviewScorecard.deferredVulns }} {{ reviewScorecard.deferredVulns === 1 ? 'advisory' : 'advisories' }} skipped
              </template>
              <template v-else>
                None · full selected scope
              </template>
            </div>
          </div>
        </div>

        <!-- Direct Updates -->
        <div
          v-if="directUpdateChips.length > 0"
          class="flex flex-wrap gap-2"
        >
          <span
            v-for="item in directUpdateChips"
            :key="item.key"
            class="inline-flex items-center gap-1.5 rounded-md border border-surface-border bg-surface-overlay/60 px-2.5 py-1 font-mono text-xs text-gray-200"
          >
            <span>{{ item.name }}</span>
            <span class="text-gray-500">{{ item.from }}</span>
            <span class="text-emerald-300">→ {{ item.to }}</span>
          </span>
        </div>

        <!-- Transitive Updates (collapsible) -->
        <details
          v-if="transitiveUpdateChips.length > 0"
          class="rounded-lg border border-surface-border/70 bg-surface-overlay/30 px-3.5 py-2 text-xs text-gray-400"
        >
          <summary class="cursor-pointer select-none font-medium text-gray-300 hover:text-white">
            {{ transitiveUpdateChips.length }} transitive {{ transitiveUpdateChips.length === 1 ? 'dependency' : 'dependencies' }} also updated in lockfiles
          </summary>
          <div class="mt-2 flex flex-wrap gap-1.5">
            <span
              v-for="item in transitiveUpdateChips"
              :key="item.key"
              class="inline-flex items-center gap-1.5 rounded border border-surface-border bg-black/25 px-2 py-0.5 font-mono text-[11px] text-gray-300"
            >
              <span>{{ item.name }}</span>
              <span class="text-gray-500">{{ item.from || 'new' }}</span>
              <span class="text-sky-300">→ {{ item.to }}</span>
            </span>
          </div>
        </details>

        <p
          v-if="unresolvedModules.length"
          class="rounded border border-warn/30 bg-warn/5 px-3.5 py-2 text-xs text-warn"
        >
          Outside this patch ({{ unresolvedModules.length }}):
          <span
            v-for="(mod, i) in unresolvedModules"
            :key="mod.manifest"
          >{{ i > 0 ? ', ' : '' }}<code>{{ mod.manifest }}</code> ({{ mod.unavailable || 'unselected' }})</span>
        </p>

        <RemediationDiffViewer
          v-if="diff"
          :diff="diff"
        />
        <button
          v-else
          type="button"
          class="secondary"
          :disabled="busy"
          @click="loadDiff"
        >
          {{ busyAction === 'diff' ? 'Loading diff…' : 'Load patch diff' }}
        </button>

        <details class="text-xs text-gray-500">
          <summary class="cursor-pointer hover:text-gray-300">
            Execution details &amp; artifact checksum
          </summary>
          <div class="mt-2 space-y-1 rounded border border-surface-border bg-surface-overlay/30 p-3 font-mono text-[11px]">
            <p>Draft {{ job.revision }} · expires {{ formatDateTime(job.expires_at) }}</p>
            <p class="break-all">
              Source: {{ job.source_ref }} ({{ job.base_sha }})
            </p>
            <p class="break-all">
              SHA-256: {{ job.result.artifact?.sha256 }}
            </p>
            <p v-if="capabilities?.profile">
              Catalog: {{ capabilities.profile }}
            </p>
          </div>
        </details>
      </div>
    </template>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import { orgRemediationPath, remediationPath } from '@/api/remediation'
import type { MaintenanceSource } from '@/api/remediation'
import ManagedMaintenanceTargets, { type TargetChoice } from '@/components/ManagedMaintenanceTargets.vue'
import RemediationDiffViewer from '@/components/RemediationDiffViewer.vue'
import RemediationUnitPicker from '@/components/RemediationUnitPicker.vue'
import { useRemediationJob } from '@/composables/useRemediationJob'
import { useToast } from '@/composables/useToast'
import { formatDateTime } from '@/lib/datetime'
import { safeHref } from '@/lib/safeUrl'

const route = useRoute()
const router = useRouter()
const { pushToast } = useToast()

const provider = computed(() => String(route.params.provider))
const slug = computed(() => String(route.params.slug))
const repoSlug = computed(() => String(route.params.repoSlug))
const orgBase = computed(() => orgRemediationPath(provider.value, slug.value))
const repoBase = computed(() => remediationPath(provider.value, slug.value, repoSlug.value))
const releaseID = computed(() => typeof route.query.release === 'string' && route.query.release ? route.query.release : undefined)
const branchQuery = computed(() => typeof route.query.branch === 'string' && route.query.branch ? route.query.branch : undefined)
const draftQuery = computed(() => typeof route.query.draft === 'string' && route.query.draft ? route.query.draft : undefined)

const targetChoice = ref<TargetChoice>({ targetBranch: '', maintenanceTarget: false })
const releaseSource = ref<MaintenanceSource>()
const manualBranch = ref(branchQuery.value ?? '')
const autoPrepared = ref(false)
const selectedFallbacks = ref<Record<string, string>>({})

const {
  capabilities,
  job,
  busy,
  busyAction,
  error,
  diff,
  pullRequest,
  strategy,
  selected,
  levels,
  choices,
  versions,
  prereleases,
  versionImpacts,
  modules,
  unresolvedModules,
  selectedCount,
  pending,
  verified,
  canRetryFailed,
  phaseLabel,
  applyStrategy,
  fetchPackageVersions,
  loadInitial,
  prepare,
  generate,
  cancel,
  loadDiff,
  downloadPatch,
  publish,
  restart,
  resetRepoState,
} = useRemediationJob({
  repoBase,
  orgBase,
  draftQuery,
  syncDraftQuery: async (id?: string) => {
    await router.replace({ query: { ...route.query, draft: id } })
  },
})

const steps = [
  { num: 1, label: 'Target' },
  { num: 2, label: 'Fixes' },
  { num: 3, label: 'Review' },
]

const activeStep = computed(() => {
  if (verified.value) return 3
  if (job.value && (job.value.state === 'awaiting_selection' || job.value.state === 'queued_generate' || job.value.state === 'generating' || canRetryFailed.value)) return 2
  return 1
})

const selectableCount = computed(() => modules.value.filter((m) => !!m.unit).length)

const heading = computed(() => {
  if (releaseSource.value?.version) return `Remediate ${releaseSource.value.version}`
  if (branchQuery.value) return `Remediate ${branchQuery.value}`
  if (job.value?.target_branch) return `Remediate ${job.value.target_branch}`
  return 'Remediate dependencies'
})

const backRoute = computed(() => ({
  name: releaseID.value ? 'repo-releases' : 'repo-vulnerabilities',
  params: route.params,
}))

interface UpdateChip {
  key: string
  name: string
  from: string
  to: string
  direct: boolean
}

const classifiedUpdates = computed<UpdateChip[]>(() => {
  const directByUnit = new Map<string, Set<string>>()
  for (const mod of modules.value) {
    if (!mod.unit) continue
    directByUnit.set(mod.unit.id, new Set((mod.unit.direct_packages ?? []).map((p) => p.name)))
  }
  const chips: UpdateChip[] = []
  for (const unit of job.value?.result.artifact?.units ?? []) {
    const directSet = directByUnit.get(unit.id)
    for (const u of unit.updates) {
      chips.push({
        key: `${unit.id}:${u.name}:${u.from}->${u.to}`,
        name: u.name,
        from: u.from,
        to: u.to,
        direct: directSet ? directSet.has(u.name) : true,
      })
    }
  }
  return chips
})

const directUpdateChips = computed(() => classifiedUpdates.value.filter((c) => c.direct))
const transitiveUpdateChips = computed(() => classifiedUpdates.value.filter((c) => !c.direct))

const reviewScorecard = computed(() => {
  const resolvedIDs = new Set<string>()
  const deferredIDs = new Set<string>()
  const artifactUnits = job.value?.result.artifact?.units ?? []
  const artifactUnitByID = new Map(artifactUnits.map((u) => [u.id, u]))
  for (const mod of modules.value) {
    const unit = mod.unit
    if (!unit) continue
    const artUnit = artifactUnitByID.get(unit.id)
    if (!artUnit) {
      for (const id of unit.vulns) deferredIDs.add(id)
      continue
    }
    const requestedTargets = artUnit.requested_targets
    const skippedAdvIDs = new Set<string>()
    const partialPkgNames = new Set<string>()
    if (requestedTargets) {
      const skippedNames = new Set(requestedTargets.filter((t) => t.mode === 'skip').map((t) => t.name))
      for (const sp of unit.direct_packages ?? []) {
        if (!skippedNames.has(sp.name)) continue
        for (const adv of sp.advisories ?? []) skippedAdvIDs.add(adv.id)
      }
      for (const t of requestedTargets) {
        if (t.allow_partial) partialPkgNames.add(t.name)
      }
    } else {
      const skippedPkgs = (unit.direct_packages ?? []).filter((p) => {
        const updated = artUnit.updates.some((u) => u.name === p.name)
        const choice = choices.value[JSON.stringify([unit.id, p.name])]
        return choice === 'skip' && !updated
      })
      for (const sp of skippedPkgs) {
        for (const adv of sp.advisories ?? []) skippedAdvIDs.add(adv.id)
      }
    }
    const partialRemainIDs = new Set<string>()
    for (const p of unit.direct_packages ?? []) {
      const key = JSON.stringify([unit.id, p.name])
      if (choices.value[key] === 'exact') {
        for (const id of versionImpacts.value[key]?.remainingIDs ?? []) partialRemainIDs.add(id)
      } else if (partialPkgNames.has(p.name)) {
        for (const adv of p.advisories ?? []) {
          const fixed = artUnit.updates.some((u) => u.name === p.name && adv.fixed_versions?.includes(u.to))
          if (!fixed) partialRemainIDs.add(adv.id)
        }
      }
    }
    for (const id of unit.vulns) {
      if (skippedAdvIDs.has(id) || partialRemainIDs.has(id)) deferredIDs.add(id)
      else resolvedIDs.add(id)
    }
  }
  for (const id of resolvedIDs) deferredIDs.delete(id)
  return {
    resolvedVulns: resolvedIDs.size,
    deferredVulns: deferredIDs.size,
    directCount: directUpdateChips.value.length,
  }
})

const safePRURL = computed(() => safeHref(pullRequest.value?.html_url))

const multiRegistryGroups = computed(() => {
  const byType = new Map<string, { id: string; type: string; url: string }[]>()
  for (const reg of capabilities.value?.approved_registries ?? []) {
    const list = byType.get(reg.type) ?? []
    list.push(reg)
    byType.set(reg.type, list)
  }
  return Array.from(byType.entries())
    .filter(([, registries]) => registries.length > 1)
    .map(([type, registries]) => ({ type, registries }))
})

function fallbackRegistriesPayload(): Record<string, string> | undefined {
  const out: Record<string, string> = {}
  for (const [eco, value] of Object.entries(selectedFallbacks.value)) {
    const trimmed = value.trim()
    if (trimmed) out[eco] = trimmed
  }
  return Object.keys(out).length > 0 ? out : undefined
}

async function onPublish() {
  await publish()
  if (pullRequest.value) {
    pushToast({
      title: `Pull request #${pullRequest.value.number} created`,
      tone: 'success',
    })
  }
}

async function onPrepare() {
  const fallback_registries = fallbackRegistriesPayload()
  if (releaseID.value) {
    await prepare({
      release_id: releaseID.value,
      target_branch: targetChoice.value.targetBranch || undefined,
      maintenance_target: targetChoice.value.maintenanceTarget,
      expected_head_sha: targetChoice.value.maintenanceTarget ? targetChoice.value.headSHA : undefined,
      fallback_registries,
    })
    return
  }
  const branch = manualBranch.value.trim()
  await prepare({
    target_branch: branch || undefined,
    maintenance_target: false,
    fallback_registries,
  })
}

async function initPage() {
  await loadInitial()
  if (!autoPrepared.value && branchQuery.value && !releaseID.value && !draftQuery.value && !job.value && capabilities.value?.available && capabilities.value?.can_generate) {
    autoPrepared.value = true
    await prepare({ target_branch: branchQuery.value, maintenance_target: false })
  }
}

watch(() => [route.params.provider, route.params.slug, route.params.repoSlug], () => {
  targetChoice.value = { targetBranch: '', maintenanceTarget: false }
  releaseSource.value = undefined
  manualBranch.value = branchQuery.value ?? ''
  autoPrepared.value = false
  resetRepoState()
  void initPage()
})

watch(() => [route.query.release, route.query.branch, route.query.draft], (next, prev) => {
  if (!prev || (next[0] === prev[0] && next[1] === prev[1] && next[2] === prev[2])) return
  targetChoice.value = { targetBranch: '', maintenanceTarget: false }
  releaseSource.value = undefined
  manualBranch.value = branchQuery.value ?? ''
  autoPrepared.value = false
  if (next[2] !== prev[2]) {
    if (!next[2]) {
      resetRepoState()
    }
    void initPage()
  }
})

onMounted(() => {
  void initPage()
})
</script>

<style scoped>
.field { @apply rounded border border-surface-border bg-surface-overlay px-3 py-2 text-xs text-gray-200 outline-none focus:border-accent; }
.primary { @apply rounded border border-accent/40 bg-accent/10 px-4 py-2 text-xs font-semibold text-accent transition hover:bg-accent/20 disabled:cursor-not-allowed disabled:opacity-40; }
.secondary { @apply rounded border border-surface-border px-3 py-2 text-xs text-gray-300 transition hover:border-accent/50 hover:text-accent disabled:cursor-not-allowed disabled:opacity-40; }
@media (prefers-reduced-motion: reduce) { .animate-pulse { animation: none; } }
</style>
