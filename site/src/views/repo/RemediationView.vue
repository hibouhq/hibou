<template>
  <section
    class="remediation mx-auto max-w-6xl px-4 pb-12"
    aria-labelledby="remediation-heading"
  >
    <header class="border-b border-surface-border pb-6">
      <p class="mb-2 font-mono text-[10px] uppercase tracking-[0.24em] text-accent">
        Dependency remediation / managed workspace
      </p>
      <div class="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1
            id="remediation-heading"
            class="text-2xl font-semibold tracking-tight text-white"
          >
            A patch, not a promise.
          </h1>
          <p class="mt-2 max-w-2xl text-sm leading-6 text-gray-400">
            Resolve selected advisories in an isolated toolchain. Review a verified dependency-only patch before downloading or opening a pull request.
          </p>
        </div>
        <RouterLink
          :to="{ name: 'repo-releases', params: route.params }"
          class="text-xs text-gray-400 hover:text-accent"
        >
          ← Releases
        </RouterLink>
      </div>
    </header>

    <p
      v-if="error"
      role="alert"
      class="mt-5 rounded border border-danger/40 bg-danger/5 px-4 py-3 text-sm text-danger"
    >
      {{ error }}
    </p>
    <div
      v-if="!capabilities"
      class="mt-8 text-sm text-gray-400"
      role="status"
    >
      Checking managed capability…
    </div>
    <aside
      v-else-if="!capabilities.available && !job"
      class="mt-6 border-l-2 border-warn bg-surface-overlay px-5 py-5"
    >
      <h2 class="text-sm font-semibold text-warn">
        Managed execution unavailable
      </h2>
      <p class="mt-2 text-sm text-gray-400">
        {{ capabilities.reason }}
      </p>
      <p class="mt-2 text-xs text-gray-500">
        No manifest-only or unverified patch will be produced.
      </p>
    </aside>

    <ManagedMaintenanceTargets
      v-if="releaseID && !job"
      :org-base="orgBase"
      :repo-base="repoBase"
      :release-id="releaseID"
      :selected-branch="targetBranch"
      @choose="chooseMaintenance"
      @consent-updated="onConsentUpdated"
    />

    <form
      v-if="capabilities?.available && !job"
      class="mt-8 grid gap-6 md:grid-cols-[1fr_19rem]"
      @submit.prevent="onPrepare"
    >
      <div class="space-y-5">
        <div>
          <h2 class="text-base font-semibold text-gray-100">
            01 / Pin the source
          </h2>
          <p class="mt-2 text-sm text-gray-400">
            {{ releaseID ? 'The exact shipped release snapshot is selected by default. Its tag moving does not change the pinned build.' : 'The current head of the selected existing branch will be pinned for this draft.' }}
          </p>
        </div>
        <label
          v-if="releaseID"
          class="flex items-start gap-3 text-sm text-gray-300"
        >
          <input
            v-model="maintenanceTarget"
            type="checkbox"
            class="mt-1 accent-accent"
          >
          <span>Use an existing maintenance branch instead of shipped source
            <span class="mt-1 block text-xs text-gray-500">This is a separate source choice, not a release-to-branch guess.</span>
          </span>
        </label>
        <label class="block text-xs text-gray-400">
          {{ maintenanceTarget ? 'Existing maintenance branch (required)' : 'Existing PR target branch (blank uses repository default)' }}
          <input
            v-model="targetBranch"
            :required="maintenanceTarget"
            type="text"
            autocomplete="off"
            class="field mt-2 w-full"
            placeholder="main"
          >
        </label>
        <p
          v-if="releaseID && !maintenanceTarget"
          class="text-xs leading-5 text-warn"
        >
          A patch against shipped source can only be published as a PR when the target head equals that source. Otherwise download it or start a separate maintenance draft.
        </p>
        <button
          type="submit"
          class="primary"
          :disabled="busy || !capabilities.can_generate"
        >
          {{ busyAction === 'prepare' ? 'Pinning source…' : 'Prepare isolated workspace →' }}
        </button>
        <p
          v-if="!capabilities.can_generate"
          class="text-xs text-warn"
        >
          {{ capabilities.generation_reason }}
        </p>
      </div>
      <aside class="rounded border border-surface-border bg-surface-overlay p-5">
        <p class="font-mono text-[10px] uppercase tracking-widest text-gray-500">
          Approved profile
        </p>
        <p class="mt-2 text-sm font-medium text-gray-200">
          {{ capabilities.profile }}
        </p>
        <ul class="mt-4 space-y-3 text-xs leading-5 text-gray-500">
          <li
            v-for="limit in capabilities.limits"
            :key="limit"
          >
            {{ limit }}
          </li>
        </ul>
      </aside>
    </form>

    <template v-if="job">
      <dl class="mt-6 grid gap-px overflow-hidden rounded border border-surface-border bg-surface-border md:grid-cols-3">
        <div class="bg-surface-overlay p-4">
          <dt class="label">
            Source / immutable commit
          </dt><dd class="mt-2 break-all font-mono text-xs text-gray-200">
            {{ job.source_ref }}<br><span class="text-gray-500">{{ job.base_sha }}</span>
          </dd>
        </div>
        <div class="bg-surface-overlay p-4">
          <dt class="label">
            Existing PR target
          </dt><dd class="mt-2 break-all font-mono text-xs text-gray-200">
            {{ job.target_branch }}
          </dd>
        </div>
        <div class="bg-surface-overlay p-4">
          <dt class="label">
            Draft {{ job.revision }} / expires
          </dt><dd class="mt-2 text-xs text-gray-300">
            {{ formatDateTime(job.expires_at) }}
          </dd>
        </div>
      </dl>
      <div
        class="mt-6 flex flex-wrap items-center justify-between gap-3"
        aria-live="polite"
      >
        <p class="text-sm text-accent">
          <span
            v-if="pending"
            class="mr-2 inline-block h-2 w-2 animate-pulse rounded-full bg-accent"
          />{{ phaseLabel }}
        </p>
        <div class="flex flex-wrap gap-2">
          <button
            v-if="capabilities?.can_generate && (pending || job.state === 'awaiting_selection')"
            class="secondary"
            :disabled="busy"
            @click="cancel"
          >
            {{ busyAction === 'cancel' ? 'Cancelling…' : 'Cancel draft' }}
          </button>
          <button
            v-if="job.state === 'ready' || ['failed', 'cancelled', 'expired'].includes(job.state)"
            class="secondary"
            :disabled="busy"
            @click="restart"
          >
            Start a new draft
          </button>
        </div>
      </div>
      <p
        v-if="job.error"
        role="alert"
        class="mt-4 text-sm text-danger"
      >
        {{ job.error }}
      </p>
      <p
        v-if="job.result.unavailable"
        class="mt-4 text-sm text-warn"
        role="status"
      >
        {{ job.result.unavailable }}
      </p>

      <div
        v-if="job.state === 'awaiting_selection'"
        class="mt-7"
      >
        <h2 class="text-base font-semibold text-white">
          02 / Choose resolution boundaries
        </h2>
        <p class="mt-2 text-sm text-gray-400">
          {{ selectedCount }} of {{ modules.length }} modules selected. Unselected or unavailable modules remain unresolved; the patch is not a claim that the entire release is fixed.
        </p>
        <RemediationUnitPicker
          v-model:selected="selected"
          v-model:levels="levels"
          v-model:choices="choices"
          v-model:versions="versions"
          v-model:prereleases="prereleases"
          :modules="modules"
        />
        <button
          class="primary mt-6"
          :disabled="busy || selectedCount === 0 || !capabilities?.can_generate"
          @click="generate"
        >
          {{ busyAction === 'generate' ? 'Queuing…' : 'Generate & verify selected modules →' }}
        </button>
      </div>

      <div
        v-if="verified"
        class="mt-7 grid gap-6 md:grid-cols-[1fr_19rem]"
      >
        <div>
          <h2 class="text-base font-semibold text-white">
            03 / Verified dependency changes
          </h2>
          <p class="mt-2 text-sm text-gray-400">
            Lockfile consistency · selected advisories addressed · no introduced advisories. Builds and tests were not run.
          </p>
          <aside
            v-if="unresolvedModules.length"
            class="mt-5 border-l-2 border-warn bg-surface-overlay px-4 py-3"
          >
            <h3 class="text-xs font-semibold text-warn">
              Outside this patch · {{ unresolvedModules.length }} unresolved modules
            </h3>
            <ul class="mt-2 space-y-2 text-xs leading-5 text-gray-400">
              <li
                v-for="module in unresolvedModules"
                :key="module.manifest"
              >
                <code>{{ module.manifest }}</code> — {{ module.unavailable || 'Not selected for this draft. Advisories in this module remain unresolved.' }}
              </li>
            </ul>
          </aside>
          <div
            v-for="unit in job.result.artifact?.units ?? []"
            :key="unit.id"
            class="mt-5 border-t border-surface-border pt-4"
          >
            <h3 class="font-mono text-xs text-gray-300">
              {{ unit.id }}
            </h3>
            <p
              v-if="unit.toolchain"
              class="mt-2 text-xs text-gray-500"
            >
              Verified with {{ unit.toolchain.id }} / Node {{ unit.toolchain.node_version }} / npm {{ unit.toolchain.npm_version }}
            </p>
            <p
              v-for="update in unit.updates"
              :key="`${update.name}:${update.from}:${update.to}`"
              class="mt-2 font-mono text-xs text-gray-400"
            >
              {{ update.name }} <span class="text-gray-600">{{ update.from }}</span> <span class="text-accent">→ {{ update.to }}</span>
            </p>
          </div>
          <button
            class="secondary mt-5"
            :disabled="busy"
            @click="loadDiff"
          >
            {{ busyAction === 'diff' ? 'Loading patch…' : 'Review complete patch' }}
          </button>
          <pre
            v-if="diff"
            class="mt-4 max-h-[34rem] overflow-auto rounded border border-surface-border bg-black/30 p-4 text-[11px] leading-5 text-gray-300"
            tabindex="0"
            aria-label="Verified dependency patch"
          >{{ diff }}</pre>
        </div>
        <aside class="h-fit rounded border border-accent/30 bg-surface-overlay p-5">
          <p class="label">
            Verified artifact
          </p>
          <p class="mt-2 break-all font-mono text-[10px] leading-5 text-gray-500">
            {{ job.result.artifact?.sha256 }}
          </p>
          <button
            type="button"
            class="primary mt-4 w-full"
            :disabled="busy"
            @click="downloadPatch"
          >
            {{ busyAction === 'download' ? 'Downloading…' : 'Download patch' }}
          </button>
          <button
            v-if="capabilities?.publication_available"
            class="secondary mt-3 w-full"
            :disabled="busy"
            @click="publish"
          >
            {{ busyAction === 'publish' ? 'Reconciling…' : 'Create branch + pull request' }}
          </button>
          <p
            v-else
            class="mt-3 text-xs leading-5 text-gray-500"
          >
            {{ capabilities?.publication_reason }}
          </p>
          <RemediationConsentCard
            v-if="capabilities?.can_consent && !capabilities.publication_available"
            class="mt-4"
            label="As an organization admin, I authorize Hibou remediation branch and PR creation."
            button-label="Save organization consent"
            :disabled="busy"
            @submit="saveConsent"
          />
          <a
            v-if="pullRequest && safePRURL"
            :href="safePRURL"
            class="mt-4 block text-sm text-accent"
            target="_blank"
            rel="noopener noreferrer"
          >Open pull request #{{ pullRequest.number }} ↗</a>
          <p class="mt-4 text-[11px] leading-5 text-gray-500">
            No automatic merge, tag, release or publishing. Existing user commits are never overwritten.
          </p>
        </aside>
      </div>
    </template>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import { orgRemediationPath, remediationPath } from '@/api/remediation'
import ManagedMaintenanceTargets from '@/components/ManagedMaintenanceTargets.vue'
import RemediationConsentCard from '@/components/RemediationConsentCard.vue'
import RemediationUnitPicker from '@/components/RemediationUnitPicker.vue'
import { useRemediationJob } from '@/composables/useRemediationJob'
import { formatDateTime } from '@/lib/datetime'
import { safeHref } from '@/lib/safeUrl'

const route = useRoute()
const router = useRouter()

const orgBase = computed(() => orgRemediationPath(String(route.params.provider), String(route.params.slug)))
const repoBase = computed(() => remediationPath(String(route.params.provider), String(route.params.slug), String(route.params.repoSlug)))
const releaseID = computed(() => typeof route.query.release === 'string' ? route.query.release : undefined)
const draftQuery = computed(() => typeof route.query.draft === 'string' ? route.query.draft : undefined)

const targetBranch = ref('')
const maintenanceTarget = ref(false)
const selectedMaintenance = ref<{ branch: string; headSHA: string }>()

const {
  capabilities,
  job,
  busy,
  busyAction,
  error,
  diff,
  pullRequest,
  selected,
  levels,
  choices,
  versions,
  prereleases,
  modules,
  unresolvedModules,
  selectedCount,
  pending,
  verified,
  phaseLabel,
  loadInitial,
  refreshCapabilities,
  prepare,
  generate,
  cancel,
  loadDiff,
  downloadPatch,
  publish,
  saveConsent,
  restart,
} = useRemediationJob({
  repoBase,
  orgBase,
  draftQuery,
  syncDraftQuery: async (id?: string) => {
    await router.replace({ query: { ...route.query, draft: id } })
  },
})

const safePRURL = computed(() => safeHref(pullRequest.value?.html_url))

function chooseMaintenance(selection: { branch: string; headSHA: string }) {
  selectedMaintenance.value = selection
  targetBranch.value = selection.branch
  maintenanceTarget.value = true
}

watch(targetBranch, (branch) => {
  if (selectedMaintenance.value?.branch !== branch) selectedMaintenance.value = undefined
})

watch(() => [route.params.provider, route.params.slug, route.params.repoSlug], () => {
  targetBranch.value = ''
  maintenanceTarget.value = false
  selectedMaintenance.value = undefined
  job.value = undefined
  void loadInitial()
})

async function onPrepare() {
  await prepare({
    release_id: releaseID.value,
    target_branch: targetBranch.value || undefined,
    maintenance_target: maintenanceTarget.value,
    expected_head_sha: maintenanceTarget.value ? selectedMaintenance.value?.headSHA : undefined,
  })
}

function onConsentUpdated() {
  void refreshCapabilities()
}

onMounted(() => {
  void loadInitial()
})
</script>

<style scoped>
.label { @apply font-mono text-[10px] uppercase tracking-widest text-gray-500; }
.field { @apply rounded border border-surface-border bg-surface-overlay px-3 py-2 text-xs text-gray-200 outline-none focus:border-accent; }
.primary { @apply rounded border border-accent/40 bg-accent/10 px-4 py-2.5 text-xs font-semibold text-accent transition hover:bg-accent/20 disabled:cursor-not-allowed disabled:opacity-40; }
.secondary { @apply rounded border border-surface-border px-3 py-2 text-xs text-gray-300 transition hover:border-accent/50 hover:text-accent disabled:opacity-40; }
@media (prefers-reduced-motion: reduce) { .animate-pulse { animation: none; } }
</style>
