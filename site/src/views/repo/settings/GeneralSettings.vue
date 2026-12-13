<template>
  <div class="space-y-6">
    <!-- Repository identity / state -->
    <section>
      <h2 class="border-b border-surface-border pb-2 text-base font-semibold text-white">
        Repository
      </h2>
      <dl class="mt-3 grid gap-x-8 gap-y-2 text-sm sm:grid-cols-2">
        <div class="flex justify-between gap-4 sm:block">
          <dt class="text-gray-500">
            Full name
          </dt>
          <dd class="text-gray-200 sm:mt-0.5">
            <a
              v-if="safeHref(repo?.html_url)"
              :href="safeHref(repo?.html_url)"
              target="_blank"
              rel="noopener noreferrer"
              class="text-accent hover:underline"
            >{{ repo?.full_name || repo?.name }}</a>
            <template v-else>
              {{ repo?.full_name || repo?.name || '—' }}
            </template>
          </dd>
        </div>
        <div class="flex justify-between gap-4 sm:block">
          <dt class="text-gray-500">
            Visibility
          </dt>
          <dd class="capitalize text-gray-200 sm:mt-0.5">
            {{ repo?.visibility || (repo?.private ? 'private' : 'public') }}
          </dd>
        </div>
        <div class="flex justify-between gap-4 sm:block">
          <dt class="text-gray-500">
            Status
          </dt>
          <dd class="sm:mt-0.5">
            <span
              class="rounded-full border px-2 py-0.5 text-xs font-medium capitalize"
              :class="repo?.status === 'active' ? 'border-ok/40 text-ok' : 'border-surface-border text-gray-400'"
            >{{ repo?.status || 'unknown' }}</span>
          </dd>
        </div>
        <div class="flex justify-between gap-4 sm:block">
          <dt class="text-gray-500">
            Last scanned
          </dt>
          <dd class="text-gray-200 sm:mt-0.5">
            {{ repo?.last_scanned ? relativeTime(repo.last_scanned) : 'never' }}
            <span
              v-if="repo?.outdated"
              class="ml-1 rounded-full border border-warn/40 px-1.5 py-0.5 text-[11px] text-warn"
            >outdated</span>
          </dd>
        </div>
      </dl>
    </section>

    <!-- Editable fields -->
    <section>
      <div class="flex items-center justify-between border-b border-surface-border pb-2">
        <h2 class="text-base font-semibold text-white">
          Scanning
        </h2>
        <span
          v-if="!isOrgAdmin"
          class="text-xs text-gray-500"
        >Read-only — org admins can change these</span>
      </div>

      <div class="mt-3 space-y-4">
        <div class="flex flex-col gap-1.5 sm:max-w-sm">
          <label
            class="text-sm font-medium text-gray-200"
            for="repo-default-branch"
          >Default branch</label>
          <input
            id="repo-default-branch"
            v-model="defaultBranch"
            type="text"
            class="h-8 rounded-md border border-surface-border bg-surface-overlay px-2.5 font-mono text-sm text-gray-200 focus:border-accent/50 focus:outline-none disabled:opacity-60"
            :disabled="!isOrgAdmin"
          >
          <p class="text-xs text-gray-500">
            The branch Hibou treats as the baseline: trends, "new code" comparisons and PR
            gates are computed against it. It follows the forge's default branch automatically;
            a manual value only bridges the gap until the forge reports again.
          </p>
        </div>

        <div
          v-if="isOrgAdmin"
          class="flex items-center gap-3"
        >
          <button
            class="rounded-md bg-ok-muted px-3 py-1.5 text-sm font-medium text-white transition hover:bg-ok-muted/80 disabled:cursor-not-allowed disabled:opacity-50"
            type="button"
            :disabled="saving || !isDirty"
            @click="save"
          >
            {{ saving ? 'Saving…' : 'Save changes' }}
          </button>
          <span
            v-if="saveError"
            class="text-xs text-danger"
          >{{ saveError }}</span>
          <span
            v-else-if="saved"
            class="text-xs text-ok"
          >Saved.</span>
        </div>
      </div>
    </section>

    <section>
      <h2 class="border-b border-surface-border pb-2 text-base font-semibold text-white">
        Pull request checks
      </h2>
      <p class="my-2 text-xs text-gray-400">
        Auto publishes checks only for repository quality gates. Uploads alone never enable reporting.
        Existing pull requests wait for a new commit or a manual evaluation.
      </p>
      <div
        v-if="checks"
        class="flex flex-wrap items-center gap-3 text-sm text-gray-200"
      >
        <select
          aria-label="PR checks mode"
          class="rounded border border-surface-border bg-surface-overlay p-2"
          :value="checks.lock || checks.pr_checks_mode"
          :disabled="!isOrgAdmin || syncing || !!checks.lock"
          @change="updateChecks({ pr_checks_mode: ($event.target as HTMLSelectElement).value })"
        >
          <option value="auto">
            Auto
          </option>
          <option value="enabled">
            Enabled
          </option>
          <option value="disabled">
            Disabled
          </option>
        </select>
        <span v-if="checks.lock">Locked by organization</span>
        <form
          v-if="isOrgAdmin && checks.pr_checks_enabled_at && checks.lock !== 'disabled'"
          class="flex gap-2"
          @submit.prevent="updateChecks({ number: Number(prNumber) })"
        >
          <input
            v-model="prNumber"
            required
            min="1"
            type="number"
            aria-label="Pull request number"
            placeholder="PR number"
            class="w-32 rounded bg-surface-overlay px-2"
          >
          <button
            type="submit"
            class="text-accent"
            :disabled="syncing"
          >
            Evaluate PR
          </button>
        </form>
      </div>
      <p
        v-if="checksError"
        role="alert"
        class="text-xs text-danger"
      >
        {{ checksError }}
      </p>
      <p
        v-else-if="checksMessage"
        role="status"
        class="text-xs text-gray-400"
      >
        {{ checksMessage }}
      </p>
    </section>

    <!-- Danger zone -->
    <section v-if="isOrgAdmin">
      <h2 class="border-b border-danger/30 pb-2 text-base font-semibold text-danger">
        Danger zone
      </h2>
      <div class="mt-3 flex flex-col gap-3 rounded-lg border border-danger/30 p-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div class="text-sm font-medium text-gray-100">
            Remove this repository from Hibou
          </div>
          <div class="text-xs text-gray-500">
            Deletes its snapshots, findings, releases and artifact reports. Incidents stay in the organization's
            register with the removed repository's name. Inactive deployment history requires explicit consent;
            active deployments block removal. The repository on the forge is untouched.
          </div>
        </div>
        <button
          type="button"
          class="shrink-0 rounded-md border border-danger/50 px-3 py-1.5 text-xs font-medium text-danger transition hover:bg-danger/10 disabled:opacity-50"
          :disabled="removing"
          @click="removeRepo"
        >
          Remove repository
        </button>
      </div>
      <p
        v-if="removeError"
        class="mt-2 text-xs text-danger"
      >
        {{ removeError }}
      </p>
    </section>
  </div>
</template>

<script setup lang="ts">
import { safeHref } from '@/lib/safeUrl'
import type { Ref } from 'vue'
import { computed, inject, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { api, type Repository } from '@/api/client'
import { useDialog } from '@/composables/useDialog'
import { useOrgRole } from '@/composables/useOrgRole'
import { relativeTime } from '@/lib/datetime'

const route = useRoute()
const router = useRouter()
const provider = computed(() => route.params.provider as string)
const slug = computed(() => route.params.slug as string)
const repoSlug = computed(() => route.params.repoSlug as string)

const repo = inject<Ref<Repository | null>>('repo', ref(null))
const { isOrgAdmin } = useOrgRole()
const { confirmDialog } = useDialog()

const checks = ref<Awaited<ReturnType<typeof api.repoPRChecks>>['data']>()
const syncing = ref(false)
const checksError = ref('')
const checksMessage = ref('')
const prNumber = ref('')
let loadID = 0

async function updateChecks(input?: { pr_checks_mode: string } | { number: number }) {
  const request = ++loadID
  syncing.value = true
  checksError.value = ''
  checksMessage.value = ''
  try {
    const { data } = await api.repoPRChecks(provider.value, slug.value, repoSlug.value, input)
    if (request !== loadID) return
    checks.value = data
    if (input) checksMessage.value = 'number' in input ? 'Evaluation requested.' : 'PR check settings saved.'
  } catch (error) {
    if (request === loadID) checksError.value = error instanceof Error ? error.message : 'Failed to load PR checks'
  } finally {
    if (request === loadID) syncing.value = false
  }
}

watch([provider, slug, repoSlug], () => {
  checks.value = undefined
  prNumber.value = ''
  void updateChecks()
}, { immediate: true })

const defaultBranch = ref('')
const saving = ref(false)
const saved = ref(false)
const saveError = ref('')

watch(
  repo,
  (value) => {
    defaultBranch.value = value?.default_branch ?? ''
  },
  { immediate: true },
)

const isDirty = computed(() => Boolean(repo.value) && defaultBranch.value.trim() !== repo.value?.default_branch)

async function save() {
  saving.value = true
  saved.value = false
  saveError.value = ''
  try {
    const res = await api.updateRepo(provider.value, slug.value, repoSlug.value, {
      default_branch: defaultBranch.value.trim(),
    })
    if (repo.value) {
      repo.value.default_branch = res.data.default_branch
    }
    defaultBranch.value = res.data.default_branch
    saved.value = true
  } catch (error) {
    saveError.value = error instanceof Error ? error.message : 'Failed to save changes'
  } finally {
    saving.value = false
  }
}

const removing = ref(false)
const removeError = ref('')

async function removeRepo() {
  const target = { provider: provider.value, slug: slug.value, repoSlug: repoSlug.value }
  removing.value = true
  removeError.value = ''
  try {
    const { data: preview } = await api.getRepositoryRemovalPreview(target.provider, target.slug, target.repoSlug)
    if (provider.value !== target.provider || slug.value !== target.slug || repoSlug.value !== target.repoSlug) return
    if (preview.active_deployments > 0) {
      removeError.value = `${preview.active_deployments} active deployment${preview.active_deployments === 1 ? '' : 's'} still use this repository. Mark them rolled back before removing it.`
      return
    }
    const purgeHistory = preview.inactive_deployments > 0
    const confirmed = await confirmDialog({
      title: purgeHistory ? 'Delete repository and deployment history?' : 'Remove this repository from Hibou',
      message: [
        `Permanently remove "${target.repoSlug}" from Hibou:`,
        `- Delete ${preview.snapshots} snapshot${preview.snapshots === 1 ? '' : 's'} and their findings and scan history.`,
        `- Delete ${preview.releases} release${preview.releases === 1 ? '' : 's'}.`,
        `- Delete ${preview.artifacts} stored artifact report${preview.artifacts === 1 ? '' : 's'}.`,
        ...(purgeHistory ? [`- Permanently delete ${preview.inactive_deployments} rolled-back or superseded deployment record${preview.inactive_deployments === 1 ? '' : 's'}.`] : []),
        `- Keep ${preview.incidents} incident${preview.incidents === 1 ? '' : 's'} in the organization's register, with the removed repository's name and recorded scope. Live repository links are detached.`,
        '',
        'The forge repository and client records are untouched. This cannot be undone. Counts reflect the current preview.',
      ].join('\n'),
      confirmLabel: purgeHistory ? 'Delete repository and history' : 'Remove repository',
      tone: 'danger',
      requireText: target.repoSlug,
      requiredAcknowledgement: purgeHistory ? 'I understand that all inactive deployment history for this repository will be permanently deleted.' : undefined,
    })
    if (!confirmed || provider.value !== target.provider || slug.value !== target.slug || repoSlug.value !== target.repoSlug) return
    await api.removeRepo(target.provider, target.slug, target.repoSlug, { purgeDeploymentHistory: purgeHistory })
    await router.push(`/orgs/${target.provider}/${target.slug}/repos`)
  } catch (error) {
    removeError.value = error instanceof Error ? error.message : 'Failed to remove repository'
  } finally {
    removing.value = false
  }
}
</script>
