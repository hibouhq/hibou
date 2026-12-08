<template>
  <!-- Everything fits one screen; the modal hides its Details tab for this kind. -->
  <div
    v-if="section !== 'details'"
    class="space-y-5"
  >
    <!-- A leaked credential is an incident, not a defect: the first thing on
         screen is what to do about it, in order. -->
    <FindingSection
      v-if="resolved"
      title="Revoked"
      boxed
      class="!border-ok/30 !bg-ok/5"
    >
      <p class="text-sm text-gray-200">
        A revocation was attested for this credential, so it no longer counts against the gate.
      </p>
      <p class="mt-1 text-xs text-gray-500">
        If the credential was never actually rotated, reopen this finding — the history keeps who attested it and when.
      </p>
    </FindingSection>

    <FindingSection
      v-else
      title="Act on this"
      boxed
      class="!border-amber-500/30 !bg-amber-500/5"
    >
      <ol class="space-y-1.5 text-sm text-gray-200">
        <li
          v-for="(step, index) in steps"
          :key="step"
          class="flex gap-2"
        >
          <span class="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-amber-500/15 text-[11px] font-semibold text-amber-300">{{ index + 1 }}</span>
          <span>{{ step }}</span>
        </li>
      </ol>
      <p class="mt-2 text-xs text-amber-200/80">
        Removing the line does not fix it — the credential stays valid in the git history until it is revoked.
      </p>
    </FindingSection>

    <FindingSection
      title="The leak"
      boxed
    >
      <div class="flex flex-wrap items-center gap-2">
        <span class="font-mono text-sm text-white">{{ finding.secret_type || 'unclassified credential' }}</span>
        <span
          v-if="finding.verified === true"
          class="rounded-full border border-danger/40 bg-danger/10 px-2 py-0.5 text-[11px] text-danger"
          title="The scanner authenticated with this credential — it is live"
        >verified live</span>
        <span
          v-else-if="finding.verified === false"
          class="rounded-full border border-surface-border bg-surface-overlay px-2 py-0.5 text-[11px] text-gray-400"
          title="The scanner could not confirm the credential is still valid; it may still be"
        >unverified</span>
      </div>
      <FindingFacts
        class="mt-2"
        :facts="leakFacts"
      />
      <!-- Deliberately no inline source preview: rendering the surrounding
           lines would put the secret itself back on screen (and in caches) for
           everyone who can read this finding. -->
      <p class="mt-2 text-[11px] text-gray-600">
        The matching line is not shown here — displaying it would leak the credential again.
      </p>
    </FindingSection>

    <FindingSection
      v-if="hasRepoContext"
      title="Live credential actions"
      boxed
    >
      <div class="flex flex-wrap items-center gap-2">
        <button
          type="button"
          class="rounded-md border border-surface-border bg-surface-overlay px-3 py-1.5 text-xs font-medium text-gray-200 transition hover:border-accent/60 hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
          :disabled="lifecycle.busy !== null"
          @click="handleValidate"
        >
          {{ lifecycle.busy === 'validate' ? 'Validating…' : 'Validate live' }}
        </button>
        <button
          type="button"
          class="rounded-md border border-surface-border bg-surface-overlay px-3 py-1.5 text-xs font-medium text-gray-200 transition hover:border-accent/60 hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
          :disabled="lifecycle.busy !== null"
          @click="handleBlastRadius"
        >
          {{ lifecycle.busy === 'blast_radius' ? 'Inspecting…' : 'Inspect blast radius' }}
        </button>
        <button
          v-if="!resolved"
          type="button"
          class="rounded-md border border-danger/40 bg-danger/10 px-3 py-1.5 text-xs font-medium text-red-200 transition hover:border-danger/70 hover:bg-danger/20 disabled:cursor-not-allowed disabled:opacity-50"
          :disabled="lifecycle.busy !== null"
          @click="requestRevokeConfirmation(lifecycle)"
        >
          Revoke at provider
        </button>
        <button
          type="button"
          class="ml-auto text-[11px] text-gray-400 underline decoration-surface-border underline-offset-2 transition hover:text-gray-200"
          @click="lifecycle.showManualSecret = !lifecycle.showManualSecret"
        >
          {{ lifecycle.showManualSecret ? 'Hide manual secret' : 'Supply secret manually' }}
        </button>
      </div>

      <p class="mt-2 text-[11px] text-gray-500">
        Hibou ephemerally re-extracts the credential from the repository mirror only if needed and never stores raw credential bytes.
      </p>

      <div
        v-if="lifecycle.showManualSecret"
        class="mt-3 rounded-lg border border-surface-border-subtle bg-surface-overlay p-3"
      >
        <label class="block">
          <span class="text-[11px] uppercase tracking-wide text-gray-500">Credential value (optional override)</span>
          <input
            v-model="lifecycle.manualSecret"
            type="password"
            autocomplete="off"
            spellcheck="false"
            placeholder="Leave blank to extract ephemerally from the bare mirror"
            class="mt-1 w-full rounded-md border border-surface-border bg-surface-raised px-3 py-1.5 font-mono text-xs text-gray-100 placeholder:text-gray-600 focus:border-accent/60 focus:outline-none"
          >
        </label>
        <p class="mt-1 text-[11px] text-gray-500">
          Cleared from browser memory immediately after the request completes.
        </p>
      </div>

      <div
        v-if="lifecycle.confirmingRevoke"
        class="mt-3 rounded-lg border border-danger/50 bg-danger/10 p-3 text-xs text-red-100"
      >
        <p class="font-medium">
          Confirm immediate revocation at the credential issuer
        </p>
        <p class="mt-1 text-red-200/80">
          This calls Kingfisher&apos;s provider revocation endpoint directly. Dependent services using this credential will stop authenticating immediately.
        </p>
        <div class="mt-2.5 flex items-center gap-2">
          <button
            type="button"
            class="rounded-md bg-danger px-3 py-1 text-xs font-medium text-white transition hover:bg-danger/90 disabled:cursor-not-allowed disabled:opacity-50"
            :disabled="lifecycle.busy !== null"
            @click="handleConfirmRevoke"
          >
            {{ lifecycle.busy === 'revoke' ? 'Revoking…' : 'Confirm revocation' }}
          </button>
          <button
            type="button"
            class="rounded-md border border-surface-border px-2.5 py-1 text-xs text-gray-300 transition hover:text-white"
            :disabled="lifecycle.busy !== null"
            @click="cancelRevokeConfirmation(lifecycle)"
          >
            Cancel
          </button>
        </div>
      </div>

      <p
        v-if="lifecycle.actionError"
        class="mt-3 rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-red-200"
      >
        {{ lifecycle.actionError }}
      </p>

      <div
        v-if="lifecycle.validationResult"
        class="mt-3 rounded-lg border border-surface-border-subtle bg-surface-overlay p-3 text-xs"
      >
        <div class="flex flex-wrap items-center gap-2">
          <span
            class="rounded-full border px-2 py-0.5 text-[11px] font-medium"
            :class="lifecycle.validationResult.valid ? 'border-danger/50 bg-danger/15 text-red-200' : 'border-ok/40 bg-ok/10 text-ok'"
          >
            {{ lifecycle.validationResult.valid ? 'Active' : 'Inactive' }}
          </span>
          <span
            v-if="lifecycle.validationResult.outcome"
            class="font-mono text-gray-300"
          >{{ lifecycle.validationResult.outcome }}</span>
          <span
            v-if="lifecycle.validationResult.status"
            class="text-gray-400"
          >{{ lifecycle.validationResult.status }}</span>
        </div>
        <p
          v-if="lifecycle.validationResult.response"
          class="mt-1.5 whitespace-pre-wrap text-gray-400"
        >
          {{ lifecycle.validationResult.response }}
        </p>
      </div>

      <div
        v-if="lifecycle.blastRadiusResult"
        class="mt-3 rounded-lg border border-surface-border-subtle bg-surface-overlay p-3 text-xs"
      >
        <div class="flex flex-wrap items-center gap-2">
          <span
            v-if="lifecycle.blastRadiusResult.provider"
            class="font-medium text-white"
          >{{ lifecycle.blastRadiusResult.provider }}</span>
          <span
            v-if="lifecycle.blastRadiusResult.identity"
            class="font-mono text-gray-300"
          >{{ lifecycle.blastRadiusResult.identity }}</span>
          <span
            v-if="lifecycle.blastRadiusResult.risk"
            class="rounded-full border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-200"
          >risk: {{ lifecycle.blastRadiusResult.risk }}</span>
        </div>
        <div
          v-if="lifecycle.blastRadiusResult.permissions?.length"
          class="mt-2 flex flex-wrap gap-1.5"
        >
          <span
            v-for="perm in lifecycle.blastRadiusResult.permissions"
            :key="perm"
            class="rounded-full border border-surface-border bg-surface-raised px-2 py-0.5 font-mono text-[11px] text-gray-300"
          >{{ perm }}</span>
        </div>
      </div>

      <div
        v-if="lifecycle.revocationResult"
        class="mt-3 rounded-lg border border-ok/30 bg-ok/10 p-3 text-xs text-gray-200"
      >
        <div class="flex flex-wrap items-center gap-2">
          <span class="font-medium text-white">
            {{ lifecycle.revocationResult.revoked ? 'Revoked' : 'Revocation response' }}
          </span>
          <span
            v-if="lifecycle.revocationResult.status"
            class="rounded-full bg-surface-overlay px-2 py-0.5 text-[11px] text-gray-300"
          >{{ lifecycle.revocationResult.status }}</span>
        </div>
        <p
          v-if="lifecycle.revocationResult.message"
          class="mt-1 text-gray-300"
        >
          {{ lifecycle.revocationResult.message }}
        </p>
      </div>
    </FindingSection>

    <FindingSection
      v-if="finding.description && finding.description !== finding.title"
      title="Scanner notes"
    >
      <p class="whitespace-pre-wrap text-sm text-gray-300">
        {{ finding.description }}
      </p>
    </FindingSection>
  </div>
</template>

<script setup lang="ts">
import { computed, reactive } from 'vue'

import { api, type FindingDetail } from '@/api/client'
import type { Fact } from '@/components/finding/facts'
import FindingFacts from '@/components/finding/FindingFacts.vue'
import FindingSection from '@/components/finding/FindingSection.vue'
import { forgeBlobAtCommitUrl, forgeCommitUrl } from '@/lib/forgeLinks'
import {
  cancelRevokeConfirmation,
  createSecretLifecycleState,
  requestRevokeConfirmation,
  runBlastRadiusSecret,
  runConfirmRevokeSecret,
  runValidateSecret,
} from '@/lib/secretLifecycle'

const props = defineProps<{
  detail: FindingDetail
  /** Which half the modal is rendering: the overview or the reference tab. */
  section?: 'overview' | 'details'
  provider?: string
  slug?: string
  repoSlug?: string
  repoHtmlUrl?: string
  forgeProvider?: string
}>()

const steps = [
  'Revoke the credential at its issuer.',
  'Rotate it and update whatever consumes it.',
  'Attest the revocation here — a secret never resolves by disappearing from a scan.',
]

const finding = computed(() => props.detail.finding)
const resolved = computed(() => finding.value.status === 'resolved')
const commitSha = computed(() => finding.value.commit_sha || props.detail.occurrences[0]?.commit_sha || '')
const hasRepoContext = computed(() => Boolean(props.provider && props.slug && props.repoSlug))
const lifecycle = reactive(createSecretLifecycleState())

function repoParams() {
  return {
    provider: props.provider ?? '',
    slug: props.slug ?? '',
    repoSlug: props.repoSlug ?? '',
    vulnId: finding.value.id,
  }
}

function handleValidate() {
  if (!hasRepoContext.value) return
  void runValidateSecret(lifecycle, api, repoParams())
}

function handleBlastRadius() {
  if (!hasRepoContext.value) return
  void runBlastRadiusSecret(lifecycle, api, repoParams())
}

function handleConfirmRevoke() {
  if (!hasRepoContext.value) return
  void runConfirmRevokeSecret(lifecycle, api, repoParams())
}

const leakFacts = computed<Fact[]>(() => [
  // File and commit link straight into the forge when its URL is known.
  { label: 'File', value: location.value, mono: true, wide: true, href: blobUrl.value || undefined },
  { label: 'Commit', value: commitSha.value ? commitSha.value.slice(0, 12) : '', mono: true, href: commitUrl.value || undefined },
  { label: 'Author', value: finding.value.author_email, hint: 'Who committed the leak — ask them which system the credential belongs to' },
  { label: 'Scanner', value: finding.value.scanner_name },
])

const commitUrl = computed(() => forgeCommitUrl(props.repoHtmlUrl, props.forgeProvider ?? 'github', commitSha.value))

const location = computed(() => {
  const path = finding.value.file_path
  if (!path) return ''
  return finding.value.start_line ? `${path}:${finding.value.start_line}` : path
})

const blobUrl = computed(() =>
  finding.value.file_path && commitSha.value
    ? forgeBlobAtCommitUrl(props.repoHtmlUrl, props.forgeProvider ?? 'github', commitSha.value, finding.value.file_path, { startLine: finding.value.start_line })
    : '',
)
</script>
