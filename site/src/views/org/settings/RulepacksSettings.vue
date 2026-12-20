<template>
  <div class="space-y-6">
    <div class="border-b border-surface-border pb-2">
      <h2 class="text-base font-semibold text-white">
        Rulepacks &amp; engine routing
      </h2>
      <p class="mt-1 text-sm text-gray-500">
        Manage active Fouine stack bindings, trust policies, sandboxed verification runs, and historical category backfill for this organization.
      </p>
    </div>

    <div
      v-if="statusMessage"
      role="status"
      aria-live="polite"
      class="rounded-lg border px-3 py-2 text-xs"
      :class="statusError ? 'border-danger/50 bg-danger/10 text-danger' : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'"
    >
      {{ statusMessage }}
    </div>

    <section
      aria-labelledby="stacks-heading"
      class="space-y-2"
    >
      <div class="flex items-center justify-between">
        <h3
          id="stacks-heading"
          class="text-sm font-medium text-gray-100"
        >
          Active stack bindings
        </h3>
        <button
          type="button"
          class="rounded-md border border-surface-border px-2.5 py-1 text-xs text-gray-300 hover:border-accent/50 hover:text-white"
          :disabled="loading"
          @click="load"
        >
          Refresh
        </button>
      </div>

      <p
        v-if="loading"
        class="text-sm text-gray-500"
      >
        Loading rulepack state…
      </p>
      <p
        v-else-if="stacks.length === 0"
        class="text-sm text-gray-500"
      >
        No tenant stack bindings configured yet. Workers use the default instance rulepack.
      </p>
      <div
        v-else
        class="overflow-x-auto rounded-lg border border-surface-border"
      >
        <table class="min-w-full divide-y divide-surface-border-subtle text-sm">
          <caption class="sr-only">
            Active rulepack stack bindings
          </caption>
          <thead class="bg-surface-overlay/60 text-left text-xs uppercase tracking-wide text-gray-500">
            <tr>
              <th
                scope="col"
                class="px-3 py-2"
              >
                Stack
              </th>
              <th
                scope="col"
                class="px-3 py-2"
              >
                Revision
              </th>
              <th
                scope="col"
                class="px-3 py-2"
              >
                Active digest
              </th>
              <th
                scope="col"
                class="px-3 py-2"
              >
                Rules
              </th>
              <th
                scope="col"
                class="px-3 py-2"
              >
                Actions
              </th>
            </tr>
          </thead>
          <tbody class="divide-y divide-surface-border-subtle">
            <tr
              v-for="stack in stacks"
              :key="stack.StackID"
            >
              <td class="px-3 py-2 font-mono text-xs text-gray-200">
                {{ stack.StackID }}
                <span
                  v-if="stack.CanaryOnly"
                  class="ml-1 rounded-full bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-300"
                >canary</span>
              </td>
              <td class="px-3 py-2 text-xs text-gray-400">
                v{{ stack.Revision }}
              </td>
              <td class="px-3 py-2 font-mono text-xs text-gray-300">
                {{ stack.ActiveDigest.slice(0, 12) }}
              </td>
              <td class="px-3 py-2 text-xs text-gray-400">
                {{ (stack.RuleIDs || []).length }}
              </td>
              <td class="px-3 py-2 text-xs">
                <button
                  v-if="isOrgAdmin && stack.PriorDigest"
                  type="button"
                  class="rounded-md border border-surface-border px-2 py-1 text-gray-200 hover:border-amber-400/60 hover:text-amber-200 disabled:opacity-50"
                  :disabled="busy"
                  :aria-label="`Rollback stack ${stack.StackID}`"
                  @click="rollback(stack.StackID)"
                >
                  Rollback
                </button>
                <span
                  v-else
                  class="text-gray-600"
                >—</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section
      aria-labelledby="engines-heading"
      class="space-y-2"
    >
      <h3
        id="engines-heading"
        class="text-sm font-medium text-gray-100"
      >
        Registered engines
      </h3>
      <p
        v-if="engines.length === 0"
        class="text-sm text-gray-500"
      >
        No engines registered yet.
      </p>
      <ul
        v-else
        class="divide-y divide-surface-border-subtle rounded-lg border border-surface-border"
      >
        <li
          v-for="eng in engines"
          :key="eng.Digest"
          class="flex items-center justify-between px-3 py-2 text-xs"
        >
          <span class="font-mono text-gray-200">{{ eng.Version || 'engine' }} · {{ eng.Digest.slice(0, 12) }}</span>
          <span
            class="rounded-full px-2 py-0.5"
            :class="eng.Revoked ? 'bg-danger/15 text-danger' : 'bg-emerald-500/15 text-emerald-300'"
          >
            {{ eng.Revoked ? 'Revoked' : 'Trusted' }}
          </span>
        </li>
      </ul>
    </section>

    <section
      aria-labelledby="releases-heading"
      class="space-y-2"
    >
      <h3
        id="releases-heading"
        class="text-sm font-medium text-gray-100"
      >
        Quarantined &amp; published releases
      </h3>
      <p
        v-if="releases.length === 0"
        class="text-sm text-gray-500"
      >
        No tenant rulepack releases uploaded.
      </p>
      <div
        v-else
        class="overflow-x-auto rounded-lg border border-surface-border"
      >
        <table class="min-w-full divide-y divide-surface-border-subtle text-sm">
          <caption class="sr-only">
            Tenant rulepack releases
          </caption>
          <thead class="bg-surface-overlay/60 text-left text-xs uppercase tracking-wide text-gray-500">
            <tr>
              <th
                scope="col"
                class="px-3 py-2"
              >
                Pack
              </th>
              <th
                scope="col"
                class="px-3 py-2"
              >
                Version
              </th>
              <th
                scope="col"
                class="px-3 py-2"
              >
                Manifest
              </th>
              <th
                scope="col"
                class="px-3 py-2"
              >
                Tests
              </th>
              <th
                scope="col"
                class="px-3 py-2"
              >
                Verify
              </th>
            </tr>
          </thead>
          <tbody class="divide-y divide-surface-border-subtle">
            <tr
              v-for="rel in releases"
              :key="`${rel.Key.Namespace}/${rel.Key.Name}@${rel.Key.Version}`"
            >
              <td class="px-3 py-2 font-mono text-xs text-gray-200">
                {{ rel.Key.Namespace }}/{{ rel.Key.Name }}
              </td>
              <td class="px-3 py-2 text-xs text-gray-400">
                {{ rel.Key.Version }}
              </td>
              <td class="px-3 py-2 font-mono text-xs text-gray-300">
                {{ rel.ManifestDigest.slice(0, 12) }}
              </td>
              <td class="px-3 py-2 text-xs text-gray-400">
                {{ rel.TestsDigest ? 'Attached' : 'Missing' }}
              </td>
              <td class="px-3 py-2 text-xs">
                <button
                  v-if="isOrgAdmin && rel.TestsDigest && trustedEngineDigest"
                  type="button"
                  class="rounded-md border border-accent/50 px-2 py-1 text-accent hover:bg-accent/10 disabled:opacity-50"
                  :disabled="busy"
                  :aria-label="`Verify release ${rel.Key.Namespace}/${rel.Key.Name} ${rel.Key.Version}`"
                  @click="verifyRelease(rel)"
                >
                  Run verification
                </button>
                <span
                  v-else
                  class="text-gray-600"
                >—</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section
      aria-labelledby="trust-heading"
      class="space-y-2"
    >
      <h3
        id="trust-heading"
        class="text-sm font-medium text-gray-100"
      >
        Trust policy
      </h3>
      <p class="text-xs text-gray-400">
        {{ trustConfigured ? 'Active trust policy enforces signed manifests, allowed registries, and namespace ownership.' : 'No tenant trust policy configured yet.' }}
      </p>
      <p
        v-if="trustRegistries.length"
        class="text-xs text-gray-300"
      >
        Allowed registries: <span class="font-mono">{{ trustRegistries.join(', ') }}</span>
      </p>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'

import { api, type RulepackEngineInfo, type RulepackReleaseItem, type RulepackStackBinding } from '@/api/client'
import { useOrgRole } from '@/composables/useOrgRole'

const route = useRoute()
const provider = route.params.provider as string
const slug = route.params.slug as string
const { isOrgAdmin } = useOrgRole()

const loading = ref(true)
const busy = ref(false)
const statusMessage = ref('')
const statusError = ref(false)
const stacks = ref<RulepackStackBinding[]>([])
const engines = ref<RulepackEngineInfo[]>([])
const releases = ref<RulepackReleaseItem[]>([])
const trustConfigured = ref(false)
const trustRegistries = ref<string[]>([])

const trustedEngineDigest = computed(() => engines.value.find(e => !e.Revoked)?.Digest ?? '')

async function load() {
  loading.value = true
  statusError.value = false
  try {
    const [stackRes, relRes, trustRes] = await Promise.all([
      api.listRulepackStacks(provider, slug),
      api.listRulepackReleases(provider, slug),
      api.getRulepackTrustPolicy(provider, slug),
    ])
    stacks.value = stackRes.data?.stacks ?? []
    engines.value = stackRes.data?.engines ?? []
    releases.value = relRes.data?.releases ?? []
    trustConfigured.value = Boolean(trustRes.data?.configured)
    trustRegistries.value = trustRes.data?.policy?.allowed_registries ?? []
  } catch (err) {
    statusError.value = true
    statusMessage.value = err instanceof Error ? err.message : 'Failed to load rulepacks'
  } finally {
    loading.value = false
  }
}

async function rollback(stackID: string) {
  busy.value = true
  statusError.value = false
  try {
    await api.rollbackRulepackStack(provider, slug, stackID)
    statusMessage.value = `Rolled back stack ${stackID}`
    await load()
  } catch (err) {
    statusError.value = true
    statusMessage.value = err instanceof Error ? err.message : `Rollback failed for ${stackID}`
  } finally {
    busy.value = false
  }
}

async function verifyRelease(rel: RulepackReleaseItem) {
  if (!trustedEngineDigest.value) return
  busy.value = true
  statusError.value = false
  try {
    const res = await api.runRulepackVerification(provider, slug, {
      manifest_digest: rel.ManifestDigest,
      engine_digest: trustedEngineDigest.value,
      policy_revision: 1,
    })
    statusMessage.value = `Verification ${res.data?.verification?.Status ?? 'completed'} for ${rel.Key.Namespace}/${rel.Key.Name}`
  } catch (err) {
    statusError.value = true
    statusMessage.value = err instanceof Error ? err.message : 'Verification failed'
  } finally {
    busy.value = false
  }
}

onMounted(() => {
  void load()
})
</script>
