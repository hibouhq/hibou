<template>
  <div class="space-y-8">
    <section>
      <div class="flex items-center justify-between border-b border-surface-border pb-2">
        <h2 class="text-base font-semibold text-white">
          Dependency remediation &amp; pull requests
        </h2>
        <span
          v-if="!canConfigure"
          class="text-xs text-gray-500"
        >Read-only — org admins can change this</span>
      </div>
      <p class="mt-3 text-sm text-gray-400">
        Organization-wide policy for automated remediation branch creation and release-line maintenance targets.
      </p>

      <div
        v-if="loading"
        class="mt-4 text-sm text-gray-500"
      >
        Loading remediation settings…
      </div>
      <p
        v-else-if="loadError"
        role="alert"
        class="mt-4 rounded border border-danger/40 bg-danger/5 px-4 py-3 text-sm text-danger"
      >
        {{ loadError }}
      </p>
      <template v-else-if="configuration">
        <div class="mt-5 rounded-lg border border-surface-border bg-surface-overlay/40 p-4">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 class="text-sm font-medium text-gray-200">
                Branch &amp; pull request consent
              </h3>
              <p class="mt-1 text-xs text-gray-500">
                {{ configuration.branch_pr_consent
                  ? 'Enabled for this organization. Authorized maintainers can open remediation branches and pull requests.'
                  : 'Disabled. Patches can be generated and downloaded, but no branches or pull requests will be created.' }}
              </p>
            </div>
            <span
              class="rounded-full px-2.5 py-0.5 text-xs font-medium"
              :class="configuration.branch_pr_consent ? 'bg-emerald-500/15 text-emerald-300' : 'bg-surface-overlay text-gray-400'"
            >
              {{ configuration.branch_pr_consent ? 'Enabled' : 'Disabled' }}
            </span>
          </div>
          <RemediationConsentCard
            v-if="canConfigure && !configuration.branch_pr_consent"
            class="mt-4 border-t border-surface-border pt-4"
            label="I authorize managed Hibou remediation branch and pull-request creation for this organization, subject to caller permissions and operator limits."
            button-label="Enable organization branch/PR consent"
            :disabled="saving"
            @submit="enableConsent"
          />
          <button
            v-else-if="canConfigure && configuration.branch_pr_consent"
            type="button"
            class="mt-3 rounded border border-surface-border px-3 py-1.5 text-xs text-gray-400 transition hover:border-danger/50 hover:text-danger disabled:opacity-40"
            :disabled="saving"
            @click="revokeConsent"
          >
            Revoke branch/PR consent
          </button>
          <p
            v-if="consentError"
            role="alert"
            class="mt-3 text-xs text-danger"
          >
            {{ consentError }}
          </p>
        </div>

        <div class="mt-6">
          <h3 class="text-sm font-medium text-gray-200">
            Release maintenance branch mappings
          </h3>
          <p class="mt-1 text-xs leading-5 text-gray-500">
            Map release tags to long-lived maintenance branches (supports placeholders <code class="font-mono">{major}</code>, <code class="font-mono">{minor}</code>, <code class="font-mono">{patch}</code>, <code class="font-mono">{tag}</code>).
          </p>

          <div class="mt-4 space-y-2.5">
            <div
              v-for="(mapping, index) in settings.mappings"
              :key="index"
              class="grid gap-2 md:grid-cols-[1fr_1fr_1.5fr_auto]"
            >
              <label class="text-[11px] text-gray-500">
                Mapping ID
                <input
                  v-model="mapping.id"
                  class="field mt-1 w-full"
                  type="text"
                  :disabled="!canConfigure"
                  placeholder="support-line"
                >
              </label>
              <label class="text-[11px] text-gray-500">
                Source tag pattern
                <input
                  v-model="mapping.tag_pattern"
                  class="field mt-1 w-full"
                  type="text"
                  :disabled="!canConfigure"
                  placeholder="v1.2.*"
                >
              </label>
              <label class="text-[11px] text-gray-500">
                Target branch template
                <input
                  v-model="mapping.target_template"
                  class="field mt-1 w-full"
                  type="text"
                  :disabled="!canConfigure"
                  placeholder="support/{major}.{minor}"
                >
              </label>
              <button
                v-if="canConfigure"
                type="button"
                class="action self-end"
                :aria-label="`Remove mapping ${mapping.id || index + 1}`"
                @click="settings.mappings.splice(index, 1)"
              >
                Remove
              </button>
            </div>
          </div>

          <div
            v-if="canConfigure"
            class="mt-4 flex flex-wrap items-center gap-3"
          >
            <button
              type="button"
              class="action"
              @click="addMapping"
            >
              + Add mapping
            </button>
          </div>

          <label class="mt-4 flex items-start gap-2.5 text-xs leading-5 text-gray-300">
            <input
              v-model="settings.allow_creation"
              type="checkbox"
              class="mt-1 accent-accent"
              :disabled="!canConfigure"
            >
            <span>Permit explicit admin creation of missing maintenance branches at the exact release commit (also constrained by organization consent and operator branch allowlist).</span>
          </label>

          <p
            v-if="configuration.creation_reason"
            class="mt-3 text-xs text-gray-500"
          >
            {{ configuration.creation_reason }}
          </p>
          <p
            v-if="saveError"
            role="alert"
            class="mt-3 text-xs text-danger"
          >
            {{ saveError }}
          </p>

          <div
            v-if="canConfigure"
            class="mt-5"
          >
            <button
              type="button"
              class="rounded border border-accent/40 bg-accent/10 px-4 py-2 text-xs font-semibold text-accent transition hover:bg-accent/20 disabled:cursor-not-allowed disabled:opacity-40"
              :disabled="saving"
              @click="saveMappings"
            >
              {{ saving ? 'Saving…' : 'Save remediation settings' }}
            </button>
          </div>
        </div>
      </template>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { maintenanceApi, orgRemediationPath, remediationApi } from '@/api/remediation'
import type { MaintenanceSettings, MaintenanceSettingsResponse } from '@/api/remediation'
import RemediationConsentCard from '@/components/RemediationConsentCard.vue'
import { useToast } from '@/composables/useToast'

const route = useRoute()
const { pushToast } = useToast()

const orgBase = computed(() => orgRemediationPath(String(route.params.provider), String(route.params.slug)))

const loading = ref(true)
const saving = ref(false)
const loadError = ref('')
const consentError = ref('')
const saveError = ref('')
const configuration = ref<MaintenanceSettingsResponse>()
const settings = ref<MaintenanceSettings>({ allow_creation: false, mappings: [] })
const canConfigure = computed(() => Boolean(configuration.value?.can_configure))
let loadSeq = 0

async function load() {
  const seq = ++loadSeq
  const base = orgBase.value
  loading.value = true
  loadError.value = ''
  consentError.value = ''
  saveError.value = ''
  try {
    const res = await maintenanceApi.settings(base)
    if (seq !== loadSeq || orgBase.value !== base) return
    configuration.value = res
    settings.value = structuredClone(res.settings)
  } catch (e) {
    if (seq !== loadSeq || orgBase.value !== base) return
    loadError.value = e instanceof Error ? e.message : 'Failed to load remediation settings.'
  } finally {
    if (seq === loadSeq) loading.value = false
  }
}

function addMapping() {
  settings.value.mappings.push({
    id: `line-${Date.now()}-${settings.value.mappings.length + 1}`,
    tag_pattern: '',
    target_template: '',
  })
}

async function enableConsent() {
  const base = orgBase.value
  saving.value = true
  consentError.value = ''
  try {
    await remediationApi.consent(base, true)
    const res = await maintenanceApi.settings(base)
    if (orgBase.value !== base) return
    configuration.value = res
    pushToast({ title: 'Organization branch & PR consent enabled', tone: 'success' })
  } catch (e) {
    if (orgBase.value !== base) return
    consentError.value = e instanceof Error ? e.message : 'Failed to enable consent.'
  } finally {
    saving.value = false
  }
}

async function revokeConsent() {
  const base = orgBase.value
  saving.value = true
  consentError.value = ''
  try {
    await remediationApi.consent(base, false)
    const res = await maintenanceApi.settings(base)
    if (orgBase.value !== base) return
    configuration.value = res
    pushToast({ title: 'Organization branch & PR consent revoked', tone: 'info' })
  } catch (e) {
    if (orgBase.value !== base) return
    consentError.value = e instanceof Error ? e.message : 'Failed to revoke consent.'
  } finally {
    saving.value = false
  }
}

async function saveMappings() {
  const base = orgBase.value
  saving.value = true
  saveError.value = ''
  try {
    const ids = new Set<string>()
    const trimmedMappings = settings.value.mappings.map((mapping) => ({
      id: mapping.id.trim(),
      tag_pattern: mapping.tag_pattern.trim(),
      target_template: mapping.target_template.trim(),
    }))
    for (const mapping of trimmedMappings) {
      if (!mapping.id) throw new Error('Every mapping requires a non-empty identifier.')
      if (ids.has(mapping.id)) throw new Error(`Duplicate mapping identifier "${mapping.id}".`)
      ids.add(mapping.id)
    }
    const res = await maintenanceApi.save(base, {
      allow_creation: settings.value.allow_creation,
      mappings: trimmedMappings,
    })
    if (orgBase.value !== base) return
    configuration.value = res
    settings.value = structuredClone(res.settings)
    pushToast({ title: 'Remediation mappings saved', tone: 'success' })
  } catch (e) {
    if (orgBase.value !== base) return
    saveError.value = e instanceof Error ? e.message : 'Failed to save remediation settings.'
  } finally {
    saving.value = false
  }
}

watch(orgBase, () => {
  void load()
})

onMounted(() => {
  void load()
})
</script>

<style scoped>
.action { @apply rounded border border-surface-border px-3 py-2 text-xs text-gray-300 transition hover:border-accent/50 hover:text-accent disabled:cursor-not-allowed disabled:opacity-40; }
.field { @apply rounded border border-surface-border bg-surface-overlay px-2.5 py-2 text-xs text-gray-200 outline-none focus:border-accent disabled:opacity-60; }
</style>
