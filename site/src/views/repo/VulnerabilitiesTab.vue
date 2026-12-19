<template>
  <div class="space-y-5">
    <button
      v-if="openMalwareCount > 0 && advancedQuery !== OPEN_RISK_MALWARE_QUERY"
      type="button"
      class="flex w-full items-center gap-2.5 rounded-xl border border-malware/60 bg-malware/10 px-4 py-3 text-left transition hover:border-malware"
      @click="applyMalwareFilter"
    >
      <MalwareIcon />
      <span class="text-sm font-semibold text-violet-100">
        {{ openMalwareCount }} malware {{ openMalwareCount === 1 ? 'finding' : 'findings' }} — review immediately
      </span>
      <span class="ml-auto text-xs text-violet-200/80">Show only malware →</span>
    </button>

    <FilterBar
      v-model="activeFilters"
      v-model:search-query="searchQuery"
      v-model:advanced-query="advancedQuery"
      v-model:sort-value="currentSort"
      v-model:sort-direction="currentSortDirection"
      :filters="filterDefs"
      :sort-options="sortOptions"
      :sort-direction-options="sortDirectionOptions"
      :total-count="baselineTotal ?? pagination.total"
      :filtered-count="baselineTotal !== undefined && hasActiveFilters ? pagination.total : undefined"
      :counts="facetCounts"
      placeholder="Filter vulnerabilities..."
    >
      <template #trailing>
        <SearchPresetMenu
          surface="findings"
          :filters="filterDefs"
          :builtins="BUILTIN_FINDINGS_PRESETS"
          :query="currentBarQuery"
          @apply="applyPresetQuery"
        />
      </template>
    </FilterBar>
    <CategoryFilterStrip
      v-model="selectedCategories"
      :counts="facetCounts.category"
      :hidden-blocker-count="hiddenBlockerCount"
      :filtered-total="pagination.total"
      :has-any-filter="hasActiveFilters"
      @clear-filters="clearAllFilters"
    />
    <p
      v-if="baselineTotal === undefined && hasActiveFilters"
      class="text-xs text-gray-400"
    >
      {{ pagination.total }} matching findings
    </p>

    <div class="flex items-center gap-3">
      <button
        type="button"
        class="inline-flex items-center gap-2 rounded-md border border-surface-border px-3 py-1.5 text-xs font-medium text-gray-300 transition hover:border-accent/50 hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
        :disabled="secretScanRunning"
        title="Queue a full secret scan of this branch; a worker picks it up"
        @click="runSecretScan"
      >
        <KeyRound class="h-3.5 w-3.5" />
        {{ secretScanRunning ? 'Queueing...' : lastSecretScanJob?.status === 'failed' ? 'Retry secret scan' : 'Scan secrets' }}
      </button>
      <RouterLink
        v-if="remediationAvailable && !route.query.snapshot"
        :to="{ name: 'repo-remediation', params: { provider, slug, repoSlug }, query: activeBranch ? { branch: activeBranch } : undefined }"
        class="inline-flex items-center gap-1.5 rounded-md border border-accent/40 bg-accent/10 px-3 py-1.5 text-xs font-medium text-accent transition hover:bg-accent/20"
        title="Prepare a batched dependency remediation patch for this branch"
      >
        <Wrench class="h-3.5 w-3.5" />
        Remediate
      </RouterLink>
      <span
        v-if="secretScanMessage"
        class="text-xs text-emerald-300"
      >{{ secretScanMessage }}</span>
      <span
        v-if="secretScanError"
        class="text-xs text-danger"
      >{{ secretScanError }}</span>
      <span
        v-if="secretScanStatusLine"
        class="text-xs"
        :class="lastSecretScanJob?.status === 'failed' ? 'text-danger' : 'text-gray-500'"
      >{{ secretScanStatusLine }}</span>
    </div>

    <TriageDialog
      v-if="dialog"
      :kind="dialog.kind"
      :count="dialog.fingerprints.length"
      :statement="dialog.statement"
      :statement-unknown="dialog.statementUnknown"
      :exploited="dialog.exploited"
      :live-credential="dialog.liveCredential"
      :error="dialogError"
      :submitting="dialogSubmitting"
      @cancel="closeTriageDialog"
      @confirm="confirmTriageDialog"
    />

    <SecretRevocationDialog
      v-if="revocationTarget"
      :provider="provider"
      :slug="slug"
      :repo-slug="repoSlug"
      :finding="revocationTarget"
      @cancel="revocationTarget = null"
      @done="onRevocationDone"
    />

    <FindingDetailModal
      v-if="drawerFingerprint"
      :provider="provider"
      :slug="slug"
      :repo-slug="repoSlug"
      :fingerprint="drawerFingerprint"
      @close="closeDrawer"
      @cwes-updated="applyCWEsToRows"
      @accept="(kind, finding, exploited) => { closeDrawer(); openTriageDialog(kind, [finding.fingerprint], finding, exploited) }"
      @reopen="(fingerprint) => { closeDrawer(); void reopenFindings([fingerprint]) }"
      @revoke="(finding) => { closeDrawer(); markSecretRevoked(finding) }"
      @disputed="applyDisputeToRows"
      @navigate="navigateDrawer"
    />

    <div
      v-if="selected.size > 0"
      class="flex flex-wrap items-center gap-3 rounded-xl border border-accent/40 bg-accent/10 px-4 py-2.5"
    >
      <span class="text-sm font-medium text-white">
        {{ selected.size }} selected
      </span>
      <button
        v-if="!matchingTruncated && matchingTotal === 0"
        type="button"
        class="rounded-md border border-surface-border bg-surface-overlay px-2.5 py-1 text-xs text-gray-200 transition hover:border-accent/50 hover:text-white disabled:opacity-50"
        :disabled="selectingAll"
        title="Select every finding matching the current filter, not just this page"
        @click="selectAllMatchingFilter"
      >
        {{ selectingAll ? 'Selecting…' : `Select all matching filter (${pagination.total})` }}
      </button>
      <span
        v-if="matchingTruncated"
        class="rounded border border-warning/40 bg-warning/10 px-2 py-0.5 text-[11px] text-warning"
      >first {{ selected.size }} of {{ matchingTotal }} — apply, then repeat for the rest</span>
      <div class="relative flex">
        <button
          type="button"
          class="rounded-l-md border border-surface-border bg-surface-overlay px-2.5 py-1 text-xs text-gray-200 transition hover:border-accent/50 hover:text-white"
          title="Real, but deliberately not fixing now. Requires a reason; suppressed from the gate."
          @click="openTriageDialog('risk_accepted', [...selected])"
        >
          Accept
        </button>
        <button
          type="button"
          class="rounded-r-md border border-l-0 border-surface-border bg-surface-overlay px-1.5 py-1 text-xs text-gray-200 transition hover:border-accent/50 hover:text-white"
          aria-label="More accept options"
          @click="bulkMenuOpen = !bulkMenuOpen"
        >
          ▾
        </button>
        <!-- Alternatives only — the main button already means "accept risk". -->
        <div
          v-if="bulkMenuOpen"
          class="absolute left-0 top-full z-20 mt-1 w-44 overflow-hidden rounded-md border border-surface-border bg-surface-raised shadow-xl"
        >
          <button
            type="button"
            class="block w-full px-3 py-1.5 text-left text-xs text-gray-200 transition hover:bg-surface-overlay"
            title="Not a real issue: excluded from the gate and from risk reporting."
            @click="bulkMenuOpen = false; openTriageDialog('false_positive', [...selected])"
          >
            False positive…
          </button>
        </div>
      </div>
      <button
        type="button"
        class="rounded-md border border-surface-border bg-surface-overlay px-2.5 py-1 text-xs text-gray-200 transition hover:border-accent/50 hover:text-white"
        title="Remove any suppression: these count against the gate again"
        @click="reopenFindings([...selected])"
      >
        Reopen
      </button>
      <button
        type="button"
        class="ml-auto text-xs text-gray-400 underline transition hover:text-white"
        @click="clearSelection"
      >
        Clear selection
      </button>
      <span
        v-if="batchMessage"
        class="text-xs text-emerald-300"
      >{{ batchMessage }}</span>
    </div>

    <div class="overflow-hidden rounded-2xl border border-surface-border-subtle">
      <div
        v-if="loading"
        class="px-4 py-10 text-sm text-gray-500"
      >
        Loading vulnerabilities...
      </div>

      <div
        v-else-if="vulnerabilities.length === 0"
        class="px-4 py-10 text-sm text-gray-500"
      >
        No vulnerabilities for this ref.
      </div>

      <template v-else>
        <div class="overflow-x-auto">
          <table class="min-w-full divide-y divide-surface-border-subtle text-sm">
            <thead class="bg-surface-overlay text-left text-xs uppercase tracking-[0.18em] text-gray-500">
              <tr>
                <th class="w-9 px-3 py-2">
                  <input
                    type="checkbox"
                    class="h-3.5 w-3.5 rounded border-surface-border bg-surface-overlay accent-[--color-accent]"
                    :checked="allShownSelected"
                    :indeterminate="someShownSelected"
                    :title="`Select all ${vulnerabilities.length} findings shown`"
                    :aria-label="`Select all ${vulnerabilities.length} findings shown`"
                    @change="toggleSelectAllShown"
                  >
                </th>
                <th class="px-3 py-2 font-medium">
                  Severity
                </th>
                <th
                  class="px-3 py-2 font-medium"
                  title="The CVSS score this finding uses; ◆ when raters disagree"
                >
                  CVSS
                </th>
                <th
                  class="px-3 py-2 font-medium"
                  title="Probability of exploitation in the next 30 days (FIRST EPSS)"
                >
                  EPSS
                </th>
                <th class="px-3 py-2 font-medium">
                  Type
                </th>
                <th class="px-3 py-2 font-medium">
                  Identifier
                </th>
                <th class="px-3 py-2 font-medium">
                  Description
                </th>
                <th class="px-3 py-2 font-medium">
                  Source
                </th>
                <th class="px-3 py-2 font-medium">
                  Status
                </th>
                <th class="px-3 py-2 font-medium">
                  Detected
                </th>
                <th class="px-3 py-2 font-medium" />
              </tr>
            </thead>
            <tbody class="divide-y divide-surface-border-subtle">
              <tr
                v-for="vulnerability in vulnerabilities"
                :key="vulnerability.id"
                class="cursor-pointer transition hover:bg-white/5"
                :class="[rowClass(vulnerability.type), selected.has(vulnerability.fingerprint) ? 'bg-accent/10' : '']"
                :title="'Open detail'"
                @click="openDrawer(vulnerability.fingerprint)"
              >
                <td class="px-3 py-2.5">
                  <input
                    type="checkbox"
                    class="h-3.5 w-3.5 rounded border-surface-border bg-surface-overlay accent-[--color-accent]"
                    :checked="selected.has(vulnerability.fingerprint)"
                    :aria-label="`Select ${vulnerability.title}`"
                    @click.stop
                    @change="toggleSelected(vulnerability)"
                  >
                </td>
                <td class="px-3 py-2.5">
                  <span class="inline-flex items-center gap-1.5 whitespace-nowrap">
                    <span class="inline-flex h-5 w-5 shrink-0 items-center justify-center">
                      <MalwareIcon v-if="vulnerability.type === 'malware'" />
                      <span
                        v-else-if="vulnerability.kev"
                        class="inline-flex h-5 w-5 items-center justify-center rounded-full bg-danger-muted text-white"
                        role="img"
                        aria-label="Known exploited vulnerability"
                        title="Listed on a known-exploited catalog (CISA KEV / ENISA EUVD) — exploitation in the wild is documented"
                      >
                        <Flame
                          class="h-3 w-3"
                          aria-hidden="true"
                        />
                      </span>
                    </span>
                    <span :class="severityClass(vulnerability.severity)">
                      {{ vulnerability.severity }}
                    </span>
                  </span>
                </td>
                <td class="px-3 py-2.5 text-xs">
                  <CvssCell :finding="vulnerability" />
                </td>
                <td class="px-3 py-2.5 text-xs">
                  <EpssCell :epss="vulnerability.epss" />
                </td>
                <td class="px-3 py-2.5">
                  <span :class="typeBadgeClass(vulnerability.type)">
                    {{ vulnerability.type }}
                  </span>
                </td>
                <td class="px-3 py-2.5 font-mono text-xs text-accent">
                  <span :title="ruleName(vulnerability) || undefined">
                    {{ vulnerability.primary_identifier_value || vulnerability.scanner_name || 'n/a' }}
                  </span>
                </td>
                <td class="px-3 py-2.5">
                  <button
                    type="button"
                    class="block text-left transition hover:text-white focus:outline-none focus-visible:underline"
                    @click.stop="openDrawer(vulnerability.fingerprint)"
                  >
                    <LinkedText
                      :text="vulnerability.title"
                      class="text-gray-300"
                    />
                  </button>

                  <div
                    v-if="formatLocation(vulnerability) !== 'n/a'"
                    class="mt-0.5 font-mono text-xs text-gray-500"
                  >
                    <!-- A package is a subject of its own: link it to the
                         dependencies view, where the same version shows every
                         advisory and where it is used. -->
                    <RouterLink
                      v-if="componentLocation(vulnerability)"
                      :to="componentLocation(vulnerability)!"
                      class="underline decoration-gray-700 underline-offset-2 transition hover:text-gray-300 hover:decoration-gray-400"
                      title="Open in Dependencies"
                      @click.stop
                    >
                      {{ formatLocation(vulnerability) }}
                    </RouterLink>
                    <template v-else>
                      {{ formatLocation(vulnerability) }}
                    </template>
                    <!-- Registry signals of the version (ADR-048 §8), the
                         same icons as the dependencies table. -->
                    <Clock
                      v-if="vulnerability.signals?.in_cooldown"
                      class="signal-icon signal-cooldown ml-1 inline-block align-text-bottom"
                      :title="`In cooldown until ${signalDate(vulnerability.signals.cooldown_until)}: the gate holds a bump to this version`"
                    />
                    <EyeOff
                      v-if="vulnerability.signals?.unpublished"
                      class="signal-icon signal-unpublished ml-1 inline-block align-text-bottom"
                      title="Unpublished: this version is no longer on the public registry"
                    />
                    <Archive
                      v-if="vulnerability.signals?.deprecated"
                      class="signal-icon signal-deprecated ml-1 inline-block align-text-bottom"
                      :title="`Deprecated: ${vulnerability.signals.deprecated_reason || 'deprecated on the registry'}`"
                    />
                    <TriangleAlert
                      v-if="vulnerability.signals?.low_usage"
                      class="signal-icon signal-low-usage ml-1 inline-block align-text-bottom"
                      :title="vulnerability.signals.alternatives?.length ? `Low usage: did you mean ${vulnerability.signals.alternatives.join(', ')}?` : 'Low usage: verify this is the package you meant'"
                    />
                    <!-- Not shipped (ADR-045 §6): listed, informational for the
                         gate unless gate_not_shipped says otherwise. -->
                    <span
                      v-if="vulnerability.shipped === false"
                      class="ml-1.5 rounded border border-surface-border px-1 py-px font-sans text-[10px] uppercase tracking-wide text-gray-500"
                      :title="`Not shipped: ${vulnerability.shipped_reason || 'does not reach clients'}. Listed, not counted by the gate unless dependencies.gate_not_shipped says so.`"
                    >not shipped</span>
                  </div>
                  <CweChips
                    v-if="vulnerability.cwes?.length"
                    class="mt-1"
                    :cwes="vulnerability.cwes"
                    :max="4"
                    clickable
                    @select="filterByCWE"
                  />
                </td>
                <td class="px-3 py-2.5 text-gray-400">
                  <div class="flex items-center gap-1.5">
                    <span>{{ vulnerability.scanner_name || 'n/a' }}</span>
                    <FindingOriginBadge :finding="vulnerability" />
                  </div>
                </td>
                <td class="px-3 py-2.5">
                  <span
                    class="rounded-full border px-2.5 py-1 text-xs font-medium"
                    :class="triageFor(vulnerability).badgeClass"
                    :title="triageTitle(vulnerability)"
                  >{{ triageFor(vulnerability).label }}</span>
                  <PresenceBadge :finding="vulnerability" />
                  <RouterLink
                    v-if="vulnerability.fixed_in_prs?.length"
                    :to="{ name: 'repo-compare', params: { provider, slug, repoSlug }, query: { head: vulnerability.fixed_in_prs[0].ref_name } }"
                    class="ml-1 inline-flex items-center gap-0.5 whitespace-nowrap rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300 transition hover:bg-emerald-500/20"
                    :title="fixChipTitle(vulnerability)"
                    @click.stop
                  >
                    ⤴ fix in #{{ vulnerability.fixed_in_prs[0].number }}<template v-if="vulnerability.fixed_in_prs.length > 1">
                      +{{ vulnerability.fixed_in_prs.length - 1 }}
                    </template>
                  </RouterLink>
                </td>
                <td class="px-3 py-2.5 text-gray-400">
                  {{ formatDetected(vulnerability.detected_at) }}
                </td>
                <td class="px-3 py-2.5">
                  <button
                    v-if="acceptanceFor(vulnerability)"
                    type="button"
                    class="rounded-lg border border-surface-border px-2 py-1 text-[11px] text-gray-300 transition hover:border-accent/50 hover:text-white"
                    title="Reopen: this finding counts against the gate again"
                    @click.stop="reopenFindings([vulnerability.fingerprint])"
                  >
                    Reopen
                  </button>
                  <div
                    v-else
                    class="relative flex"
                  >
                    <!-- ADR-053 §4: a secret's primary action is revocation;
                         accepting its risk sits behind the menu. -->
                    <button
                      v-if="vulnerability.type === 'secret'"
                      type="button"
                      class="whitespace-nowrap rounded-l-lg border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-200 transition hover:bg-amber-500/20"
                      title="Record the revocation checklist — with a validator's confirmation, the only ways a secret resolves"
                      @click.stop="markSecretRevoked(vulnerability)"
                    >
                      Revoke…
                    </button>
                    <button
                      v-else
                      type="button"
                      class="whitespace-nowrap rounded-l-lg border border-surface-border px-2 py-1 text-[11px] text-gray-300 transition hover:border-accent/50 hover:text-white"
                      title="Real, but deliberately not fixing now. Requires a reason; suppressed from the gate."
                      @click.stop="openTriageDialog('risk_accepted', [vulnerability.fingerprint], vulnerability)"
                    >
                      Accept
                    </button>
                    <button
                      type="button"
                      class="rounded-r-lg border border-l-0 px-1.5 py-1 text-[11px] transition"
                      :class="vulnerability.type === 'secret' ? 'border-amber-500/40 text-amber-200 hover:bg-amber-500/20' : 'border-surface-border text-gray-300 hover:border-accent/50 hover:text-white'"
                      aria-label="More triage options"
                      @click.stop="rowMenuFor = rowMenuFor === vulnerability.id ? '' : vulnerability.id"
                    >
                      ▾
                    </button>
                    <!-- The menu holds only the ALTERNATIVES to the main
                         button: repeating it here read as two actions. -->
                    <div
                      v-if="rowMenuFor === vulnerability.id"
                      class="absolute right-0 top-full z-20 mt-1 w-56 overflow-hidden rounded-md border border-surface-border bg-surface-raised shadow-xl"
                    >
                      <button
                        v-if="vulnerability.type === 'secret'"
                        type="button"
                        class="block w-full px-3 py-1.5 text-left text-[11px] text-gray-200 transition hover:bg-surface-overlay"
                        :title="vulnerability.verified ? 'The credential is confirmed live: accepting the risk requires an expiry' : 'Real, but deliberately not revoking now. Requires a reason; suppressed from the gate.'"
                        @click.stop="rowMenuFor = ''; openTriageDialog('risk_accepted', [vulnerability.fingerprint], vulnerability)"
                      >
                        Accept risk…
                      </button>
                      <button
                        type="button"
                        class="block w-full px-3 py-1.5 text-left text-[11px] text-gray-200 transition hover:bg-surface-overlay"
                        :title="triageMakesStatement(vulnerability) ? 'Not affected: a VEX not_affected statement with its justification; excluded from the gate and risk reporting.' : 'Not a real issue: excluded from the gate and from risk reporting.'"
                        @click.stop="rowMenuFor = ''; openTriageDialog('false_positive', [vulnerability.fingerprint], vulnerability)"
                      >
                        {{ triageMakesStatement(vulnerability) ? 'Not affected…' : 'False positive…' }}
                      </button>
                      <button
                        v-if="vulnerability.type === 'secret'"
                        type="button"
                        class="block w-full border-t border-surface-border-subtle px-3 py-1.5 text-left text-[11px] text-gray-200 transition hover:bg-surface-overlay"
                        title="Asks the validators again; a credential confirmed dead resolves on its own"
                        @click.stop="rowMenuFor = ''; recheckSecret(vulnerability)"
                      >
                        Re-check now
                        <span class="block text-[10px] text-gray-500">Asks the validators again; a credential confirmed dead resolves on its own.</span>
                      </button>
                    </div>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="flex items-center justify-between border-t border-surface-border-subtle px-3 py-2.5 text-sm text-gray-400">
          <div>Page {{ pagination.page }} of {{ totalPages }}</div>
          <div class="flex items-center gap-3">
            <button
              class="rounded-lg border border-surface-border px-2.5 py-1 text-xs transition hover:border-accent/50 hover:text-white disabled:cursor-not-allowed disabled:opacity-40"
              type="button"
              :disabled="pagination.page <= 1"
              @click="changePage(pagination.page - 1)"
            >
              Previous
            </button>
            <button
              class="rounded-lg border border-surface-border px-2.5 py-1 text-xs transition hover:border-accent/50 hover:text-white disabled:cursor-not-allowed disabled:opacity-40"
              type="button"
              :disabled="pagination.page >= totalPages"
              @click="changePage(pagination.page + 1)"
            >
              Next
            </button>
          </div>
        </div>
      </template>
    </div>
  </div>
</template>

<script setup lang="ts">
import { createExploitedPreset } from '@/lib/exploitedPreset'
import { computed, inject, reactive, ref, watch, type Ref } from 'vue'
import { type LocationQueryRaw, type RouteLocationRaw, RouterLink, useRoute, useRouter } from 'vue-router'

import { Archive, Clock, EyeOff, Flame, KeyRound, TriangleAlert, Wrench } from 'lucide-vue-next'

import { api, type FindingCWE, type AcceptanceReasonKind, type EnhancedRef, type FindingAcceptance, type FindingDispute, type Repository, type ScanRule, type SecretScanJob, type VexJustification, type Vulnerability, type VulnerabilityFacets } from '@/api/client'
import FilterBar from '@/components/FilterBar.vue'
import SearchPresetMenu from '@/components/SearchPresetMenu.vue'
import FindingOriginBadge from '@/components/FindingOriginBadge.vue'
import PresenceBadge from '@/components/finding/PresenceBadge.vue'
import LinkedText from '@/components/LinkedText.vue'
import TriageDialog from '@/components/TriageDialog.vue'
import SecretRevocationDialog from '@/components/SecretRevocationDialog.vue'
import FindingDetailModal from '@/components/FindingDetailModal.vue'
import CweChips from '@/components/finding/CweChips.vue'
import MalwareIcon from '@/components/finding/MalwareIcon.vue'
import CvssCell from '@/components/finding/CvssCell.vue'
import EpssCell from '@/components/finding/EpssCell.vue'
import { cweFilterDefs } from '@/lib/cweFilters'
import { EXPLOITED_VALUES, riskFilterDefs } from '@/lib/riskFilters'
import { appendBarToken, withHiddenDefaults } from '@/lib/filterBarQuery'
import { triageMakesStatement, triageState, type TriageConfirmPayload } from '@/lib/triage'
import { incidentsApi } from '@/api/incidents'
import { remediationApi, remediationPath } from '@/api/remediation'
import { sameFilterValues, sameListQueryState } from '@/lib/listQueryState'
import { migrateRiskOnlyQuery, OPEN_RISK_MALWARE_QUERY } from '@/lib/openRiskPreset'
import { barQueryText, barStateFromQuery, BUILTIN_FINDINGS_PRESETS } from '@/lib/searchPresets'
import CategoryFilterStrip from '@/components/CategoryFilterStrip.vue'
import {
  CATEGORY_ORDER,
  parseCategoryQueryParam,
  sameCategorySelection,
  serializeCategoryQueryParam,
} from '@/lib/categoryFilters'

const route = useRoute()
const router = useRouter()

const provider = computed(() => route.params.provider as string)
const slug = computed(() => route.params.slug as string)
const repoSlug = computed(() => route.params.repoSlug as string)

const vulnerabilities = ref<Vulnerability[]>([])
const applyExploitedPreset = createExploitedPreset()
let vulnerabilityRequestID = 0

watch([provider, slug, repoSlug, () => route.query.ref, () => route.query.snapshot], () => {
  applyExploitedPreset.reset()
})

// Exploited-only is a SERVER-side facet (the list is paginated; a client-side
// filter rendered empty pages) and lives in the URL so a filtered view can be
// bookmarked/shared, like ref and snapshot.
function toggleExploitedOnly(enabled: boolean) {
  activeFilters.value = applyExploitedPreset(activeFilters.value, enabled)
}

const secretScanRunning = ref(false)
const secretScanMessage = ref('')
const secretScanError = ref('')
const lastSecretScanJob = ref<SecretScanJob | null>(null)

async function refreshSecretScanStatus() {
  try {
    const response = await api.listSecretScanJobs(provider.value, slug.value, repoSlug.value)
    lastSecretScanJob.value = response.data?.[0] ?? null
  } catch {
    // Status is best-effort decoration; the findings table is the source of truth.
  }
}

const secretScanStatusLine = computed(() => {
  const job = lastSecretScanJob.value
  if (!job) return ''
  const when = new Date(job.finished_at ?? job.started_at ?? job.created_at).toLocaleString()
  switch (job.status) {
    case 'pending':
      return `Secret scan queued (${job.ref_name}) — waiting for a worker. If this never starts, no pod runs the scan loop.`
    case 'processing':
      return `Secret scan running on ${job.ref_name} (attempt ${job.attempts})…`
    case 'failed':
      return `Secret scan failed on ${job.ref_name}: ${job.last_error || 'unknown error'} (attempt ${job.attempts}, ${when})`
    default:
      return `Last secret scan: ${job.status} on ${job.ref_name} (${when})`
  }
})

const repo = inject<Ref<Repository | null>>('repo', ref(null))
const refs = inject<Ref<EnhancedRef[]>>('refs', ref([]))
const activeBranch = computed(() => {
  const refName = typeof route.query.ref === 'string' && route.query.ref ? route.query.ref : undefined
  if (!refName) return undefined
  const match = refs.value.find((r) => r.name === refName)
  if (match) return match.ref_type === 'branch' ? refName : undefined
  if (repo.value?.default_branch && refName === repo.value.default_branch) return refName
  return undefined
})
const remediationAvailable = ref(false)
let remediationRequestID = 0

async function refreshRemediationCapability() {
  const reqID = ++remediationRequestID
  if (!provider.value || !slug.value || !repoSlug.value) {
    remediationAvailable.value = false
    return
  }
  try {
    const caps = await remediationApi.capabilities(remediationPath(provider.value, slug.value, repoSlug.value))
    if (reqID === remediationRequestID) remediationAvailable.value = caps.available
  } catch {
    if (reqID === remediationRequestID) remediationAvailable.value = false
  }
}

watch([provider, slug, repoSlug], () => {
  void refreshSecretScanStatus()
  void refreshRemediationCapability()
}, { immediate: true })

async function runSecretScan() {
  if (secretScanRunning.value) return
  secretScanRunning.value = true
  secretScanMessage.value = ''
  secretScanError.value = ''
  try {
    const refParam = route.query.ref as string | undefined
    const response = await api.triggerSecretScan(provider.value, slug.value, repoSlug.value, { ref: refParam })
    secretScanMessage.value = `Secret scan queued for ${response.data.ref}.`
    await refreshSecretScanStatus()
  } catch (error) {
    secretScanError.value = error instanceof Error ? error.message : 'Failed to queue secret scan'
  } finally {
    secretScanRunning.value = false
  }
}

const loading = ref(true)
const activeFilters = ref<Record<string, string>>({ status: 'detected' })
const selectedCategories = ref<string[]>([])
const exploitedOnly = computed(() => activeFilters.value.exploited === 'true')
const searchQuery = ref('')
// Non-empty while the filter bar holds an OR/parenthesised query (ADR-023
// filterquery grammar); sent verbatim as `q`, superseding discrete params.
const advancedQuery = ref('')
const currentSort = ref('detected')
const currentSortDirection = ref('desc')
const pagination = ref({ page: 1, per_page: 50, total: 0 })
const baselineTotals = ref(new Map<string, number>())
const baselineScopeKey = computed(() => JSON.stringify([
  provider.value,
  slug.value,
  repoSlug.value,
  typeof route.query.ref === 'string' ? route.query.ref : '',
  typeof route.query.snapshot === 'string' ? route.query.snapshot : '',
]))
const baselineTotal = computed(() => baselineTotals.value.get(baselineScopeKey.value))
let baselineRequestID = 0
// Rule catalog for the current snapshot, keyed by `${tool}::${rule_id}`.
// Fetched once per load and joined to findings locally (dedup on the wire).
const ruleMap = ref<Map<string, ScanRule>>(new Map())

function ruleKey(tool: string | undefined, ruleID: string | undefined): string {
  return `${tool ?? ''}::${ruleID ?? ''}`
}

function ruleName(vulnerability: Vulnerability): string {
  const rule = ruleMap.value.get(ruleKey(vulnerability.scanner_name, vulnerability.primary_identifier_value))
  return rule?.name ?? ''
}
const seenTools = ref<Set<string>>(new Set())
const seenFiles = ref<Set<string>>(new Set())
const facetCounts = ref<VulnerabilityFacets>({ type: {}, severity: {}, status: {}, tool: {}, file: {}, cwe: {} })

const typeOptions = ['dependency', 'sast', 'secret', 'malware', 'dast', 'container', 'fuzzing', 'manual', 'generic']
const severityOptions = ['critical', 'high', 'medium', 'unknown', 'low', 'info']
const statusOptions = ['detected', 'resolved', 'suppressed']
// Build Sources/File option lists from the facet keys (full result set) merged
// with what's been seen on loaded pages, so options aren't limited to the
// current page. Order by descending count, then alphabetically.
const toolOptions = computed(() => mergeFacetOptions(facetCounts.value.tool, seenTools.value))
const fileOptions = computed(() => mergeFacetOptions(facetCounts.value.file, seenFiles.value))
// 'disputed' is deliberately last: it lives on the dispute axis (ADR-026),
// not the acceptance one — position separates it from the acceptance states.
const acceptanceOptions = ['open', 'accepted', 'risk_accepted', 'false_positive', 'disputed']
const presenceOptions = ['reported', 'not-rechecked', 'unconfirmed']
const filterDefs = computed(() => [
  { key: 'status', label: 'Status', options: statusOptions, multi: true, primary: true, hidden: true, defaultValue: 'detected' },
  { key: 'type', label: 'Type', options: typeOptions, multi: true },
  { key: 'severity', label: 'Severity', options: severityOptions, multi: true },
  { key: 'acceptance', label: 'Triage', options: acceptanceOptions },
  // ADR-034: carried findings — open, but not re-checked on this snapshot.
  { key: 'presence', label: 'Presence', options: presenceOptions, multi: true },
  // ADR-045 §6: the component's shipped attribute, resolved server-side.
  { key: 'shipped', label: 'Shipped', options: ['yes', 'no'] },
  { key: 'tool', label: 'Sources', options: toolOptions.value, multi: true },
  { key: 'file', label: 'File', options: fileOptions.value, multi: true, freeform: true },
  // hidden: no dropdown pill (the red toggle is the UI) — the def exists so a
  // typed `exploited:true` token validates and lands in activeFilters.
  { key: 'exploited', label: 'Exploited', options: ['true', 'false'], control: 'boolean' as const, toggleIcon: Flame, tone: 'danger' as const, description: 'Known-exploited dependency findings (CISA KEV / ENISA EUVD)', onToggle: toggleExploitedOnly, ...EXPLOITED_VALUES },
  // ADR-037: server-side qualifiers; suggestions and hover show CWE titles.
  ...cweFilterDefs(() => facetCounts.value.cwe),
  // ADR-038 §6: server-side comparisons on the rating and the EPSS mirror.
  ...riskFilterDefs(),
  // ADR-072: primary inbox categories and secondary author tags.
  { key: 'category', label: 'Category', options: [...CATEGORY_ORDER], multi: true },
  { key: 'tag', label: 'Tag', options: [], multi: true, freeform: true },
])

// The query the server runs: the bar's advanced text plus the hidden
// status:detected default, so adding cwe:79 never widens to resolved rows.
const serverQuery = computed(() => (advancedQuery.value ? withHiddenDefaults(advancedQuery.value, filterDefs.value) : ''))

function applyCWEsToRows(fingerprint: string, cwes: FindingCWE[]) {
  vulnerabilities.value = vulnerabilities.value.map(row => (row.fingerprint === fingerprint ? { ...row, cwes } : row))
}

// A CWE chip adds cwe:<id> to whatever the bar says.
function filterByCWE(id: number) {
  advancedQuery.value = appendBarToken(filterDefs.value, {
    filters: activeFilters.value,
    searchText: searchQuery.value,
    advancedQuery: advancedQuery.value,
  }, `cwe:${id}`)
}
const sortOptions = [
  { key: 'detected', label: 'Detected', ascLabel: 'Oldest', descLabel: 'Newest' },
  { key: 'severity', label: 'Severity' },
  // ADR-038 §5: KEV, then EPSS, then CVSS — an order, not a blended score.
  { key: 'risk', label: 'Risk' },
  { key: 'epss', label: 'EPSS' },
  { key: 'cvss', label: 'CVSS' },
  { key: 'status', label: 'Status' },
]
const sortDirectionOptions = [
  { key: 'asc', label: '↑ Oldest' },
  { key: 'desc', label: '↓ Newest' },
]
const filterKeys = ['type', 'severity', 'status', 'acceptance', 'tool', 'file', 'exploited'] as const
const managedQueryKeys = [...filterKeys, 'category', 'search', 'q', 'sort', 'order', 'page'] as const
const sortKeys = new Set(sortOptions.map((option) => option.key))
const sortDirectionKeys = new Set(sortDirectionOptions.map((option) => option.key))
const syncingFromRoute = ref(false)
const hasActiveFilters = computed(() =>
  Object.values(activeFilters.value).some(Boolean)
  || selectedCategories.value.length > 0
  || searchQuery.value.trim().length > 0
  || advancedQuery.value.trim().length > 0,
)
const hiddenBlockerCount = computed(() => {
  if (selectedCategories.value.length === 0) return 0
  const cats = facetCounts.value.category
  if (!cats) return 0
  let total = 0
  let visible = 0
  for (const [k, n] of Object.entries(cats)) {
    total += n
    if (selectedCategories.value.includes(k)) visible += n
  }
  const hidden = total - visible
  if (hidden <= 0) return 0
  // Prefer open malware count if any malware rows are outside selected categories.
  if (openMalwareCount.value > 0 && !selectedCategories.value.includes('security')) {
    return openMalwareCount.value
  }
  return hidden
})
function clearAllFilters() {
  activeFilters.value = { status: 'detected' }
  selectedCategories.value = []
  searchQuery.value = ''
  advancedQuery.value = ''
}
// Open malware in the snapshot shown, whatever the bar says, counted the way
// the dashboards count it (OPEN_RISK_MALWARE_QUERY = openMalwareCount): the
// banner must never show resolved or false-positive malware.
const openMalwareCount = ref(0)
watch(
  [provider, slug, repoSlug, () => route.query.ref, () => route.query.snapshot],
  async () => {
    openMalwareCount.value = 0
    if (!provider.value || !slug.value || !repoSlug.value) return
    try {
      const response = await api.listRefVulnerabilityFacets(provider.value, slug.value, repoSlug.value, {
        ref: typeof route.query.ref === 'string' ? route.query.ref : undefined,
        snapshot: typeof route.query.snapshot === 'string' ? route.query.snapshot : undefined,
        q: OPEN_RISK_MALWARE_QUERY,
      })
      openMalwareCount.value = response.data.type?.malware ?? 0
    } catch {
      // The banner is a pointer, not the list: its absence must not break the tab.
    }
  },
  { immediate: true },
)

function applyMalwareFilter() {
  activeFilters.value = {}
  searchQuery.value = ''
  advancedQuery.value = OPEN_RISK_MALWARE_QUERY
}
const totalPages = computed(() => Math.max(1, Math.ceil(pagination.value.total / pagination.value.per_page)))

const currentBarQuery = computed(() => barQueryText({
  filters: activeFilters.value,
  search: searchQuery.value,
  advancedQuery: advancedQuery.value,
}, filterDefs.value))

function applyPresetQuery(query: string) {
  const state = barStateFromQuery(query, filterDefs.value)
  if (!state) return
  activeFilters.value = state.filters
  searchQuery.value = state.search
  advancedQuery.value = state.advancedQuery
}

watch(
  [provider, slug, repoSlug, () => route.query.ref, () => route.query.snapshot],
  async () => {
    if (!provider.value || !slug.value || !repoSlug.value || baselineTotals.value.has(baselineScopeKey.value)) return
    const requestID = ++baselineRequestID
    const scopeKey = baselineScopeKey.value
    try {
      const response = await api.listRefVulnerabilities(provider.value, slug.value, repoSlug.value, {
        ref: typeof route.query.ref === 'string' ? route.query.ref : undefined,
        snapshot: typeof route.query.snapshot === 'string' ? route.query.snapshot : undefined,
        page: 1,
        per_page: 1,
      })
      if (requestID !== baselineRequestID || scopeKey !== baselineScopeKey.value) return
      baselineTotals.value = new Map(baselineTotals.value).set(scopeKey, response.pagination.total)
    } catch {
      // Keep the baseline unknown rather than presenting a filtered count as total.
    }
  },
  { immediate: true },
)

watch(
  () => route.query,
  () => {
    if (route.query.risk_only === 'true') {
      void router.replace({ query: migrateRiskOnlyQuery(route.query, filterDefs.value) })
      return
    }
    const nextState = readQueryState()

    syncingFromRoute.value = true
    try {
      if (!sameFilterValues(filterKeys, activeFilters.value, nextState.filters)) {
        activeFilters.value = nextState.filters
      }

      if (currentSort.value !== nextState.sort) {
        currentSort.value = nextState.sort
      }

      if (currentSortDirection.value !== nextState.order) {
        currentSortDirection.value = nextState.order
      }

		if (searchQuery.value !== nextState.search) {
        searchQuery.value = nextState.search
      }

      if (advancedQuery.value !== nextState.q) {
        advancedQuery.value = nextState.q
      }

      if (!sameCategorySelection(selectedCategories.value, nextState.categories)) {
        selectedCategories.value = nextState.categories
      }

      if (pagination.value.page !== nextState.page) {
        pagination.value = { ...pagination.value, page: nextState.page }
      }
    } finally {
      syncingFromRoute.value = false
    }
  },
  { immediate: true },
)

watch(
  [activeFilters, selectedCategories, searchQuery, advancedQuery, currentSort, currentSortDirection],
  () => {
    if (syncingFromRoute.value) {
      return
    }

    if (pagination.value.page !== 1) {
      pagination.value = { ...pagination.value, page: 1 }
      return
    }

    void syncQueryFromState()
  },
  { deep: true },
)

watch(
  () => pagination.value.page,
  () => {
    if (syncingFromRoute.value) {
      return
    }

    void syncQueryFromState()
  },
)

async function loadVulnerabilities() {
  const requestID = ++vulnerabilityRequestID
    if (!provider.value || !slug.value || !repoSlug.value) {
      vulnerabilities.value = []
      return
    }

    loading.value = true
    try {
      const res = await api.listRefVulnerabilities(provider.value, slug.value, repoSlug.value, {
        ref: typeof route.query.ref === 'string' ? route.query.ref : undefined,
        snapshot: typeof route.query.snapshot === 'string' ? route.query.snapshot : undefined,
        type: advancedQuery.value ? undefined : activeFilters.value.type || undefined,
        severity: advancedQuery.value ? undefined : activeFilters.value.severity || undefined,
        status: advancedQuery.value ? undefined : activeFilters.value.status || undefined,
        tool: advancedQuery.value ? undefined : activeFilters.value.tool || undefined,
        file: advancedQuery.value ? undefined : activeFilters.value.file || undefined,
        search: advancedQuery.value ? undefined : searchQuery.value || undefined,
        acceptance: advancedQuery.value ? undefined : activeFilters.value.acceptance || undefined,
        category: selectedCategories.value.length > 0 ? selectedCategories.value : undefined,
        exploited: advancedQuery.value ? undefined : activeFilters.value.exploited === 'true' ? true : activeFilters.value.exploited === 'false' ? false : undefined,
        // An OR/parenthesised bar query runs as the server-side filterquery;
        // the server uses it exclusively when present.
        q: serverQuery.value || undefined,
        sort: `${currentSort.value}_${currentSortDirection.value}`,
        page: pagination.value.page,
        per_page: pagination.value.per_page,
      })

      if (requestID !== vulnerabilityRequestID) return
      vulnerabilities.value = res.data
      const nextSeenTools = new Set(seenTools.value)
      const nextSeenFiles = new Set(seenFiles.value)

      for (const vulnerability of res.data) {
        if (isPresent(vulnerability.scanner_name)) {
          nextSeenTools.add(vulnerability.scanner_name)
        }

        const location = formatLocation(vulnerability)
        if (location !== 'n/a') {
          nextSeenFiles.add(location)
        }
      }

      seenTools.value = nextSeenTools
      seenFiles.value = nextSeenFiles
      pagination.value = res.pagination

      // Load the deduplicated rule catalog once and join locally; failure here
      // must not break the findings list, so degrade to an empty map.
      try {
        const rulesRes = await api.listRefRules(provider.value, slug.value, repoSlug.value, {
          ref: typeof route.query.ref === 'string' ? route.query.ref : undefined,
          snapshot: typeof route.query.snapshot === 'string' ? route.query.snapshot : undefined,
        })
        const nextRuleMap = new Map<string, ScanRule>()
        for (const rule of rulesRes.data) {
          nextRuleMap.set(ruleKey(rule.tool, rule.rule_id), rule)
        }
        if (requestID === vulnerabilityRequestID) ruleMap.value = nextRuleMap
      } catch {
        if (requestID === vulnerabilityRequestID) ruleMap.value = new Map()
      }
    } catch {
      if (requestID !== vulnerabilityRequestID) return
      vulnerabilities.value = []
      pagination.value = { ...pagination.value, total: 0 }
    } finally {
      if (requestID === vulnerabilityRequestID) loading.value = false
    }
}

watch(
  [provider, slug, repoSlug, () => route.query.ref, () => route.query.snapshot, activeFilters, selectedCategories, searchQuery, advancedQuery, exploitedOnly, currentSort, currentSortDirection, () => pagination.value.page],
  () => { void loadVulnerabilities() },
  { immediate: true },
)

function mergeFacetOptions(counts: Record<string, number> | undefined, seen: Set<string>): string[] {
  const safeCounts = counts ?? {}
  const keys = new Set<string>([...Object.keys(safeCounts), ...seen])
  return Array.from(keys).sort((a, b) => {
    const diff = (safeCounts[b] ?? 0) - (safeCounts[a] ?? 0)
    return diff !== 0 ? diff : a.localeCompare(b)
  })
}

// Faceted option counts. Refetched whenever the scope or filters change, but
// not on pagination/sort — facets describe the whole filtered result set.
watch(
  // Discrete filters only, never `q`: each facet excludes its own dimension,
  // so the CWE facet must not be narrowed by the bar's own cwe: tokens.
  [provider, slug, repoSlug, () => route.query.ref, () => route.query.snapshot, activeFilters, searchQuery],
  async () => {
    if (!provider.value || !slug.value || !repoSlug.value) {
      facetCounts.value = { type: {}, severity: {}, status: {}, tool: {}, file: {}, cwe: {} }
      return
    }

    try {
      const facetsRes = await api.listRefVulnerabilityFacets(provider.value, slug.value, repoSlug.value, {
        ref: typeof route.query.ref === 'string' ? route.query.ref : undefined,
        snapshot: typeof route.query.snapshot === 'string' ? route.query.snapshot : undefined,
        type: activeFilters.value.type || undefined,
        severity: activeFilters.value.severity || undefined,
        status: activeFilters.value.status || undefined,
        tool: activeFilters.value.tool || undefined,
        file: activeFilters.value.file || undefined,
        search: searchQuery.value || undefined,
        acceptance: activeFilters.value.acceptance || undefined,
      })
      facetCounts.value = facetsRes.data
    } catch {
      facetCounts.value = { type: {}, severity: {}, status: {}, tool: {}, file: {}, cwe: {} }
    }
  },
  { deep: true, immediate: true },
)

function changePage(page: number) {
  pagination.value.page = page
}

function readQueryState() {
  const hasQuery = typeof route.query.q === 'string' && route.query.q.length > 0
  const filters: Record<string, string> = hasQuery ? {} : { status: 'detected' }

  for (const key of filterKeys) {
    const value = route.query[key]
    if (typeof value === 'string' && value.length > 0) {
      filters[key] = value
    }
  }

  const sortValue = route.query.sort
  const sort = typeof sortValue === 'string' && sortKeys.has(sortValue) ? sortValue : 'detected'
  const orderValue = route.query.order
  const order = typeof orderValue === 'string' && sortDirectionKeys.has(orderValue) ? orderValue : 'desc'
  const searchValue = route.query.search
  const search = typeof searchValue === 'string' ? searchValue : ''
  const qValue = route.query.q
  const q = typeof qValue === 'string' ? qValue : ''
  const categories = parseCategoryQueryParam(route.query.category)
  const pageValue = Number(typeof route.query.page === 'string' ? route.query.page : '1')
  const page = Number.isInteger(pageValue) && pageValue > 0 ? pageValue : 1

  return { filters, categories, search, q, sort, order, page }
}

function syncQueryFromState() {
  const nextState = {
    filters: normalizeFilters(activeFilters.value),
    categories: parseCategoryQueryParam(selectedCategories.value),
    search: searchQuery.value.trim(),
    q: advancedQuery.value,
    sort: currentSort.value,
    order: currentSortDirection.value,
    page: pagination.value.page,
  }

  const currentState = readQueryState()
  if (
    sameListQueryState(filterKeys, nextState, currentState)
    && sameCategorySelection(nextState.categories, currentState.categories)
  ) {
    return
  }

  const nextQuery: LocationQueryRaw = { ...route.query }
  const nextParams = buildQueryParams(nextState)

  for (const key of managedQueryKeys) {
    delete nextQuery[key]
  }

  Object.assign(nextQuery, nextParams)

  return router.replace({ query: nextQuery })
}

function buildQueryParams(state: { filters: Record<string, string>; categories: string[]; search: string; q: string; sort: string; order: string; page: number }) {
  const params: Record<string, string | string[]> = {}

  for (const key of filterKeys) {
    const value = state.filters[key]
    if (value && !(key === 'status' && value === 'detected')) {
      params[key] = value
    }
  }

  const serializedCategories = serializeCategoryQueryParam(state.categories)
  if (serializedCategories) {
    params.category = serializedCategories
  }

  if (state.search) {
    params.search = state.search
  }

  if (state.q) {
    params.q = state.q
  }

  if (state.sort !== 'detected') {
    params.sort = state.sort
  }

  if (state.order !== 'desc') {
    params.order = state.order
  }

  if (state.page > 1) {
    params.page = String(state.page)
  }

  return params
}

function normalizeFilters(filters: Record<string, string>) {
  const normalized: Record<string, string> = advancedQuery.value ? {} : { status: filters.status || 'detected' }

  for (const key of filterKeys) {
    const value = filters[key]
    if (value) {
      normalized[key] = value
    }
  }

  return normalized
}

function severityClass(level: string) {
  const classes: Record<string, string> = {
    critical: 'rounded-full bg-red-500/15 px-2.5 py-1 text-xs font-medium text-red-400',
    high: 'rounded-full bg-orange-500/15 px-2.5 py-1 text-xs font-medium text-orange-400',
    medium: 'rounded-full bg-yellow-500/15 px-2.5 py-1 text-xs font-medium text-yellow-400',
    // Unknown: no source rates it (ADR-038 §3). Neutral, dashed: not low.
    unknown: 'rounded-full border border-dashed border-gray-500/50 px-2.5 py-1 text-xs font-medium text-gray-300',
    low: 'rounded-full bg-gray-500/15 px-2.5 py-1 text-xs font-medium text-gray-400',
    info: 'rounded-full bg-blue-500/15 px-2.5 py-1 text-xs font-medium text-blue-400',
  }

  return classes[level.toLowerCase()] || classes.info
}

function typeBadgeClass(type: string) {
  const classes: Record<string, string> = {
    malware: 'rounded-full bg-malware/15 px-2.5 py-1 text-xs font-medium text-malware',
    secret: 'rounded-full bg-amber-500/15 px-2.5 py-1 text-xs font-medium text-amber-400',
    dependency: 'rounded-full bg-blue-500/15 px-2.5 py-1 text-xs font-medium text-blue-400',
    sast: 'rounded-full bg-fuchsia-500/15 px-2.5 py-1 text-xs font-medium text-fuchsia-400',
    dast: 'rounded-full bg-cyan-500/15 px-2.5 py-1 text-xs font-medium text-cyan-400',
    fuzzing: 'rounded-full bg-teal-500/15 px-2.5 py-1 text-xs font-medium text-teal-400',
    container: 'rounded-full bg-slate-500/15 px-2.5 py-1 text-xs font-medium text-slate-400',
    manual: 'rounded-full bg-gray-500/15 px-2.5 py-1 text-xs font-medium text-gray-400',
    generic: 'rounded-full bg-gray-500/15 px-2.5 py-1 text-xs font-medium text-gray-400',
  }

  return classes[type] || classes.generic
}

// ADR-023: the acceptance projection is joined server-side onto every row —
// no second request, no client-side join, and filters like acceptance:fp are
// real SQL predicates.
function acceptanceFor(vulnerability: Vulnerability): FindingAcceptance | undefined {
  return vulnerability.acceptance
}

// ─── Triage: one decision, one reason, any number of findings ────────────────
// Batch-first by design: the flow is filter → select all shown → decide once.
// Reasons are typed in a real dialog (a window.prompt lost the text on any
// error and could not offer presets or an expiry).

const selected = reactive(new Set<string>())
// Targets are fingerprints, not row objects: a filter-wide selection includes
// findings that are not on the current page, and keying off rows would have
// silently triaged only the visible subset.
const dialog = ref<{
  kind: AcceptanceReasonKind
  fingerprints: string[]
  statement: boolean
  statementUnknown: boolean
  vulnID?: string
  exploited?: boolean
  liveCredential?: boolean
} | null>(null)

// ── Finding detail drawer: deep-linkable (?finding=<fingerprint>) so
// notifications, gate comments, and search can land on it open.
const drawerFingerprint = ref('')

function openDrawer(fingerprint: string) {
  if (!fingerprint) return
  drawerFingerprint.value = fingerprint
  void router.replace({ query: { ...route.query, finding: fingerprint } })
}

function closeDrawer() {
  drawerFingerprint.value = ''
  const next = { ...route.query }
  delete next.finding
  void router.replace({ query: next })
}

// j/k walks the loaded list while the drawer is open.
function navigateDrawer(delta: number) {
  const list = vulnerabilities.value
  const index = list.findIndex((vulnerability) => vulnerability.fingerprint === drawerFingerprint.value)
  const next = list[index + delta]
  if (next?.fingerprint) openDrawer(next.fingerprint)
}

watch(
  () => route.query.finding,
  (finding) => {
    drawerFingerprint.value = typeof finding === 'string' ? finding : ''
  },
  { immediate: true },
)
const bulkMenuOpen = ref(false)
const rowMenuFor = ref('')
const dialogError = ref('')
const dialogSubmitting = ref(false)
const batchMessage = ref('')
const selectingAll = ref(false)
const selectAllError = ref('')
const matchingTotal = ref(0)
const matchingTruncated = ref(false)

const shownFingerprints = computed(() => vulnerabilities.value.map((item) => item.fingerprint).filter(Boolean))
const allShownSelected = computed(() => shownFingerprints.value.length > 0 && shownFingerprints.value.every((fp) => selected.has(fp)))
const someShownSelected = computed(() => !allShownSelected.value && shownFingerprints.value.some((fp) => selected.has(fp)))

// The filter params the current view is showing, reused for "select all
// matching" so the server selects exactly what the user sees filtered.
function currentFilterParams(): Record<string, string> {
  const params: Record<string, string> = {}
  const add = (key: string, value: unknown) => {
    if (typeof value === 'string' && value) params[key] = value
  }
  add('ref', route.query.ref)
  add('snapshot', route.query.snapshot)
  const advanced = Boolean(advancedQuery.value)
  add('type', advanced ? undefined : activeFilters.value.type)
  add('severity', advanced ? undefined : activeFilters.value.severity)
  add('status', advanced ? undefined : activeFilters.value.status)
  add('tool', advanced ? undefined : activeFilters.value.tool)
  add('file', advanced ? undefined : activeFilters.value.file)
  add('search', advanced ? undefined : searchQuery.value)
  add('acceptance', advanced ? undefined : activeFilters.value.acceptance)
  add('exploited', advanced ? undefined : activeFilters.value.exploited)
  // Exactly the list's query, hidden defaults included: "select all" must
  // select what the list shows.
  add('q', serverQuery.value)
  return params
}

// Select every finding matching the filter, not just the current page — the
// point of "filter then batch-triage". Capped server-side at the batch limit,
// and the count is reported so a truncated selection is never presented as
// "everything".
async function selectAllMatchingFilter() {
  selectAllError.value = ''
  selectingAll.value = true
  try {
    const res = await api.listRefFindingFingerprints(provider.value, slug.value, repoSlug.value, currentFilterParams())
    const data = res.data
    if (!data || data.fingerprints.length === 0) {
      selectAllError.value = 'No findings match the current filter.'
      return
    }
    data.fingerprints.forEach((fp) => selected.add(fp))
    matchingTotal.value = data.total
    matchingTruncated.value = data.truncated
  } catch (error) {
    selectAllError.value = error instanceof Error ? error.message : 'Failed to select all matching findings'
  } finally {
    selectingAll.value = false
  }
}

function toggleSelected(vulnerability: Vulnerability) {
  if (selected.has(vulnerability.fingerprint)) {
    selected.delete(vulnerability.fingerprint)
  } else {
    selected.add(vulnerability.fingerprint)
  }
}

// "All" means all currently shown (filtered + paginated) — never the whole repo,
// which would act on rows the user cannot see.
function toggleSelectAllShown() {
  if (allShownSelected.value) {
    shownFingerprints.value.forEach((fp) => selected.delete(fp))
    return
  }
  shownFingerprints.value.forEach((fp) => selected.add(fp))
}

// A row filtered out of view must never stay silently selected. Skipped while a
// filter-wide selection is active, since those fingerprints are deliberately off
// the current page.
watch(vulnerabilities, () => {
  if (matchingTotal.value > 0) return
  const visible = new Set(shownFingerprints.value)
  for (const fingerprint of [...selected]) {
    if (!visible.has(fingerprint)) selected.delete(fingerprint)
  }
})

function clearSelection() {
  selected.clear()
  matchingTotal.value = 0
  matchingTruncated.value = false
  selectAllError.value = ''
}

function openTriageDialog(kind: AcceptanceReasonKind, fingerprints: string[], vulnerability?: Vulnerability, exploited?: boolean) {
  const unique = [...new Set(fingerprints.filter(Boolean))]
  if (unique.length === 0) return
  dialogError.value = ''
  batchMessage.value = ''
  // ADR-053 §4a: the VEX question is asked when the decision writes a
  // statement. A filter-wide selection holds findings off this page, whose
  // types are unknown here.
  const rows = vulnerability ? [vulnerability] : vulnerabilities.value.filter((row) => unique.includes(row.fingerprint))
  const single = unique.length === 1 ? (vulnerability ?? rows[0]) : undefined
  dialog.value = {
    kind,
    fingerprints: unique,
    statement: rows.some(triageMakesStatement),
    statementUnknown: rows.length < unique.length,
    vulnID: single?.id,
    // Only the drawer knows for sure the advisory is KEV-listed; batch
    // decisions never carry it and the server checks each finding.
    exploited: unique.length === 1 && (exploited === true || single?.kev === true),
    liveCredential: unique.length === 1 && single?.type === 'secret' && single.verified === true,
  }
}

function closeTriageDialog() {
  dialog.value = null
  dialogError.value = ''
  dialogSubmitting.value = false
}

async function confirmTriageDialog(payload: TriageConfirmPayload) {
  if (!dialog.value) return
  const { fingerprints, vulnID } = dialog.value
  const kind = payload.kind
  dialogSubmitting.value = true
  dialogError.value = ''
  try {
    if (vulnID && fingerprints.length === 1) {
      await api.setFindingAcceptance(provider.value, slug.value, repoSlug.value, vulnID, {
        status: 'accepted',
        reason_kind: kind,
        reason: payload.reason,
        labels: payload.labels,
        vex_justification: payload.vexJustification,
        expires_at: payload.expiresAt,
      })
    } else {
      await applyTriage('accepted', fingerprints, payload.reason, payload.expiresAt, kind, payload.labels, payload.vexJustification)
    }
    patchRowsAfterTriage(fingerprints, {
      reason_kind: kind,
      reason: payload.reason,
      labels: payload.labels,
      vex_justification: payload.vexJustification,
      expires_at: payload.expiresAt,
      created_at: new Date().toISOString(),
    })
    batchMessage.value = `${fingerprints.length} ${fingerprints.length === 1 ? 'finding' : 'findings'} updated.`
    closeTriageDialog()
    clearSelection()
  } catch (error) {
    // Keep the dialog open so the typed reason is not lost.
    dialogError.value = error instanceof Error ? error.message : 'Failed to apply the decision'
    dialogSubmitting.value = false
  }
}

async function reopenFindings(fingerprints: string[]) {
  const unique = [...new Set(fingerprints.filter(Boolean))]
  if (unique.length === 0) return
  batchMessage.value = ''
  try {
    await applyTriage('open', unique, '')
    patchRowsAfterTriage(unique, undefined)
    batchMessage.value = `${unique.length} ${unique.length === 1 ? 'finding' : 'findings'} reopened.`
    clearSelection()
  } catch (error) {
    batchMessage.value = ''
    secretScanError.value = error instanceof Error ? error.message : 'Failed to reopen findings'
  }
}

// One finding still goes through the batch endpoint: same validation, same audit
// shape, one code path to keep correct.
async function applyTriage(status: 'accepted' | 'open', fingerprints: string[], reason: string, expiresAt?: string, reasonKind?: AcceptanceReasonKind, labels?: string[], vexJustification?: VexJustification) {
  if (fingerprints.length === 0) return
  // The batch applies the justification to its dependency findings with an
  // advisory (ADR-053 §4a).
  const body: Parameters<typeof api.batchFindingAcceptance>[3] = {
    fingerprints,
    status,
    reason_kind: reasonKind,
    reason: reason || undefined,
    labels,
    expires_at: expiresAt,
    vex_justification: vexJustification,
  }
  await api.batchFindingAcceptance(provider.value, slug.value, repoSlug.value, body)
}

// ADR-023 UX: accept/reopen patch the rows in place — no list refetch. The one
// exception is an active acceptance filter, where the decision changes which
// rows match, so the page must be requeried.
function patchRowsAfterTriage(fingerprints: string[], acceptance: FindingAcceptance | undefined) {
  if (activeFilters.value.acceptance) {
    void loadVulnerabilities()
    return
  }
  const affected = new Set(fingerprints)
  vulnerabilities.value = vulnerabilities.value.map((vulnerability) =>
    affected.has(vulnerability.fingerprint) ? { ...vulnerability, acceptance } : vulnerability,
  )
}

// The modal writes the dispute itself (ADR-026); this only keeps the row's
// badge honest without a refetch.
function applyDisputeToRows(fingerprint: string, dispute: FindingDispute | null) {
  vulnerabilities.value = vulnerabilities.value.map((vulnerability) =>
    vulnerability.fingerprint === fingerprint ? { ...vulnerability, dispute: dispute ?? undefined } : vulnerability,
  )
}

// ADR-053 §4: the revocation is a checklist, not a text box.
const revocationTarget = ref<Vulnerability | null>(null)

function markSecretRevoked(vulnerability: Vulnerability) {
  secretScanMessage.value = ''
  revocationTarget.value = vulnerability
}

function onRevocationDone(revoked: boolean) {
  const target = revocationTarget.value
  revocationTarget.value = null
  if (!target) return
  secretScanMessage.value = revoked ? 'Secret revoked.' : 'Checklist recorded; the secret stays open until it is revoked.'
  if (revoked) {
    vulnerabilities.value = vulnerabilities.value.map((row) =>
      row.id === target.id ? { ...row, status: 'resolved' } : row,
    )
  }
}

async function recheckSecret(vulnerability: Vulnerability) {
  secretScanMessage.value = ''
  secretScanError.value = ''
  try {
    await incidentsApi.recheckSecret(provider.value, slug.value, repoSlug.value, vulnerability.id)
    secretScanMessage.value = 'Re-check queued: a credential the validators confirm dead resolves on its own.'
    void refreshSecretScanStatus()
  } catch (error) {
    secretScanError.value = error instanceof Error ? error.message : 'Failed to queue the re-check'
  }
}

// One chip, +N when several PRs resolve it; the tooltip lists them. Good
// news, not an alarm — it changes the decision ("merge #12, don't accept").
function fixChipTitle(vulnerability: Vulnerability): string {
  const fixes = vulnerability.fixed_in_prs ?? []
  // "Resolved when merged" is what the delta asserts — "already fixed" is
  // not: nothing is fixed until a merge happens (PLAN §5). Capped: a tooltip
  // listing 7 PRs is noise.
  const shown = fixes.slice(0, 3).map((fix) => `#${fix.number}${fix.title ? ' ' + fix.title : ''}`)
  const more = fixes.length > shown.length ? ` (+${fixes.length - shown.length} more)` : ''
  const base = fixes[0]?.verified_base_sha
  const verified = base ? ` — verified against ${base.slice(0, 8)}` : ''
  return 'Resolved when merged: ' + shown.join(', ') + more + verified
}

function triageFor(vulnerability: Vulnerability) {
  return triageState(vulnerability, acceptanceFor(vulnerability), new Date(), vulnerability.dispute)
}

// The tooltip carries the "why" — the recorded reason — plus the expiry when set.
function triageTitle(vulnerability: Vulnerability): string {
  const info = triageFor(vulnerability)
  const acceptance = acceptanceFor(vulnerability)
  if (!acceptance) return info.description
  const parts = [info.description, `Reason: ${acceptance.reason}`]
  if (acceptance.expires_at) {
    parts.push(`Expires: ${new Date(acceptance.expires_at).toLocaleDateString()}`)
  }
  return parts.join('\n')
}

function rowClass(type: string) {
  if (type === 'malware') {
    return 'border-l-2 border-malware bg-malware/5'
  }

  if (type === 'secret') {
    return 'border-l-2 border-amber-500/60'
  }

  return ''
}

function signalDate(value?: string): string {
  if (!value) return ''
  return new Date(value).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
}

/** The dependencies view opened on this finding's package, for component-backed findings. */
function componentLocation(vulnerability: Vulnerability): RouteLocationRaw | null {
  if (!['dependency', 'malware'].includes(vulnerability.type) || !vulnerability.component_purl) return null
  return {
    name: 'repo-dependencies',
    params: { provider: provider.value, slug: slug.value, repoSlug: repoSlug.value },
    query: {
      component: vulnerability.component_purl,
      ...(typeof route.query.ref === 'string' ? { ref: route.query.ref } : {}),
      ...(typeof route.query.snapshot === 'string' ? { snapshot: route.query.snapshot } : {}),
    },
  }
}

function formatLocation(vulnerability: Vulnerability) {
  if (['sast', 'secret', 'dast', 'fuzzing'].includes(vulnerability.type) && vulnerability.file_path) {
    return vulnerability.start_line ? `${vulnerability.file_path}:${vulnerability.start_line}` : vulnerability.file_path
  }

  if (['dependency', 'malware'].includes(vulnerability.type) && vulnerability.component_name) {
    return vulnerability.component_version
      ? `${vulnerability.component_name}@${vulnerability.component_version}`
      : vulnerability.component_name
  }

  if (vulnerability.file_path) {
    return vulnerability.start_line ? `${vulnerability.file_path}:${vulnerability.start_line}` : vulnerability.file_path
  }

  if (vulnerability.component_name) {
    return vulnerability.component_version
      ? `${vulnerability.component_name}@${vulnerability.component_version}`
      : vulnerability.component_name
  }

  return 'n/a'
}

function formatDetected(value: string) {
  return new Intl.DateTimeFormat('en', { dateStyle: 'medium' }).format(new Date(value))
}

function isPresent(value: string | undefined): value is string {
  return typeof value === 'string' && value.length > 0
}
</script>
