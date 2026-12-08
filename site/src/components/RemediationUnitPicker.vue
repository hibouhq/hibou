<template>
  <div class="mt-4 space-y-3">
    <!-- Top Strategy & Live Impact Bar -->
    <div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-surface-border bg-surface-overlay/40 px-4 py-2.5">
      <div class="flex flex-wrap items-center gap-1.5">
        <span class="mr-1 text-xs font-medium text-gray-400">Strategy</span>
        <button
          v-for="preset in strategyPresets"
          :key="preset.id"
          type="button"
          class="rounded-md border px-2.5 py-1 text-xs transition"
          :class="strategy === preset.id
            ? 'border-accent/50 bg-accent/15 font-medium text-accent'
            : 'border-surface-border bg-surface-overlay/50 text-gray-300 hover:border-gray-600 hover:text-white'"
          :title="preset.hint"
          @click="emit('applyStrategy', preset.id)"
        >
          {{ preset.label }}
        </button>
      </div>
      <div class="flex flex-wrap items-center gap-2 text-xs text-gray-400">
        <span>
          Fixing <strong class="text-gray-200">{{ summary.activePkgs }}/{{ summary.totalPkgs }}</strong> packages
        </span>
        <span class="text-gray-600">·</span>
        <span>
          <strong class="text-gray-200">{{ summary.fixedVulns }}/{{ summary.totalVulns }}</strong> advisories
        </span>
        <span
          v-if="summary.remainingVulns > 0"
          class="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-300"
        >
          {{ summary.remainingVulns }} remaining
        </span>
        <span
          v-if="summary.deferredVulns > 0"
          class="rounded-full bg-warn/15 px-2 py-0.5 text-[11px] text-warn"
        >
          {{ summary.deferredVulns }} deferred
        </span>
      </div>
    </div>

    <article
      v-for="module in modules"
      :key="module.manifest"
      class="rounded-lg border px-4 py-3 transition"
      :class="unitCardClass(module)"
    >
      <div
        v-if="module.unit"
        class="flex flex-wrap items-center justify-between gap-3"
      >
        <div class="flex min-w-0 flex-wrap items-center gap-2.5">
          <input
            :checked="!!selected[module.unit.id]"
            :indeterminate.prop="isUnitIndeterminate(module.unit)"
            type="checkbox"
            class="accent-accent"
            :aria-label="`Select ${module.manifest}`"
            @change="toggleSelected(module.unit.id, ($event.target as HTMLInputElement).checked)"
          >
          <span class="truncate font-mono text-sm font-medium text-gray-100">{{ module.manifest }}</span>
          <span class="rounded bg-surface-overlay px-1.5 py-0.5 font-mono text-[10px] uppercase text-gray-400">
            {{ module.unit.manager }}
          </span>
          <span
            v-for="sev in unitSeveritySummary(module.unit)"
            :key="sev.label"
            class="rounded-full px-2 py-0.5 text-[11px] font-medium"
            :class="sev.badgeClass"
          >
            {{ sev.count }} {{ sev.label }}
          </span>
          <span
            v-if="unitHasError(module.unit)"
            class="rounded-full bg-danger/15 px-2 py-0.5 text-[11px] font-medium text-danger"
          >
            Failed verification
          </span>
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <label class="flex items-center gap-1.5 text-xs text-gray-400">
            <span>Limit</span>
            <select
              :value="levels[module.unit.id] ?? 'minor'"
              class="field"
              :disabled="!selected[module.unit.id]"
              @change="updateLevel(module.unit.id, ($event.target as HTMLSelectElement).value)"
            >
              <option value="patch">Patch</option>
              <option value="minor">Minor</option>
              <option value="major">Major</option>
            </select>
          </label>
          <button
            v-if="(module.unit.direct_packages?.length ?? 0) > 0 || (module.unit.advisories?.length ?? 0) > 0"
            type="button"
            class="rounded border border-surface-border px-2.5 py-1.5 text-xs text-gray-300 transition hover:border-accent/50 hover:text-accent"
            @click="toggleExpanded(module.unit.id)"
          >
            {{ isExpanded(module.unit.id) ? 'Collapse ▴' : `Packages (${displayPackages(module.unit).length}) ▾` }}
          </button>
        </div>
      </div>

      <div
        v-else
        class="flex flex-wrap items-center justify-between gap-2 text-xs"
      >
        <span class="font-mono text-gray-300">{{ module.manifest }}</span>
        <span class="text-warn">{{ module.unavailable || 'Unavailable' }}</span>
      </div>

      <!-- Expanded Unit Body -->
      <div
        v-if="module.unit && isExpanded(module.unit.id)"
        class="mt-3 space-y-2 border-t border-surface-border/80 pt-3"
      >
        <p
          v-if="module.unit.toolchain || module.unit.registry_origin"
          class="text-[11px] text-gray-500"
        >
          <template v-if="module.unit.toolchain">
            Toolchain: {{ module.unit.toolchain.id }} · Node {{ module.unit.toolchain.node_version }} · npm {{ module.unit.toolchain.npm_version }}
          </template>
          <template v-if="module.unit.toolchain && module.unit.registry_origin">
            ·
          </template>
          <template v-if="module.unit.registry_origin">
            Registry: {{ module.unit.registry_origin }}
          </template>
        </p>

        <!-- Per-Library Rows -->
        <div
          v-for="pkg in displayPackages(module.unit)"
          :key="pkg.name"
          class="rounded-md border px-3 py-2.5 transition"
          :class="isPackageSkipped(module.unit.id, pkg.name)
            ? 'border-surface-border/50 bg-black/15'
            : 'border-surface-border/80 bg-black/25'"
        >
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="flex min-w-0 flex-wrap items-center gap-2">
              <input
                :checked="!isPackageSkipped(module.unit.id, pkg.name)"
                type="checkbox"
                class="accent-accent"
                :disabled="!selected[module.unit.id]"
                :aria-label="`Include ${pkg.name}`"
                @change="togglePackage(module.unit.id, pkg.name, ($event.target as HTMLInputElement).checked)"
              >
              <span
                class="font-mono text-xs font-medium"
                :class="isPackageSkipped(module.unit.id, pkg.name) ? 'text-gray-500 line-through' : 'text-gray-100'"
              >{{ pkg.name }}</span>
              <span
                class="font-mono text-xs"
                :class="isPackageSkipped(module.unit.id, pkg.name) ? 'text-gray-600' : 'text-gray-400'"
              >{{ pkg.version }}</span>
              <span
                v-if="pkg.declared && pkg.declared !== pkg.version"
                class="font-mono text-[11px] text-gray-500"
              >({{ pkg.declared }})</span>
              <span
                v-if="isPackageSkipped(module.unit.id, pkg.name) && (pkg.advisories?.length ?? 0) > 0"
                class="rounded-full bg-warn/10 px-2 py-0.5 text-[11px] text-warn"
              >
                {{ pkg.advisories!.length }} {{ pkg.advisories!.length === 1 ? 'advisory' : 'advisories' }} deferred
              </span>
              <template v-else-if="packagePartialStats(module.unit.id, pkg).remaining > 0">
                <span class="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                  Fixes {{ packagePartialStats(module.unit.id, pkg).fixed }}/{{ packagePartialStats(module.unit.id, pkg).total }} · {{ packagePartialStats(module.unit.id, pkg).remaining }} remain
                </span>
                <button
                  v-if="safeVersionTarget(pkg)"
                  type="button"
                  class="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300 transition hover:bg-emerald-500/20"
                  @click="switchToSafeVersion(module.unit.id, pkg)"
                >
                  Use safe {{ safeVersionTarget(pkg)!.version }}
                </button>
              </template>
            </div>

            <RemediationVersionPicker
              :unit-id="module.unit.id"
              :manager="module.unit.manager"
              :pkg="pkg"
              :disabled="!selected[module.unit.id]"
              :mode="choices[choiceKey(module.unit.id, pkg.name)] ?? 'automatic'"
              :exact-version="versions[choiceKey(module.unit.id, pkg.name)] ?? ''"
              :allow-prerelease="!!prereleases[choiceKey(module.unit.id, pkg.name)]"
              :remaining-count="packagePartialStats(module.unit.id, pkg).remaining"
              :fetch-versions="fetchVersions"
              @update:mode="onPickerMode(module.unit.id, pkg.name, $event)"
              @update:exact-version="updateVersion(module.unit.id, pkg.name, $event)"
              @update:allow-prerelease="updatePrerelease(module.unit.id, pkg.name, $event)"
              @update:impact="updateImpact(module.unit.id, pkg.name, $event)"
            />
          </div>

          <!-- Per-Library Clickable CVE Chips (with Remaining/Fixed Spotlight Filter) -->
          <div
            v-if="(pkg.advisories?.length ?? 0) > 0"
            class="mt-2 space-y-1.5 pl-5"
          >
            <div
              v-if="packagePartialStats(module.unit.id, pkg).remaining > 0 && selected[module.unit.id] && !isPackageSkipped(module.unit.id, pkg.name)"
              class="flex flex-wrap items-center gap-1 text-[11px]"
            >
              <button
                v-for="tab in (['all', 'remaining', 'fixed'] as const)"
                :key="tab"
                type="button"
                class="rounded px-2 py-0.5 transition"
                :class="(cveFilter[choiceKey(module.unit.id, pkg.name)] ?? 'all') === tab
                  ? 'bg-accent/15 font-medium text-accent'
                  : 'text-gray-400 hover:bg-surface-overlay hover:text-gray-200'"
                @click="setCVEFilter(module.unit.id, pkg.name, tab)"
              >
                {{ tab === 'all'
                  ? `All (${packagePartialStats(module.unit.id, pkg).total})`
                  : tab === 'remaining'
                    ? `Remaining (${packagePartialStats(module.unit.id, pkg).remaining})`
                    : `Fixed (${packagePartialStats(module.unit.id, pkg).fixed})` }}
              </button>
            </div>
            <div class="flex flex-wrap items-center gap-1.5">
              <span
                v-for="adv in visibleAdvisories(module.unit.id, pkg.name, pkg.advisories!)"
                :key="adv.id"
                class="inline-flex items-center gap-1.5 rounded border px-1.5 py-0.5 text-[11px] transition"
                :class="pkgAdvisoryChipClass(module.unit.id, pkg.name, adv)"
              >
                <span
                  v-if="adv.is_malware"
                  class="text-[10px] font-bold uppercase text-violet-300"
                >MALWARE</span>
                <span
                  v-else-if="adv.severity"
                  class="text-[10px] font-semibold uppercase"
                  :class="severityTextClass(adv.severity)"
                >{{ shortSeverity(adv.severity) }}</span>
                <VulnerabilityRef
                  :id="adv.id"
                  :title="adv.title"
                  :findings-link="findingsRoute(adv.id)"
                  :repo-label="repoSlug || 'the repository'"
                />
                <span
                  v-if="isAdvisoryRemaining(module.unit.id, pkg.name, adv.id)"
                  class="rounded bg-amber-500/20 px-1 py-0.5 text-[9px] font-semibold uppercase text-amber-300"
                >Remains</span>
                <span
                  v-else-if="packagePartialStats(module.unit.id, pkg).remaining > 0 && selected[module.unit.id] && !isPackageSkipped(module.unit.id, pkg.name)"
                  class="text-[10px] text-emerald-400"
                  title="Resolved by selected version"
                >✓</span>
              </span>
              <button
                v-if="filteredAdvisories(module.unit.id, pkg.name, pkg.advisories!).length > 4"
                type="button"
                class="rounded border border-surface-border px-2 py-0.5 text-[11px] text-gray-400 transition hover:border-accent/50 hover:text-accent"
                @click="toggleShowAllCVEs(module.unit.id, pkg.name)"
              >
                {{ showAllCVEs[choiceKey(module.unit.id, pkg.name)] ? 'Show fewer' : `+${filteredAdvisories(module.unit.id, pkg.name, pkg.advisories!).length - 4} more` }}
              </button>
            </div>
          </div>
        </div>

        <!-- Transitive-only advisories fallback (if any exist outside direct packages) -->
        <details
          v-if="transitiveAdvisories(module.unit).length > 0"
          class="rounded border border-surface-border/60 bg-black/15 px-3 py-2 text-xs text-gray-400"
        >
          <summary class="cursor-pointer select-none hover:text-gray-200">
            Transitive advisories ({{ transitiveAdvisories(module.unit).length }})
          </summary>
          <div class="mt-2 flex flex-wrap gap-1.5">
            <span
              v-for="adv in transitiveAdvisories(module.unit)"
              :key="`${adv.id}:${adv.via}`"
              class="inline-flex items-center gap-1.5 rounded border px-1.5 py-0.5 text-[11px]"
              :class="advisoryChipClass(adv)"
            >
              <span
                v-if="adv.severity"
                class="text-[10px] font-semibold uppercase"
                :class="severityTextClass(adv.severity)"
              >{{ shortSeverity(adv.severity) }}</span>
              <VulnerabilityRef
                :id="adv.id"
                :title="adv.title"
                :findings-link="findingsRoute(adv.id)"
                :repo-label="repoSlug || 'the repository'"
              />
              <span
                v-if="adv.via"
                class="font-mono text-[10px] text-gray-500"
              >via {{ adv.via }}</span>
            </span>
          </div>
        </details>

        <!-- Unaffected direct dependencies toggle (optional inspection) -->
        <details
          v-if="cleanPackages(module.unit).length > 0"
          class="text-xs text-gray-500"
        >
          <summary class="cursor-pointer select-none hover:text-gray-300">
            {{ cleanPackages(module.unit).length }} clean direct {{ cleanPackages(module.unit).length === 1 ? 'dependency' : 'dependencies' }}
          </summary>
          <div class="mt-1.5 flex flex-wrap gap-1.5">
            <span
              v-for="clean in cleanPackages(module.unit)"
              :key="clean.name"
              class="rounded border border-surface-border/60 bg-black/20 px-2 py-0.5 font-mono text-[11px] text-gray-400"
            >
              {{ clean.name }} {{ clean.version }}
            </span>
          </div>
        </details>
      </div>
    </article>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import type { RouteLocationRaw } from 'vue-router'
import type {
  RemediationDirectPackage,
  RemediationModule,
  RemediationPackageAdvisory,
  RemediationUnit,
  RemediationVersionsResponse,
} from '@/api/remediation'
import RemediationVersionPicker from '@/components/RemediationVersionPicker.vue'
import VulnerabilityRef from '@/components/incidents/VulnerabilityRef.vue'
import type { PackageVersionImpact, RemediationStrategy } from '@/composables/useRemediationJob'

const props = defineProps<{
  modules: RemediationModule[]
  selected: Record<string, boolean>
  levels: Record<string, string>
  choices: Record<string, string>
  versions: Record<string, string>
  prereleases: Record<string, boolean>
  versionImpacts?: Record<string, PackageVersionImpact>
  strategy?: RemediationStrategy
  failedError?: string
  provider?: string
  slug?: string
  repoSlug?: string
  fetchVersions?: (unitID: string, pkgName: string, prereleases: boolean) => Promise<RemediationVersionsResponse>
}>()

const emit = defineEmits<{
  'update:selected': [value: Record<string, boolean>]
  'update:levels': [value: Record<string, string>]
  'update:choices': [value: Record<string, string>]
  'update:versions': [value: Record<string, string>]
  'update:prereleases': [value: Record<string, boolean>]
  'update:versionImpacts': [value: Record<string, PackageVersionImpact>]
  'applyStrategy': [value: RemediationStrategy]
}>()

const strategyPresets: { id: RemediationStrategy; label: string; hint: string }[] = [
  { id: 'minimal', label: 'Minimal safe fix', hint: 'Solve lowest safe version for all modules' },
  { id: 'conservative', label: 'Conservative (Patch/Minor)', hint: 'Auto-skip libraries requiring Major bumps' },
  { id: 'recommended', label: 'Latest safe', hint: 'Target recommended releases where available' },
]

const collapsed = ref<Record<string, boolean>>({})
const showAllCVEs = ref<Record<string, boolean>>({})
const cveFilter = ref<Record<string, 'all' | 'remaining' | 'fixed'>>({})
const choiceKey = (unit: string, pkg: string) => JSON.stringify([unit, pkg])

function isExpanded(id: string): boolean {
  return !collapsed.value[id]
}

function toggleExpanded(id: string) {
  collapsed.value = { ...collapsed.value, [id]: !collapsed.value[id] }
}

function isPackageSkipped(unitID: string, pkgName: string): boolean {
  return props.choices[choiceKey(unitID, pkgName)] === 'skip'
}

function vulnerablePackages(unit: RemediationUnit): RemediationDirectPackage[] {
  const pkgs = unit.direct_packages ?? []
  const withAdv = pkgs.filter((p) => (p.advisories?.length ?? 0) > 0)
  return withAdv.length > 0 ? withAdv : pkgs
}

function displayPackages(unit: RemediationUnit): RemediationDirectPackage[] {
  const pkgs = [...vulnerablePackages(unit)]
  pkgs.sort((a, b) => {
    const rank = (pkg: RemediationDirectPackage) => {
      const top = pkg.advisories?.[0]
      if (!top) return -1
      if (top.is_malware) return 5
      switch ((top.severity ?? '').toUpperCase()) {
        case 'CRITICAL':
          return 4
        case 'HIGH':
          return 3
        case 'MEDIUM':
        case 'MODERATE':
          return 2
        case 'LOW':
          return 1
        default:
          return 0
      }
    }
    const diff = rank(b) - rank(a)
    return diff !== 0 ? diff : a.name.localeCompare(b.name)
  })
  return pkgs
}

function cleanPackages(unit: RemediationUnit): RemediationDirectPackage[] {
  const shown = new Set(displayPackages(unit).map((p) => p.name))
  return (unit.direct_packages ?? []).filter((p) => !shown.has(p.name))
}

function transitiveAdvisories(unit: RemediationUnit): RemediationPackageAdvisory[] {
  const directAdvIDs = new Set<string>()
  for (const pkg of unit.direct_packages ?? []) {
    for (const adv of pkg.advisories ?? []) {
      directAdvIDs.add(adv.id)
    }
  }
  return (unit.advisories ?? []).filter((adv) => !!adv.via || !directAdvIDs.has(adv.id))
}

function remainingIDSet(unitID: string, pkgName: string): Set<string> {
  const key = choiceKey(unitID, pkgName)
  if ((props.choices[key] ?? 'automatic') !== 'exact') return new Set()
  return new Set(props.versionImpacts?.[key]?.remainingIDs ?? [])
}

function isAdvisoryRemaining(unitID: string, pkgName: string, advID: string): boolean {
  if (!props.selected[unitID] || isPackageSkipped(unitID, pkgName)) return false
  return remainingIDSet(unitID, pkgName).has(advID)
}

function packagePartialStats(unitID: string, pkg: RemediationDirectPackage): { total: number; remaining: number; fixed: number } {
  const total = pkg.advisories?.length ?? 0
  if (!props.selected[unitID] || isPackageSkipped(unitID, pkg.name)) {
    return { total, remaining: 0, fixed: 0 }
  }
  const rem = remainingIDSet(unitID, pkg.name)
  const remaining = pkg.advisories?.filter((a) => rem.has(a.id)).length ?? rem.size
  return { total, remaining, fixed: Math.max(0, total - remaining) }
}

function safeVersionTarget(pkg: RemediationDirectPackage): { mode: 'exact' | 'gossip'; version: string } | null {
  if (pkg.min_safe_version) return { mode: 'exact', version: pkg.min_safe_version }
  if (pkg.recommended_version) return { mode: 'gossip', version: pkg.recommended_version }
  return null
}

function switchToSafeVersion(unitID: string, pkg: RemediationDirectPackage) {
  const safe = safeVersionTarget(pkg)
  if (!safe) return
  const key = choiceKey(unitID, pkg.name)
  emit('update:choices', { ...props.choices, [key]: safe.mode })
  if (safe.mode === 'exact') {
    emit('update:versions', { ...props.versions, [key]: safe.version })
  }
  emit('update:prereleases', { ...props.prereleases, [key]: false })
  updateImpact(unitID, pkg.name, undefined)
}

function filteredAdvisories(unitID: string, pkgName: string, list: RemediationPackageAdvisory[]): RemediationPackageAdvisory[] {
  const rem = remainingIDSet(unitID, pkgName)
  const mode = props.selected[unitID] && !isPackageSkipped(unitID, pkgName) ? (cveFilter.value[choiceKey(unitID, pkgName)] ?? 'all') : 'all'
  const sorted = [...list].sort((a, b) => {
    const aRem = rem.has(a.id) ? 0 : 1
    const bRem = rem.has(b.id) ? 0 : 1
    return aRem - bRem
  })
  if (mode === 'remaining') return sorted.filter((a) => rem.has(a.id))
  if (mode === 'fixed') return sorted.filter((a) => !rem.has(a.id))
  return sorted
}

function visibleAdvisories(unitID: string, pkgName: string, list: RemediationPackageAdvisory[]): RemediationPackageAdvisory[] {
  const filtered = filteredAdvisories(unitID, pkgName, list)
  if (showAllCVEs.value[choiceKey(unitID, pkgName)] || filtered.length <= 4) return filtered
  return filtered.slice(0, 4)
}

function setCVEFilter(unitID: string, pkgName: string, mode: 'all' | 'remaining' | 'fixed') {
  cveFilter.value = { ...cveFilter.value, [choiceKey(unitID, pkgName)]: mode }
}

function toggleShowAllCVEs(unitID: string, pkgName: string) {
  const key = choiceKey(unitID, pkgName)
  showAllCVEs.value = { ...showAllCVEs.value, [key]: !showAllCVEs.value[key] }
}

function pkgAdvisoryChipClass(unitID: string, pkgName: string, adv: RemediationPackageAdvisory): string {
  const rem = remainingIDSet(unitID, pkgName)
  if (props.selected[unitID] && !isPackageSkipped(unitID, pkgName) && rem.size > 0) {
    if (rem.has(adv.id)) return 'border-amber-500/55 bg-amber-500/15'
    return 'border-emerald-500/20 bg-emerald-500/5 opacity-75'
  }
  return advisoryChipClass(adv)
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function unitHasError(unit: RemediationUnit): boolean {
  if (!props.failedError) return false
  if (props.failedError.includes(unit.manifest)) return true
  if (unit.id === '.') {
    return /\bunit\s+\.(?:\b|:)/i.test(props.failedError) || /\bof\s+\.(?:\b|:)/i.test(props.failedError)
  }
  return new RegExp(`(?:^|\\W)${escapeRegExp(unit.id)}(?:$|\\W)`).test(props.failedError)
}

function unitCardClass(module: RemediationModule): string {
  if (!module.unit) return 'border-surface-border bg-surface-overlay/20 opacity-75'
  if (unitHasError(module.unit)) return 'border-danger/60 bg-danger/5'
  if (!props.selected[module.unit.id]) return 'border-surface-border/60 bg-surface-overlay/30'
  return 'border-surface-border bg-surface-overlay/70'
}

function isUnitIndeterminate(unit: RemediationUnit): boolean {
  if (!props.selected[unit.id]) return false
  const pkgs = vulnerablePackages(unit)
  const skipped = pkgs.filter((p) => isPackageSkipped(unit.id, p.name)).length
  return skipped > 0 && skipped < pkgs.length
}

const summary = computed(() => {
  let totalPkgs = 0
  let activePkgs = 0
  const allVulnIDs = new Set<string>()
  const fixedVulnIDs = new Set<string>()
  const remainingVulnIDs = new Set<string>()

  for (const mod of props.modules) {
    const unit = mod.unit
    if (!unit) continue
    for (const id of unit.vulns) allVulnIDs.add(id)
    const unitSelected = !!props.selected[unit.id]
    const pkgs = vulnerablePackages(unit)
    const unitFixed = new Set<string>()
    const unitRemaining = new Set<string>()
    for (const pkg of pkgs) {
      totalPkgs++
      const active = unitSelected && !isPackageSkipped(unit.id, pkg.name)
      if (!active) continue
      activePkgs++
      const rem = remainingIDSet(unit.id, pkg.name)
      for (const adv of pkg.advisories ?? []) {
        if (rem.has(adv.id)) {
          unitRemaining.add(adv.id)
        } else {
          unitFixed.add(adv.id)
        }
      }
      for (const id of rem) unitRemaining.add(id)
    }
    if (unitSelected) {
      const hasDirectAdvisories = pkgs.some((p) => (p.advisories?.length ?? 0) > 0)
      if (!hasDirectAdvisories) {
        for (const id of unit.vulns) unitFixed.add(id)
      } else {
        for (const adv of transitiveAdvisories(unit)) unitFixed.add(adv.id)
      }
    }
    for (const id of unitFixed) {
      if (!unitRemaining.has(id)) fixedVulnIDs.add(id)
    }
    for (const id of unitRemaining) remainingVulnIDs.add(id)
  }
  for (const id of remainingVulnIDs) fixedVulnIDs.delete(id)
  const fixedVulns = fixedVulnIDs.size
  const remainingVulns = remainingVulnIDs.size
  const totalVulns = allVulnIDs.size
  return {
    totalPkgs,
    activePkgs,
    totalVulns,
    fixedVulns,
    remainingVulns,
    deferredVulns: Math.max(0, totalVulns - fixedVulns - remainingVulns),
  }
})

function unitSeveritySummary(unit: RemediationUnit): { label: string; count: number; badgeClass: string }[] {
  const counts = { CRIT: 0, HIGH: 0, MED: 0, LOW: 0, OTHER: 0 }
  const seen = new Set<string>()
  const collect = (adv: RemediationPackageAdvisory) => {
    if (seen.has(adv.id)) return
    seen.add(adv.id)
    const sev = (adv.severity ?? '').toUpperCase()
    if (sev === 'CRITICAL') counts.CRIT++
    else if (sev === 'HIGH') counts.HIGH++
    else if (sev === 'MEDIUM' || sev === 'MODERATE') counts.MED++
    else if (sev === 'LOW') counts.LOW++
    else counts.OTHER++
  }
  for (const pkg of unit.direct_packages ?? []) {
    for (const adv of pkg.advisories ?? []) collect(adv)
  }
  for (const adv of unit.advisories ?? []) collect(adv)

  if (seen.size === 0) {
    return [{
      label: unit.vulns.length === 1 ? 'advisory' : 'advisories',
      count: unit.vulns.length,
      badgeClass: 'bg-danger/10 text-danger',
    }]
  }
  const out: { label: string; count: number; badgeClass: string }[] = []
  if (counts.CRIT > 0) out.push({ label: 'Crit', count: counts.CRIT, badgeClass: 'bg-rose-500/15 text-rose-300' })
  if (counts.HIGH > 0) out.push({ label: 'High', count: counts.HIGH, badgeClass: 'bg-orange-500/15 text-orange-300' })
  if (counts.MED > 0) out.push({ label: 'Med', count: counts.MED, badgeClass: 'bg-amber-500/15 text-amber-300' })
  if (counts.LOW > 0) out.push({ label: 'Low', count: counts.LOW, badgeClass: 'bg-sky-500/15 text-sky-300' })
  if (counts.OTHER > 0) {
    out.push({
      label: out.length === 0 ? (counts.OTHER === 1 ? 'advisory' : 'advisories') : 'Other',
      count: counts.OTHER,
      badgeClass: 'bg-danger/10 text-danger',
    })
  }
  return out
}

function shortSeverity(sev: string): string {
  switch (sev.toUpperCase()) {
    case 'CRITICAL':
      return 'CRIT'
    case 'MEDIUM':
    case 'MODERATE':
      return 'MED'
    default:
      return sev.toUpperCase()
  }
}

function severityTextClass(sev: string): string {
  switch (sev.toUpperCase()) {
    case 'CRITICAL':
      return 'text-rose-300'
    case 'HIGH':
      return 'text-orange-300'
    case 'MEDIUM':
    case 'MODERATE':
      return 'text-amber-300'
    case 'LOW':
      return 'text-sky-300'
    default:
      return 'text-gray-400'
  }
}

function advisoryChipClass(adv: RemediationPackageAdvisory): string {
  if (adv.is_malware) return 'border-violet-500/40 bg-violet-500/10'
  switch ((adv.severity ?? '').toUpperCase()) {
    case 'CRITICAL':
      return 'border-rose-500/35 bg-rose-500/10'
    case 'HIGH':
      return 'border-orange-500/30 bg-orange-500/5'
    case 'MEDIUM':
    case 'MODERATE':
      return 'border-amber-500/25 bg-amber-500/5'
    default:
      return 'border-surface-border bg-surface-overlay/50'
  }
}

function findingsRoute(id: string): RouteLocationRaw | null {
  if (!props.provider || !props.slug || !props.repoSlug) return null
  return {
    name: 'repo-vulnerabilities',
    params: { provider: props.provider, slug: props.slug, repoSlug: props.repoSlug },
    query: { q: id },
  }
}

function toggleSelected(id: string, value: boolean) {
  emit('update:selected', { ...props.selected, [id]: value })
}

function togglePackage(unitID: string, pkgName: string, included: boolean) {
  const key = choiceKey(unitID, pkgName)
  emit('update:choices', { ...props.choices, [key]: included ? 'automatic' : 'skip' })
  updateImpact(unitID, pkgName, undefined)
}

function onPickerMode(unitID: string, pkgName: string, mode: string) {
  emit('update:choices', { ...props.choices, [choiceKey(unitID, pkgName)]: mode })
  if (mode !== 'exact') {
    updateImpact(unitID, pkgName, undefined)
  }
}

function updateImpact(unitID: string, pkgName: string, impact: PackageVersionImpact | undefined) {
  const key = choiceKey(unitID, pkgName)
  const next = { ...(props.versionImpacts ?? {}) }
  if (!impact || (impact.remainingIDs.length === 0 && impact.introducedIDs.length === 0)) {
    delete next[key]
  } else {
    next[key] = impact
  }
  emit('update:versionImpacts', next)
}

function updateLevel(id: string, value: string) {
  emit('update:levels', { ...props.levels, [id]: value })
}

function updateVersion(unitID: string, pkgName: string, value: string) {
  emit('update:versions', { ...props.versions, [choiceKey(unitID, pkgName)]: value })
}

function updatePrerelease(unitID: string, pkgName: string, value: boolean) {
  emit('update:prereleases', { ...props.prereleases, [choiceKey(unitID, pkgName)]: value })
}
</script>

<style scoped>
.field { @apply rounded border border-surface-border bg-surface-overlay px-2.5 py-1.5 text-xs text-gray-200 outline-none focus:border-accent disabled:opacity-40; }
</style>
