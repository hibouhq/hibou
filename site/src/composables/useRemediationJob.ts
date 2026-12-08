import { computed, getCurrentInstance, onUnmounted, ref } from 'vue'
import type { ComputedRef, Ref } from 'vue'
import { ApiError } from '@/api/client'
import { isRemediationPending, isRemediationVerified, remediationApi } from '@/api/remediation'
import type {
  RemediationCapabilities,
  RemediationDirectPackage,
  RemediationJob,
  RemediationSelection,
  RemediationUnit,
  RemediationVersionsResponse,
  VersionTarget,
} from '@/api/remediation'

export type RemediationBusyAction = 'load' | 'prepare' | 'generate' | 'cancel' | 'publish' | 'consent' | 'diff' | 'download' | null
export type RemediationStrategy = 'minimal' | 'conservative' | 'recommended'
export type BumpKind = 'current' | 'patch' | 'minor' | 'major'

export interface PackageVersionImpact {
  remainingIDs: string[]
  introducedIDs: string[]
}

export const choiceID = (unit: string, pkg: string) => JSON.stringify([unit, pkg])

const levelOrder: Record<string, number> = {
  patch: 1,
  minor: 2,
  major: 3,
}

const maxLevel = (a: string, b: string): string => ((levelOrder[a] ?? 0) >= (levelOrder[b] ?? 0) ? a : b)

function parseVersionTriplet(raw: string): [number, number, number] | null {
  const cleaned = raw.trim().replace(/^[vV]/, '')
  const core = cleaned.split(/[+-]/, 1)[0] ?? ''
  if (!core) return null
  const parts = core.split('.').map((p) => Number.parseInt(p, 10))
  if (parts.some((n) => Number.isNaN(n))) return null
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0]
}

export function classifyBump(from: string, to: string): BumpKind | null {
  const a = parseVersionTriplet(from)
  const b = parseVersionTriplet(to)
  if (!a || !b) return null
  if (b[0] !== a[0]) return b[0] > a[0] ? 'major' : null
  if (b[1] !== a[1]) return b[1] > a[1] ? 'minor' : null
  if (b[2] !== a[2]) return b[2] > a[2] ? 'patch' : null
  return from.trim() === to.trim() ? 'current' : 'patch'
}

export function unitMinimalLevel(unit: RemediationUnit): string {
  let level = 'minor'
  for (const pkg of unit.direct_packages ?? []) {
    if (!pkg.advisories?.length) continue
    const target = pkg.min_safe_version
    if (!target) continue
    const bump = classifyBump(pkg.version, target)
    if (bump === 'major') {
      level = maxLevel(level, 'major')
    }
  }
  return level
}

const phaseLabels: Record<RemediationJob['state'], string> = {
  queued_prepare: 'Queued / waiting for isolated worker',
  preparing: 'Preparing / discovering committed modules and checking approved profile',
  awaiting_selection: 'Prepared / choose the packages and target versions',
  queued_generate: 'Queued / immutable draft selection accepted',
  generating: 'Generating / solving, relocking and verifying the complete selected graph',
  ready: 'Ready / all selected verification checks passed',
  failed: 'Failed / no verified artifact produced',
  cancelled: 'Cancelled / isolated execution stopped',
  expired: 'Expired / prepare a new draft',
}

export function useRemediationJob(options: {
  repoBase: ComputedRef<string>
  orgBase: ComputedRef<string>
  draftQuery: ComputedRef<string | undefined>
  syncDraftQuery: (id?: string) => Promise<void>
}) {
  const capabilities = ref<RemediationCapabilities>()
  const job = ref<RemediationJob>()
  const busyAction = ref<RemediationBusyAction>(null)
  const busy = computed(() => busyAction.value !== null)
  const error = ref('')
  const diff = ref('')
  const pullRequest = ref<{ number: number; html_url: string }>()

  const strategy = ref<RemediationStrategy>('minimal')
  const selected: Ref<Record<string, boolean>> = ref({})
  const levels: Ref<Record<string, string>> = ref({})
  const choices: Ref<Record<string, string>> = ref({})
  const versions: Ref<Record<string, string>> = ref({})
  const prereleases: Ref<Record<string, boolean>> = ref({})
  const versionImpacts: Ref<Record<string, PackageVersionImpact>> = ref({})
  const versionCache = ref<Record<string, RemediationVersionsResponse>>({})

  const modules = computed(() => job.value?.result.modules ?? [])
  const unresolvedModules = computed(() => {
    const resolved = new Set(job.value?.result.artifact?.units.map((unit) => unit.id) ?? [])
    return modules.value.filter((module) => !module.unit || !resolved.has(module.unit.id))
  })
  const selectedCount = computed(() => modules.value.filter((m) => m.unit && selected.value[m.unit.id]).length)
  const pending = computed(() => !!job.value && isRemediationPending(job.value.state))
  const verified = computed(() => !!job.value && isRemediationVerified(job.value))
  const canRetryFailed = computed(() => job.value?.state === 'failed' && modules.value.some((m) => !!m.unit))
  const patchURL = computed(() => `/api/v1${options.repoBase.value}/${encodeURIComponent(job.value?.id ?? '')}/patch`)
  const phaseLabel = computed(() => phaseLabels[job.value?.state ?? 'queued_prepare'])

  let pollTimer: ReturnType<typeof setTimeout> | undefined
  let alive = true
  let requestEpoch = 0

  function stopPolling() {
    if (pollTimer) {
      clearTimeout(pollTimer)
      pollTimer = undefined
    }
  }

  function vulnerableDirectPackages(unit: RemediationUnit): RemediationDirectPackage[] {
    const pkgs = unit.direct_packages ?? []
    const withAdv = pkgs.filter((p) => (p.advisories?.length ?? 0) > 0)
    if (withAdv.length > 0) return withAdv
    if ((unit.advisories?.length ?? 0) > 0) return []
    const hasExplicitAdvisoryArrays = pkgs.some((p) => Array.isArray(p.advisories))
    return hasExplicitAdvisoryArrays ? [] : pkgs
  }

  function initializeSelections() {
    for (const module of modules.value) {
      if (!module.unit) continue
      const unit = module.unit
      selected.value[unit.id] ??= true
      levels.value[unit.id] ??= unitMinimalLevel(unit)
      for (const pkg of unit.direct_packages ?? []) {
        const key = choiceID(unit.id, pkg.name)
        choices.value[key] ??= 'automatic'
        prereleases.value[key] ??= false
      }
    }
  }

  function applyStrategy(next: RemediationStrategy) {
    strategy.value = next
    const nextSelected: Record<string, boolean> = { ...selected.value }
    const nextLevels: Record<string, string> = { ...levels.value }
    const nextChoices: Record<string, string> = { ...choices.value }

    for (const module of modules.value) {
      if (!module.unit) continue
      const unit = module.unit
      const pkgs = vulnerableDirectPackages(unit)
      for (const pkg of unit.direct_packages ?? []) {
        nextChoices[choiceID(unit.id, pkg.name)] = 'automatic'
      }
      if (next === 'minimal') {
        nextSelected[unit.id] = true
        nextLevels[unit.id] = unitMinimalLevel(unit)
      } else if (next === 'conservative') {
        nextLevels[unit.id] = 'minor'
        if (pkgs.length === 0) {
          nextSelected[unit.id] = true
        } else {
          let anyActive = false
          for (const pkg of pkgs) {
            const key = choiceID(unit.id, pkg.name)
            const refVer = pkg.min_safe_version || pkg.recommended_version
            const bump = refVer ? classifyBump(pkg.version, refVer) : null
            if (bump === 'major') {
              nextChoices[key] = 'skip'
            } else {
              nextChoices[key] = 'automatic'
              anyActive = true
            }
          }
          nextSelected[unit.id] = anyActive
        }
      } else if (next === 'recommended') {
        nextSelected[unit.id] = true
        let unitLevel = 'minor'
        for (const pkg of pkgs) {
          const key = choiceID(unit.id, pkg.name)
          const bump = pkg.recommended_version ? classifyBump(pkg.version, pkg.recommended_version) : null
          if (pkg.can_select_version !== false && pkg.recommended_version && bump && bump !== 'current') {
            nextChoices[key] = 'gossip'
            if (bump === 'major') unitLevel = 'major'
          } else {
            nextChoices[key] = 'automatic'
          }
        }
        nextLevels[unit.id] = unitLevel
      }
    }

    selected.value = nextSelected
    levels.value = nextLevels
    choices.value = nextChoices
    versionImpacts.value = {}
  }

  async function fetchPackageVersions(unitID: string, pkgName: string, includePrereleases = false): Promise<RemediationVersionsResponse> {
    if (!job.value) throw new Error('No active draft loaded.')
    const cacheKey = `${job.value.id}:${unitID}:${pkgName}:${includePrereleases ? 'pre' : 'stable'}`
    const cached = versionCache.value[cacheKey]
    if (cached) return cached
    const data = await remediationApi.versions(options.repoBase.value, job.value.id, unitID, pkgName, includePrereleases)
    versionCache.value = { ...versionCache.value, [cacheKey]: data }
    return data
  }

  async function autoLoadDiffIfReady(epoch = requestEpoch) {
    if (!alive || !verified.value || diff.value || !job.value) return
    const targetID = job.value.id
    try {
      const text = await fetchPatchText()
      if (!alive || epoch !== requestEpoch || job.value?.id !== targetID) return
      diff.value = text
    } catch {
      // Summary cards remain visible; user can retry loading the diff explicitly.
    }
  }

  function schedulePoll() {
    stopPolling()
    if (!alive || !job.value || !isRemediationPending(job.value.state)) return
    const pollingID = job.value.id
    const pollingBase = options.repoBase.value
    const pollEpoch = requestEpoch
    pollTimer = setTimeout(async () => {
      try {
        const latest = await remediationApi.get(pollingBase, pollingID)
        if (!alive || pollEpoch !== requestEpoch || job.value?.id !== pollingID) return
        job.value = latest
        initializeSelections()
        await autoLoadDiffIfReady(pollEpoch)
        schedulePoll()
      } catch (e) {
        if (!alive || pollEpoch !== requestEpoch || job.value?.id !== pollingID) return
        if (e instanceof ApiError && e.status === 410 && job.value) {
          job.value.state = 'expired'
        }
        error.value = e instanceof Error ? e.message : 'Unable to refresh draft. Reload to retry.'
      }
    }, 2500)
  }

  async function perform(kind: Exclude<RemediationBusyAction, null>, action: () => Promise<void>) {
    busyAction.value = kind
    error.value = ''
    try {
      await action()
    } catch (e) {
      error.value = e instanceof Error ? e.message : 'Remediation request failed.'
    } finally {
      busyAction.value = null
    }
  }

  async function refreshCapabilities() {
    const epoch = requestEpoch
    const base = options.repoBase.value
    const caps = await remediationApi.capabilities(base)
    if (!alive || epoch !== requestEpoch || options.repoBase.value !== base) return
    capabilities.value = caps
  }

  async function loadInitial() {
    stopPolling()
    const epoch = ++requestEpoch
    await perform('load', async () => {
      await refreshCapabilities()
      if (!alive || epoch !== requestEpoch) return
      if (options.draftQuery.value) {
        const loaded = await remediationApi.get(options.repoBase.value, options.draftQuery.value)
        if (!alive || epoch !== requestEpoch) return
        job.value = loaded
        initializeSelections()
        await autoLoadDiffIfReady(epoch)
        schedulePoll()
      }
    })
  }

  async function prepare(input: { release_id?: string; target_branch?: string; maintenance_target: boolean; expected_head_sha?: string; fallback_registries?: Record<string, string> }) {
    stopPolling()
    const epoch = ++requestEpoch
    const base = options.repoBase.value
    await perform('prepare', async () => {
      diff.value = ''
      pullRequest.value = undefined
      strategy.value = 'minimal'
      selected.value = {}
      levels.value = {}
      choices.value = {}
      versions.value = {}
      prereleases.value = {}
      versionImpacts.value = {}
      versionCache.value = {}
      const prepared = await remediationApi.prepare(base, input)
      if (!alive || epoch !== requestEpoch || options.repoBase.value !== base) return
      job.value = prepared
      initializeSelections()
      await options.syncDraftQuery(prepared.id)
      if (!alive || epoch !== requestEpoch) return
      await autoLoadDiffIfReady(epoch)
      schedulePoll()
    })
  }

  async function generate() {
    if (!job.value) return
    await perform('generate', async () => {
      const units: RemediationSelection[] = []
      for (const module of modules.value) {
        const unit = module.unit
        if (!unit || !selected.value[unit.id]) continue
        const targets: VersionTarget[] = []
        let unitLevel = levels.value[unit.id] ?? 'minor'
        const vulnPkgs = vulnerableDirectPackages(unit)
        let activeVulnPkgCount = 0

        for (const pkg of unit.direct_packages ?? []) {
          const isVuln = (pkg.advisories?.length ?? 0) > 0 || vulnPkgs.some((vp) => vp.name === pkg.name)
          const key = choiceID(unit.id, pkg.name)
          const mode = choices.value[key]

          if (mode === 'skip') {
            targets.push({ name: pkg.name, mode: 'skip' })
            continue
          }
          if (isVuln) activeVulnPkgCount++

          if (pkg.can_select_version === false) continue
          if (mode === 'exact' || mode === 'gossip') {
            const version = mode === 'gossip' ? pkg.recommended_version : versions.value[key]?.trim()
            if (!version) throw new Error(`Choose an exact target for ${pkg.name}.`)
            const bump = classifyBump(pkg.version, version)
            if (bump && bump !== 'current') {
              unitLevel = maxLevel(unitLevel, bump)
            }
            const target: VersionTarget = { name: pkg.name, mode, version }
            if (mode === 'exact' && prereleases.value[key]) {
              target.allow_prerelease = true
            }
            if (mode === 'exact') {
              const impact = versionImpacts.value[key]
              if (impact?.introducedIDs.length) {
                throw new Error(`${pkg.name}@${version} introduces ${impact.introducedIDs.length} new CVE(s); choose a safer version.`)
              }
              if (impact?.remainingIDs.length) {
                target.allow_partial = true
              }
            }
            targets.push(target)
          }
        }
        if (vulnPkgs.length > 0 && activeVulnPkgCount === 0) {
          throw new Error(`Every vulnerable package in ${unit.manifest} is skipped; uncheck the module instead.`)
        }
        units.push({ id: unit.id, upgrade_level: unitLevel, version_targets: targets })
      }
      if (units.length === 0) {
        throw new Error('Select at least one module with an active package to remediate.')
      }
      job.value = await remediationApi.generate(options.repoBase.value, job.value!, units)
      schedulePoll()
    })
  }

  async function cancel() {
    if (!job.value) return
    await perform('cancel', async () => {
      await remediationApi.cancel(options.repoBase.value, job.value!.id)
      stopPolling()
      job.value = await remediationApi.get(options.repoBase.value, job.value!.id)
    })
  }

  async function fetchPatchText(): Promise<string> {
    const response = await fetch(patchURL.value, { credentials: 'same-origin', headers: { Accept: 'text/x-diff' } })
    if (!response.ok) {
      let msg = 'Verified patch is unavailable or expired.'
      try {
        const payload = await response.json() as { error?: { message?: string } | string }
        if (typeof payload.error === 'string' && payload.error) msg = payload.error
        else if (payload.error && typeof payload.error === 'object' && payload.error.message) msg = payload.error.message
      } catch {
        // Use fallback status message
      }
      throw new Error(msg)
    }
    return response.text()
  }

  async function loadDiff() {
    await perform('diff', async () => {
      diff.value = await fetchPatchText()
    })
  }

  async function downloadPatch() {
    await perform('download', async () => {
      const content = diff.value || await fetchPatchText()
      const blob = new Blob([content], { type: 'text/x-diff;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      try {
        const anchor = document.createElement('a')
        anchor.href = url
        anchor.download = `hibou-remediation-${job.value?.id.slice(0, 8) || 'patch'}.patch`
        document.body.appendChild(anchor)
        anchor.click()
        anchor.remove()
      } finally {
        URL.revokeObjectURL(url)
      }
    })
  }

  async function publish() {
    if (!job.value) return
    await perform('publish', async () => {
      pullRequest.value = await remediationApi.publish(options.repoBase.value, job.value!)
    })
  }

  async function saveConsent() {
    await perform('consent', async () => {
      await remediationApi.consent(options.orgBase.value, true)
      await refreshCapabilities()
    })
  }

  async function restart() {
    stopPolling()
    requestEpoch++
    job.value = undefined
    diff.value = ''
    error.value = ''
    strategy.value = 'minimal'
    selected.value = {}
    choices.value = {}
    versions.value = {}
    prereleases.value = {}
    levels.value = {}
    versionImpacts.value = {}
    versionCache.value = {}
    pullRequest.value = undefined
    await options.syncDraftQuery(undefined)
  }

  function resetRepoState() {
    stopPolling()
    requestEpoch++
    capabilities.value = undefined
    job.value = undefined
    diff.value = ''
    error.value = ''
    strategy.value = 'minimal'
    selected.value = {}
    choices.value = {}
    versions.value = {}
    prereleases.value = {}
    levels.value = {}
    versionImpacts.value = {}
    versionCache.value = {}
    pullRequest.value = undefined
  }

  if (getCurrentInstance()) {
    onUnmounted(() => {
      alive = false
      stopPolling()
    })
  }

  return {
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
    refreshCapabilities,
    prepare,
    generate,
    cancel,
    loadDiff,
    downloadPatch,
    publish,
    saveConsent,
    restart,
    resetRepoState,
  }
}
