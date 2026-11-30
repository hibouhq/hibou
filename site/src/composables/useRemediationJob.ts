import { computed, getCurrentInstance, onUnmounted, ref } from 'vue'
import type { ComputedRef, Ref } from 'vue'
import { ApiError } from '@/api/client'
import { isRemediationPending, isRemediationVerified, remediationApi } from '@/api/remediation'
import type { RemediationCapabilities, RemediationJob, RemediationSelection, VersionTarget } from '@/api/remediation'

export type RemediationBusyAction = 'load' | 'prepare' | 'generate' | 'cancel' | 'publish' | 'consent' | 'diff' | 'download' | null

export const choiceID = (unit: string, pkg: string) => JSON.stringify([unit, pkg])

const phaseLabels: Record<RemediationJob['state'], string> = {
  queued_prepare: 'Queued / waiting for isolated worker',
  preparing: 'Preparing / discovering committed modules and checking approved profile',
  awaiting_selection: 'Prepared / choose the modules to resolve',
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

  const selected: Ref<Record<string, boolean>> = ref({})
  const levels: Ref<Record<string, string>> = ref({})
  const choices: Ref<Record<string, string>> = ref({})
  const versions: Ref<Record<string, string>> = ref({})
  const prereleases: Ref<Record<string, boolean>> = ref({})

  const modules = computed(() => job.value?.result.modules ?? [])
  const unresolvedModules = computed(() => {
    const resolved = new Set(job.value?.result.artifact?.units.map((unit) => unit.id) ?? [])
    return modules.value.filter((module) => !module.unit || !resolved.has(module.unit.id))
  })
  const selectedCount = computed(() => modules.value.filter((m) => m.unit && selected.value[m.unit.id]).length)
  const pending = computed(() => !!job.value && isRemediationPending(job.value.state))
  const verified = computed(() => !!job.value && isRemediationVerified(job.value))
  const patchURL = computed(() => `/api/v1${options.repoBase.value}/${encodeURIComponent(job.value?.id ?? '')}/patch`)
  const phaseLabel = computed(() => phaseLabels[job.value?.state ?? 'queued_prepare'])

  let pollTimer: ReturnType<typeof setTimeout> | undefined
  let alive = true

  function stopPolling() {
    if (pollTimer) {
      clearTimeout(pollTimer)
      pollTimer = undefined
    }
  }

  function initializeSelections() {
    for (const module of modules.value) {
      if (!module.unit) continue
      const unit = module.unit
      selected.value[unit.id] ??= false
      levels.value[unit.id] ??= unit.upgrade_level ?? 'patch'
      for (const pkg of unit.direct_packages ?? []) {
        const key = choiceID(unit.id, pkg.name)
        choices.value[key] ??= 'automatic'
        prereleases.value[key] ??= false
      }
    }
  }

  function schedulePoll() {
    stopPolling()
    if (!alive || !job.value || !isRemediationPending(job.value.state)) return
    const pollingID = job.value.id
    const pollingBase = options.repoBase.value
    pollTimer = setTimeout(async () => {
      try {
        const latest = await remediationApi.get(pollingBase, pollingID)
        if (!alive || job.value?.id !== pollingID) return
        job.value = latest
        initializeSelections()
        schedulePoll()
      } catch (e) {
        if (!alive) return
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
    capabilities.value = await remediationApi.capabilities(options.repoBase.value)
  }

  async function loadInitial() {
    stopPolling()
    await perform('load', async () => {
      await refreshCapabilities()
      if (options.draftQuery.value) {
        job.value = await remediationApi.get(options.repoBase.value, options.draftQuery.value)
        initializeSelections()
        schedulePoll()
      }
    })
  }

  async function prepare(input: { release_id?: string; target_branch?: string; maintenance_target: boolean; expected_head_sha?: string }) {
    await perform('prepare', async () => {
      diff.value = ''
      pullRequest.value = undefined
      selected.value = {}
      levels.value = {}
      choices.value = {}
      versions.value = {}
      prereleases.value = {}
      job.value = await remediationApi.prepare(options.repoBase.value, input)
      await options.syncDraftQuery(job.value.id)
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
        for (const pkg of unit.direct_packages ?? []) {
          if (pkg.can_select_version === false) continue
          const key = choiceID(unit.id, pkg.name)
          const mode = choices.value[key]
          if (mode === 'exact' || mode === 'gossip') {
            const version = mode === 'gossip' ? pkg.recommended_version : versions.value[key]?.trim()
            if (!version) throw new Error(`Choose an exact target for ${pkg.name}.`)
            const target: VersionTarget = { name: pkg.name, mode, version }
            if (mode === 'exact' && prereleases.value[key]) {
              target.allow_prerelease = true
            }
            targets.push(target)
          }
        }
        units.push({ id: unit.id, upgrade_level: levels.value[unit.id] ?? 'patch', version_targets: targets })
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
    job.value = undefined
    diff.value = ''
    error.value = ''
    selected.value = {}
    choices.value = {}
    versions.value = {}
    prereleases.value = {}
    levels.value = {}
    pullRequest.value = undefined
    await options.syncDraftQuery(undefined)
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
  }
}
