import { apiRequest } from './client'

export interface VersionTarget {
  name: string
  mode: 'exact' | 'gossip'
  version: string
  allow_prerelease?: boolean
}

export interface RemediationDirectPackage {
  name: string
  version: string
  recommended_version?: string
  can_select_version?: boolean
}

export interface RemediationUnit {
  id: string
  manager: string
  manifest: string
  lockfile: string
  vulns: string[]
  upgrade_level: 'patch' | 'minor' | 'major'
  direct_packages?: RemediationDirectPackage[]
  toolchain?: { id: string; fingerprint: string; node_version: string; npm_version: string }
}

export interface RemediationModule {
  manifest: string
  unit?: RemediationUnit
  unavailable?: string
}

export interface RemediationJob {
  id: string
  base_sha: string
  source_ref: string
  target_branch: string
  revision: number
  state: 'queued_prepare' | 'preparing' | 'awaiting_selection' | 'queued_generate' | 'generating' | 'ready' | 'failed' | 'cancelled' | 'expired'
  expires_at: string
  error?: string
  result: {
    unavailable?: string
    modules?: RemediationModule[]
    artifact?: {
      sha256: string
      changes: { path: string; before_sha256: string; after_sha256: string }[]
      units: { id: string; updates: { name: string; from: string; to: string }[]; toolchain?: RemediationUnit['toolchain'] }[]
      verification: { dependency_files_consistent: boolean; selected_vulns_addressed: boolean; no_introduced_vulns: boolean }[]
    }
  }
}

export interface RemediationCapabilities {
  available: boolean
  reason: string
  profile: string
  can_generate: boolean
  generation_reason: string
  can_consent: boolean
  publication_available: boolean
  publication_reason: string
  maintenance_creation_available: boolean
  maintenance_creation_reason: string
  limits: string[]
}

export interface RemediationSelection {
  id: string
  upgrade_level: string
  version_targets: VersionTarget[]
}

export interface MaintenanceMapping {
  id: string
  tag_pattern: string
  target_template: string
}

export interface MaintenanceSettings {
  allow_creation: boolean
  mappings: MaintenanceMapping[]
}

export interface MaintenanceSettingsResponse {
  settings: MaintenanceSettings
  can_configure: boolean
  branch_pr_consent: boolean
  creation_available: boolean
  creation_reason: string
}

export interface MaintenanceSource {
  release_id: string
  version: string
  tag: string
  sha: string
}

export interface MaintenanceSuggestion {
  mapping: MaintenanceMapping
  target_branch?: string
  can_create: boolean
  reason?: string
  evidence?: {
    source_tag: string
    source_sha: string
    tag_sha: string
    tag_confirmed: boolean
    target_branch: string
    exists: boolean
    head_sha?: string
    source_ancestor: boolean
  }
}

export interface MaintenanceSuggestions {
  source: MaintenanceSource
  suggestions: MaintenanceSuggestion[]
  reason: string
  creation_reason: string
}

export interface MaintenanceCreated {
  target_branch: string
  source_tag: string
  source_sha: string
  created: boolean
  reconciled: boolean
}

export function orgRemediationPath(provider: string, org: string): string {
  return `/orgs/${encodeURIComponent(provider)}/${encodeURIComponent(org)}/remediation`
}

export function remediationPath(provider: string, org: string, repo: string): string {
  return `/orgs/${encodeURIComponent(provider)}/${encodeURIComponent(org)}/repos/${encodeURIComponent(repo)}/remediation`
}

export function isRemediationPending(state: RemediationJob['state']): boolean {
  return ['queued_prepare', 'preparing', 'queued_generate', 'generating'].includes(state)
}

export function isRemediationVerified(job: RemediationJob): boolean {
  const artifact = job.result.artifact
  return job.state === 'ready' && !!artifact && artifact.changes.length > 0
    && artifact.verification.length > 0 && artifact.verification.length === artifact.units.length
    && artifact.verification.every((v) => v.dependency_files_consistent && v.selected_vulns_addressed && v.no_introduced_vulns)
}

async function remediationRequest<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await apiRequest<{ data: T }>(path, options)
  return response.data
}

export const remediationApi = {
  capabilities: (repoBase: string) => remediationRequest<RemediationCapabilities>(`${repoBase}/capabilities`),
  prepare: (repoBase: string, input: { release_id?: string; target_branch?: string; maintenance_target: boolean; expected_head_sha?: string }) =>
    remediationRequest<RemediationJob>(`${repoBase}/prepare`, { method: 'POST', body: JSON.stringify(input) }),
  get: (repoBase: string, id: string) => remediationRequest<RemediationJob>(`${repoBase}/${encodeURIComponent(id)}`),
  generate: (repoBase: string, job: RemediationJob, units: RemediationSelection[]) =>
    remediationRequest<RemediationJob>(`${repoBase}/${job.id}/generate`, { method: 'POST', body: JSON.stringify({ revision: job.revision, units }) }),
  cancel: (repoBase: string, id: string) =>
    remediationRequest<{ state: string }>(`${repoBase}/${id}/cancel`, { method: 'POST', body: '{}' }),
  publish: (repoBase: string, job: RemediationJob) =>
    remediationRequest<{ number: number; html_url: string }>(`${repoBase}/${job.id}/publish`, { method: 'POST', body: JSON.stringify({ revision: job.revision }) }),
  consent: (orgBase: string, enabled: boolean) =>
    remediationRequest<{ enabled: boolean }>(`${orgBase}/consent`, { method: 'PUT', body: JSON.stringify({ enabled }) }),
}

export const maintenanceApi = {
  settings: (orgBase: string) => remediationRequest<MaintenanceSettingsResponse>(`${orgBase}/maintenance-settings`),
  save: (orgBase: string, settings: MaintenanceSettings) =>
    remediationRequest<MaintenanceSettingsResponse>(`${orgBase}/maintenance-settings`, { method: 'PUT', body: JSON.stringify(settings) }),
  suggestions: (repoBase: string, release: string) =>
    remediationRequest<MaintenanceSuggestions>(`${repoBase}/maintenance-targets?release_id=${encodeURIComponent(release)}`),
  create: (repoBase: string, source: MaintenanceSource, suggestion: MaintenanceSuggestion) =>
    remediationRequest<MaintenanceCreated>(`${repoBase}/maintenance-targets`, {
      method: 'POST',
      body: JSON.stringify({
        release_id: source.release_id,
        mapping_id: suggestion.mapping.id,
        target_branch: suggestion.target_branch,
        source_tag: source.tag,
        source_sha: source.sha,
      }),
    }),
}
