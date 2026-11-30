import { afterEach, describe, expect, it, vi } from 'vitest'
import { isRemediationPending, isRemediationVerified, maintenanceApi, orgRemediationPath, remediationApi, remediationPath } from './remediation'
import type { RemediationJob } from './remediation'

afterEach(() => vi.unstubAllGlobals())

describe('managed remediation & maintenance API', () => {
  it('unwraps the real API data envelope', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ data: { id: 'draft', state: 'preparing' } }), { status: 200 })))
    const job = await remediationApi.get('/remediation', 'draft')
    expect(job.id).toBe('draft')
    expect(job.state).toBe('preparing')
  })

  it('preserves the server-selected toolchain without sending executable settings', async () => {
    const toolchain = { id: 'node20', fingerprint: 'approved-profile-digest', node_version: 'v20.19.0', npm_version: '10.8.2' }
    const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({
      data: { id: 'draft', state: 'awaiting_selection', revision: 1, result: { modules: [{ manifest: 'package.json', unit: { id: '.', toolchain } }] } },
    }), { status: 200 }))
    vi.stubGlobal('fetch', fetch)
    const job = await remediationApi.get('/remediation', 'draft')
    expect(job.result.modules?.[0]?.unit?.toolchain).toEqual(toolchain)
    fetch.mockResolvedValue(new Response(JSON.stringify({ data: { ...job, state: 'queued_generate' } }), { status: 200 }))
    await remediationApi.generate('/remediation', job, [{ id: '.', upgrade_level: 'patch', version_targets: [] }])
    const options = fetch.mock.calls[1]?.[1] as RequestInit
    expect(JSON.parse(options.body as string)).toEqual({
      revision: 1, units: [{ id: '.', upgrade_level: 'patch', version_targets: [] }],
    })
  })

  it('encodes org and repository routing coordinates separately', () => {
    expect(orgRemediationPath('github', 'org/name')).toBe('/orgs/github/org%2Fname/remediation')
    expect(remediationPath('github', 'org/name', 'repo?x')).toBe('/orgs/github/org%2Fname/repos/repo%3Fx/remediation')
  })

  it('sends org-level consent and maintenance settings to org paths', async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({ data: { enabled: true } }), { status: 200 }))
    vi.stubGlobal('fetch', fetch)
    const orgBase = orgRemediationPath('github', 'acme')
    await remediationApi.consent(orgBase, true)
    expect(fetch).toHaveBeenCalledWith('/api/v1/orgs/github/acme/remediation/consent', expect.objectContaining({ method: 'PUT' }))

    fetch.mockResolvedValue(new Response(JSON.stringify({ data: { settings: { allow_creation: false, mappings: [] }, can_configure: true, branch_pr_consent: true, creation_available: false, creation_reason: 'disabled' } }), { status: 200 }))
    await maintenanceApi.save(orgBase, { allow_creation: false, mappings: [] })
    expect(fetch).toHaveBeenCalledWith('/api/v1/orgs/github/acme/remediation/maintenance-settings', expect.objectContaining({ method: 'PUT' }))
  })

  it('creates only the explicitly confirmed mapped release target', async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({ data: { target_branch: 'release/1.2', source_sha: 'abc', created: true, reconciled: false } }), { status: 200 }))
    vi.stubGlobal('fetch', fetch)
    const result = await maintenanceApi.create('/remediation', { release_id: 'release', version: '1.2.3', tag: 'v1.2.3', sha: 'abc' }, {
      mapping: { id: 'line', tag_pattern: 'v1.2.*', target_template: 'release/{major}.{minor}' },
      target_branch: 'release/1.2', can_create: true,
    })
    expect(result.created).toBe(true)
    expect(fetch).toHaveBeenCalledWith('/api/v1/remediation/maintenance-targets', expect.objectContaining({
      method: 'POST',
      body: JSON.stringify({ release_id: 'release', mapping_id: 'line', target_branch: 'release/1.2', source_tag: 'v1.2.3', source_sha: 'abc' }),
    }))
  })

  it('fetches release-scoped suggestions without guessing a branch', async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({ data: { suggestions: [], reason: 'No mappings' } }), { status: 200 }))
    vi.stubGlobal('fetch', fetch)
    const response = await maintenanceApi.suggestions('/remediation', 'release/id')
    expect(response.suggestions).toEqual([])
    expect(fetch).toHaveBeenCalledWith('/api/v1/remediation/maintenance-targets?release_id=release%2Fid', expect.anything())
  })

  it('polls only durable in-flight phases', () => {
    expect(isRemediationPending('generating')).toBe(true)
    expect(isRemediationPending('awaiting_selection')).toBe(false)
    expect(isRemediationPending('failed')).toBe(false)
  })

  it('never exposes success for a failed or partially verified artifact', () => {
    const job = {
      state: 'ready',
      result: { artifact: { changes: [{ path: 'package-lock.json' }], units: [{ id: '.' }], verification: [{ dependency_files_consistent: true, selected_vulns_addressed: true, no_introduced_vulns: false }] } },
    } as RemediationJob
    expect(isRemediationVerified(job)).toBe(false)
    job.result.artifact!.verification[0]!.no_introduced_vulns = true
    expect(isRemediationVerified(job)).toBe(true)
    job.state = 'failed'
    expect(isRemediationVerified(job)).toBe(false)
  })
})
