import { afterEach, describe, expect, it, vi } from 'vitest'
import { isRemediationPending, isRemediationVerified, remediationApi, remediationPath } from './remediation'
import type { RemediationJob } from './remediation'

afterEach(() => vi.unstubAllGlobals())

describe('managed remediation state', () => {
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
  it('encodes repository routing coordinates', () => {
    expect(remediationPath('github', 'org/name', 'repo?x')).toBe('/orgs/github/org%2Fname/repos/repo%3Fx/remediation')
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
