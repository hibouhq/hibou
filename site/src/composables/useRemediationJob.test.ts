import { afterEach, describe, expect, it, vi } from 'vitest'
import { computed } from 'vue'
import { choiceID, useRemediationJob } from './useRemediationJob'

afterEach(() => vi.unstubAllGlobals())

describe('useRemediationJob composable', () => {
  const setupComposable = () => {
    const syncDraftQuery = vi.fn(async () => {})
    const state = useRemediationJob({
      repoBase: computed(() => '/orgs/github/acme/repos/app/remediation'),
      orgBase: computed(() => '/orgs/github/acme/remediation'),
      draftQuery: computed(() => undefined),
      syncDraftQuery,
    })
    return { ...state, syncDraftQuery }
  }

  it('forwards allow_prerelease on exact targets and skips can_select_version=false packages', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: {
          available: true,
          reason: '',
          profile: 'node22',
          can_generate: true,
          generation_reason: '',
          can_consent: true,
          publication_available: false,
          publication_reason: 'consent required',
          maintenance_creation_available: false,
          maintenance_creation_reason: '',
          limits: [],
        },
      }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: {
          id: 'job-1',
          base_sha: 'a'.repeat(40),
          source_ref: 'main',
          target_branch: 'main',
          revision: 1,
          state: 'awaiting_selection',
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          result: {
            modules: [{
              manifest: 'package.json',
              unit: {
                id: 'root',
                manager: 'npm',
                manifest: 'package.json',
                lockfile: 'package-lock.json',
                vulns: ['CVE-2026-1'],
                upgrade_level: 'minor',
                direct_packages: [
                  { name: 'lodash', version: '4.17.20', can_select_version: true },
                  { name: 'locked-pkg', version: '1.0.0', can_select_version: false },
                ],
              },
            }],
          },
        },
      }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: { id: 'job-1', revision: 2, state: 'queued_generate', base_sha: 'a'.repeat(40), source_ref: 'main', target_branch: 'main', expires_at: new Date(Date.now() + 60_000).toISOString(), result: {} },
      }), { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)

    const c = setupComposable()
    await c.refreshCapabilities()
    await c.prepare({ target_branch: 'main', maintenance_target: false })

    c.selected.value.root = true
    c.levels.value.root = 'minor'
    c.choices.value[choiceID('root', 'lodash')] = 'exact'
    c.versions.value[choiceID('root', 'lodash')] = '4.17.22-rc.1'
    c.prereleases.value[choiceID('root', 'lodash')] = true
    c.choices.value[choiceID('root', 'locked-pkg')] = 'exact'
    c.versions.value[choiceID('root', 'locked-pkg')] = '9.9.9'

    await c.generate()

    const genCall = fetchMock.mock.calls[2]?.[1] as RequestInit
    expect(JSON.parse(genCall.body as string)).toEqual({
      revision: 1,
      units: [{
        id: 'root',
        upgrade_level: 'minor',
        version_targets: [{ name: 'lodash', mode: 'exact', version: '4.17.22-rc.1', allow_prerelease: true }],
      }],
    })
  })

  it('surfaces JSON error messages when downloading an unready patch', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: { message: 'patch expired' } }), { status: 409 })))
    const c = setupComposable()
    c.job.value = { id: 'job-2' } as never
    await c.downloadPatch()
    expect(c.error.value).toBe('patch expired')
  })

  it('saves consent via the org-level endpoint and resets on restart', async () => {
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(new Response(JSON.stringify({ data: { enabled: true } }), { status: 200 })))
    vi.stubGlobal('fetch', fetchMock)
    const c = setupComposable()
    await c.saveConsent()
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/orgs/github/acme/remediation/consent')
    expect(c.error.value).toBe('')

    c.error.value = 'old error'
    c.diff.value = 'diff --git'
    await c.restart()
    expect(c.job.value).toBeUndefined()
    expect(c.error.value).toBe('')
    expect(c.diff.value).toBe('')
    expect(c.syncDraftQuery).toHaveBeenCalledWith(undefined)
  })

  it('auto-selects eligible modules, defaults minor ceiling and automatic solver, and preloads diff when ready', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: {
          available: true,
          reason: '',
          profile: 'node22',
          can_generate: true,
          generation_reason: '',
          can_consent: true,
          publication_available: true,
          publication_reason: '',
          maintenance_creation_available: false,
          maintenance_creation_reason: '',
          limits: [],
        },
      }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: {
          id: 'job-auto',
          base_sha: 'b'.repeat(40),
          source_ref: 'refs/heads/main',
          target_branch: 'main',
          revision: 2,
          state: 'ready',
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          result: {
            modules: [{
              manifest: 'package.json',
              unit: {
                id: 'root',
                manager: 'npm',
                manifest: 'package.json',
                lockfile: 'package-lock.json',
                vulns: ['CVE-2026-1'],
                upgrade_level: 'patch',
                direct_packages: [
                  { name: 'axios', version: '1.6.2', recommended_version: '1.7.9', can_select_version: true },
                ],
              },
            }],
            artifact: {
              sha256: 'deadbeef',
              changes: [{ path: 'package.json', before_sha256: '1', after_sha256: '2' }],
              units: [{ id: 'root', updates: [{ name: 'axios', from: '1.6.2', to: '1.7.9' }] }],
              verification: [{ dependency_files_consistent: true, selected_vulns_addressed: true, no_introduced_vulns: true }],
            },
          },
        },
      }), { status: 200 }))
      .mockResolvedValueOnce(new Response('diff --git a/package.json b/package.json\n', { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)

    const c = useRemediationJob({
      repoBase: computed(() => '/orgs/github/acme/repos/app/remediation'),
      orgBase: computed(() => '/orgs/github/acme/remediation'),
      draftQuery: computed(() => 'job-auto'),
      syncDraftQuery: vi.fn(async () => {}),
    })
    await c.loadInitial()
    expect(c.selected.value.root).toBe(true)
    expect(c.levels.value.root).toBe('minor')
    expect(c.choices.value[choiceID('root', 'axios')]).toBe('automatic')
    expect(c.diff.value).toContain('diff --git a/package.json')
  })

  it('forwards explicit gossip version targets when selected by the user', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: {
          available: true,
          reason: '',
          profile: 'node22',
          can_generate: true,
          generation_reason: '',
          can_consent: true,
          publication_available: false,
          publication_reason: 'consent required',
          maintenance_creation_available: false,
          maintenance_creation_reason: '',
          limits: [],
        },
      }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: {
          id: 'job-gossip',
          base_sha: 'c'.repeat(40),
          source_ref: 'main',
          target_branch: 'main',
          revision: 1,
          state: 'awaiting_selection',
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          result: {
            modules: [{
              manifest: 'package.json',
              unit: {
                id: 'root',
                manager: 'npm',
                manifest: 'package.json',
                lockfile: 'package-lock.json',
                vulns: ['CVE-2026-1'],
                upgrade_level: 'patch',
                direct_packages: [
                  { name: 'axios', version: '1.6.2', recommended_version: '1.7.9', can_select_version: true },
                ],
              },
            }],
          },
        },
      }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: { id: 'job-gossip', revision: 2, state: 'queued_generate', base_sha: 'c'.repeat(40), source_ref: 'main', target_branch: 'main', expires_at: new Date(Date.now() + 60_000).toISOString(), result: {} },
      }), { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)

    const c = setupComposable()
    await c.refreshCapabilities()
    await c.prepare({ target_branch: 'main', maintenance_target: false })

    c.choices.value[choiceID('root', 'axios')] = 'gossip'
    await c.generate()

    const genCall = fetchMock.mock.calls[2]?.[1] as RequestInit
    expect(JSON.parse(genCall.body as string)).toEqual({
      revision: 1,
      units: [{
        id: 'root',
        upgrade_level: 'minor',
        version_targets: [{ name: 'axios', mode: 'gossip', version: '1.7.9' }],
      }],
    })
  })

  it('supports strategies, per-library skip targets, auto-ceiling, version caching, and retryable failures', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: {
          available: true, reason: '', profile: 'node26', can_generate: true, generation_reason: '',
          can_consent: true, publication_available: false, publication_reason: '',
          maintenance_creation_available: false, maintenance_creation_reason: '', limits: [],
        },
      }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: {
          id: 'job-ux',
          base_sha: 'd'.repeat(40),
          source_ref: 'main',
          target_branch: 'main',
          revision: 1,
          state: 'awaiting_selection',
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          result: {
            modules: [{
              manifest: 'worker/requirements.txt',
              unit: {
                id: 'worker/requirements.txt',
                manager: 'python',
                manifest: 'worker/requirements.txt',
                lockfile: '',
                vulns: ['CVE-REQ', 'CVE-URL'],
                upgrade_level: 'minor',
                direct_packages: [
                  { name: 'requests', version: '2.31.0', min_safe_version: '2.32.3', recommended_version: '2.32.3', can_select_version: true, advisories: [{ id: 'CVE-REQ', severity: 'MEDIUM' }] },
                  { name: 'urllib3', version: '2.0.6', min_safe_version: '2.5.0', recommended_version: '3.0.0', can_select_version: true, advisories: [{ id: 'CVE-URL', severity: 'HIGH' }] },
                ],
              },
            }],
          },
        },
      }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: {
          unit: 'worker/requirements.txt',
          package: 'urllib3',
          current: '2.0.6',
          versions: [{ version: '2.5.0', bump: 'minor', remaining_vulns: 0, fixes_selected: true, policy_decision: 'allow', minimal_fix: true }],
        },
      }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: {
          id: 'job-ux', revision: 2, state: 'failed', error: 'verify failed',
          base_sha: 'd'.repeat(40), source_ref: 'main', target_branch: 'main',
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          result: {
            modules: [{
              manifest: 'worker/requirements.txt',
              unit: {
                id: 'worker/requirements.txt',
                manager: 'python',
                manifest: 'worker/requirements.txt',
                lockfile: '',
                vulns: ['CVE-REQ', 'CVE-URL'],
                upgrade_level: 'minor',
                direct_packages: [
                  { name: 'requests', version: '2.31.0', min_safe_version: '2.32.3', can_select_version: true, advisories: [{ id: 'CVE-REQ', severity: 'MEDIUM' }] },
                  { name: 'urllib3', version: '2.0.6', min_safe_version: '2.5.0', can_select_version: true, advisories: [{ id: 'CVE-URL', severity: 'HIGH' }] },
                ],
              },
            }],
          },
        },
      }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: {
          id: 'job-ux', revision: 3, state: 'queued_generate',
          base_sha: 'd'.repeat(40), source_ref: 'main', target_branch: 'main',
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          result: {},
        },
      }), { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)

    const c = setupComposable()
    await c.refreshCapabilities()
    await c.prepare({ target_branch: 'main', maintenance_target: false })

    // Conservative strategy skips recommended major bumps only when min_safe requires major; test recommended strategy sets major ceiling.
    c.applyStrategy('recommended')
    expect(c.choices.value[choiceID('worker/requirements.txt', 'urllib3')]).toBe('gossip')
    expect(c.levels.value['worker/requirements.txt']).toBe('major')

    // Fetch versions is cached.
    const v1 = await c.fetchPackageVersions('worker/requirements.txt', 'urllib3', false)
    const v2 = await c.fetchPackageVersions('worker/requirements.txt', 'urllib3', false)
    expect(v1.versions[0]?.version).toBe('2.5.0')
    expect(v2).toStrictEqual(v1)
    expect(fetchMock).toHaveBeenCalledTimes(3)

    // Skip requests & pick exact urllib3 -> generates clean skip + auto ceiling.
    c.levels.value['worker/requirements.txt'] = 'patch'
    c.choices.value[choiceID('worker/requirements.txt', 'requests')] = 'skip'
    c.choices.value[choiceID('worker/requirements.txt', 'urllib3')] = 'exact'
    c.versions.value[choiceID('worker/requirements.txt', 'urllib3')] = '2.5.0'
    await c.generate()

    const genCall = fetchMock.mock.calls[3]?.[1] as RequestInit
    expect(JSON.parse(genCall.body as string)).toEqual({
      revision: 1,
      units: [{
        id: 'worker/requirements.txt',
        upgrade_level: 'minor',
        version_targets: [
          { name: 'requests', mode: 'skip' },
          { name: 'urllib3', mode: 'exact', version: '2.5.0' },
        ],
      }],
    })
    expect(c.canRetryFailed.value).toBe(true)
    expect(c.choices.value[choiceID('worker/requirements.txt', 'requests')]).toBe('skip')

    // Partial exact target forwards allow_partial=true and refuses introduced CVEs.
    c.versionImpacts.value[choiceID('worker/requirements.txt', 'urllib3')] = {
      remainingIDs: ['CVE-URL'],
      introducedIDs: ['CVE-NEW'],
    }
    await c.generate()
    expect(c.error.value).toContain('introduces 1 new CVE')

    c.versionImpacts.value[choiceID('worker/requirements.txt', 'urllib3')] = {
      remainingIDs: ['CVE-URL'],
      introducedIDs: [],
    }
    await c.generate()
    const partialCall = fetchMock.mock.calls[4]?.[1] as RequestInit
    expect(JSON.parse(partialCall.body as string)).toEqual({
      revision: 2,
      units: [{
        id: 'worker/requirements.txt',
        upgrade_level: 'minor',
        version_targets: [
          { name: 'requests', mode: 'skip' },
          { name: 'urllib3', mode: 'exact', version: '2.5.0', allow_partial: true },
        ],
      }],
    })
    expect(c.error.value).toBe('')
  })

  it('scopes recommended strategy to vulnerable direct packages and keeps transitive-only units in conservative', async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)

    const c = useRemediationJob({
      repoBase: computed(() => '/orgs/github/acme/repos/app/remediation'),
      orgBase: computed(() => '/orgs/github/acme/remediation'),
      draftQuery: computed(() => 'job-strat'),
      syncDraftQuery: vi.fn(async () => {}),
    })
    // capabilities + draft get
    fetchMock
      .mockResolvedValueOnce(new Response(JSON.stringify({ data: { available: true, can_generate: true, limits: [] } }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        data: {
          id: 'job-strat', revision: 1, state: 'awaiting_selection',
          base_sha: 'e'.repeat(40), source_ref: 'main', target_branch: 'main',
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          result: {
            modules: [
              {
                manifest: 'web/package.json',
                unit: {
                  id: 'web', manager: 'npm', manifest: 'web/package.json', lockfile: 'web/package-lock.json',
                  vulns: ['CVE-1'], upgrade_level: 'minor',
                  direct_packages: [
                    { name: 'axios', version: '1.6.2', recommended_version: '1.7.4', can_select_version: true, advisories: [{ id: 'CVE-1', severity: 'HIGH' }] },
                    { name: 'clean-pkg', version: '1.0.0', recommended_version: '2.0.0', can_select_version: true, advisories: [] },
                  ],
                },
              },
              {
                manifest: 'trans/package.json',
                unit: {
                  id: 'trans', manager: 'npm', manifest: 'trans/package.json', lockfile: 'trans/package-lock.json',
                  vulns: ['CVE-TRANS'], upgrade_level: 'minor',
                  advisories: [{ id: 'CVE-TRANS', severity: 'MEDIUM', via: 'deep@1.0.0' }],
                  direct_packages: [{ name: 'wrapper', version: '1.0.0', recommended_version: '2.0.0', can_select_version: true, advisories: [] }],
                },
              },
            ],
          },
        },
      }), { status: 200 }))

    await c.loadInitial()
    c.applyStrategy('recommended')
    expect(c.choices.value[choiceID('web', 'axios')]).toBe('gossip')
    expect(c.choices.value[choiceID('web', 'clean-pkg')]).toBe('automatic')
    expect(c.choices.value[choiceID('trans', 'wrapper')]).toBe('automatic')
    expect(c.levels.value.web).toBe('minor')

    c.applyStrategy('conservative')
    expect(c.selected.value.trans).toBe(true)
    expect(c.choices.value[choiceID('web', 'clean-pkg')]).toBe('automatic')
  })
})
