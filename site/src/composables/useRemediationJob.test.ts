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
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ data: { enabled: true } }), { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)
    const c = setupComposable()
    await c.saveConsent()
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/orgs/github/acme/remediation/consent')

    c.error.value = 'old error'
    c.diff.value = 'diff --git'
    await c.restart()
    expect(c.job.value).toBeUndefined()
    expect(c.error.value).toBe('')
    expect(c.diff.value).toBe('')
    expect(c.syncDraftQuery).toHaveBeenCalledWith(undefined)
  })
})
