import { describe, expect, it, vi } from 'vitest'
import { createSSRApp, h } from 'vue'
import { renderToString } from 'vue/server-renderer'

import type { FindingDetail } from '@/api/client'
import {
  cancelRevokeConfirmation,
  createSecretLifecycleState,
  requestRevokeConfirmation,
  runBlastRadiusSecret,
  runConfirmRevokeSecret,
  runValidateSecret,
} from '@/lib/secretLifecycle'
import SecretFindingDetails from './SecretFindingDetails.vue'

function sampleDetail(status = 'detected'): FindingDetail {
  return {
    finding: {
      id: 'vuln-secret-1',
      type: 'secret',
      snapshot_id: 'snap-1',
      title: 'GitHub Personal Access Token',
      description: 'Leaked GitHub token',
      primary_identifier_kind: 'rule',
      primary_identifier_value: 'kingfisher.github.1',
      severity: 'critical',
      status,
      detected_at: '2026-12-08T00:00:00Z',
      created_at: '2026-12-08T00:00:00Z',
      updated_at: '2026-12-08T00:00:00Z',
      fingerprint: 'fp-secret-1',
      scanner_name: 'kingfisher',
      file_path: 'config/env.ts',
      start_line: 12,
      secret_type: 'github-pat',
      commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
      author_email: 'dev@example.com',
      verified: false,
    },
    occurrences: [],
  }
}

async function render(props: Partial<InstanceType<typeof SecretFindingDetails>['$props']> = {}): Promise<string> {
  return renderToString(createSSRApp({
    render: () => h(SecretFindingDetails, {
      detail: sampleDetail(),
      provider: 'github',
      slug: 'acme',
      repoSlug: 'service',
      ...props,
    }),
  }))
}

describe('SecretFindingDetails', () => {
  it('renders live credential action buttons when repo context is present', async () => {
    const html = await render()
    expect(html).toContain('Live credential actions')
    expect(html).toContain('Validate live')
    expect(html).toContain('Inspect blast radius')
    expect(html).toContain('Revoke at provider')
    expect(html).toContain('Supply secret manually')
  })

  it('hides revoke action when secret finding is already resolved', async () => {
    const html = await render({ detail: sampleDetail('resolved') })
    expect(html).toContain('Live credential actions')
    expect(html).toContain('Validate live')
    expect(html).toContain('Inspect blast radius')
    expect(html).not.toContain('Revoke at provider')
  })

  it('omits live credential actions without repo context', async () => {
    const html = await render({ provider: undefined, slug: undefined, repoSlug: undefined })
    expect(html).not.toContain('Live credential actions')
  })
})

describe('secretLifecycle actions', () => {
  const params = { provider: 'github', slug: 'acme', repoSlug: 'service', vulnId: 'vuln-secret-1' }

  it('validates live without storing or leaking manualSecret', async () => {
    const state = createSecretLifecycleState()
    state.manualSecret = '  ghp_example_secret_123456  '
    const validateSecret = vi.fn().mockResolvedValue({
      data: { valid: true, status: 'Active Credential', outcome: 'active' },
    })

    await runValidateSecret(state, { validateSecret }, params)

    expect(validateSecret).toHaveBeenCalledWith(
      'github',
      'acme',
      'service',
      'vuln-secret-1',
      { secret: 'ghp_example_secret_123456' },
    )
    expect(state.validationResult).toEqual({ valid: true, status: 'Active Credential', outcome: 'active' })
    expect(state.manualSecret).toBe('')
    expect(state.busy).toBeNull()
  })

  it('inspects blast radius using bare-mirror extraction when manualSecret is blank', async () => {
    const state = createSecretLifecycleState()
    const blastRadiusSecret = vi.fn().mockResolvedValue({
      data: { provider: 'github', identity: 'svc-bot', risk: 'high', permissions: ['repo', 'read:org'] },
    })

    await runBlastRadiusSecret(state, { blastRadiusSecret }, params)

    expect(blastRadiusSecret).toHaveBeenCalledWith('github', 'acme', 'service', 'vuln-secret-1', {})
    expect(state.blastRadiusResult).toEqual({
      provider: 'github',
      identity: 'svc-bot',
      risk: 'high',
      permissions: ['repo', 'read:org'],
    })
  })

  it('gates revocation behind explicit confirmation and sends confirm: true only after confirming', async () => {
    const state = createSecretLifecycleState()
    const revokeSecretWithKingfisher = vi.fn().mockResolvedValue({
      data: { revoked: true, status: 'revoked', message: 'Token revoked' },
    })

    // Before confirmation is requested, confirming does nothing.
    await runConfirmRevokeSecret(state, { revokeSecretWithKingfisher }, params)
    expect(revokeSecretWithKingfisher).not.toHaveBeenCalled()

    requestRevokeConfirmation(state)
    expect(state.confirmingRevoke).toBe(true)
    expect(revokeSecretWithKingfisher).not.toHaveBeenCalled()

    cancelRevokeConfirmation(state)
    expect(state.confirmingRevoke).toBe(false)
    await runConfirmRevokeSecret(state, { revokeSecretWithKingfisher }, params)
    expect(revokeSecretWithKingfisher).not.toHaveBeenCalled()

    requestRevokeConfirmation(state)
    await runConfirmRevokeSecret(state, { revokeSecretWithKingfisher }, params)
    expect(revokeSecretWithKingfisher).toHaveBeenCalledWith(
      'github',
      'acme',
      'service',
      'vuln-secret-1',
      { confirm: true },
    )
    expect(state.confirmingRevoke).toBe(false)
    expect(state.revocationResult).toEqual({ revoked: true, status: 'revoked', message: 'Token revoked' })
  })
})
