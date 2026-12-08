import type {
  ApiResponse,
  SecretBlastRadiusResult,
  SecretRevocationResult,
  SecretValidationResult,
} from '@/api/client'

export interface SecretLifecycleClient {
  validateSecret(
    provider: string,
    slug: string,
    repoSlug: string,
    vulnId: string,
    body?: { secret?: string },
  ): Promise<ApiResponse<SecretValidationResult>>
  blastRadiusSecret(
    provider: string,
    slug: string,
    repoSlug: string,
    vulnId: string,
    body?: { secret?: string },
  ): Promise<ApiResponse<SecretBlastRadiusResult>>
  revokeSecretWithKingfisher(
    provider: string,
    slug: string,
    repoSlug: string,
    vulnId: string,
    body: { confirm: boolean; secret?: string },
  ): Promise<ApiResponse<SecretRevocationResult>>
}

export interface SecretLifecycleState {
  busy: 'validate' | 'blast_radius' | 'revoke' | null
  confirmingRevoke: boolean
  showManualSecret: boolean
  manualSecret: string
  actionError: string
  validationResult: SecretValidationResult | null
  blastRadiusResult: SecretBlastRadiusResult | null
  revocationResult: SecretRevocationResult | null
}

export function createSecretLifecycleState(): SecretLifecycleState {
  return {
    busy: null,
    confirmingRevoke: false,
    showManualSecret: false,
    manualSecret: '',
    actionError: '',
    validationResult: null,
    blastRadiusResult: null,
    revocationResult: null,
  }
}

export function secretRequestBody(manualSecret: string): { secret?: string } {
  const trimmed = manualSecret.trim()
  return trimmed ? { secret: trimmed } : {}
}

export function requestRevokeConfirmation(state: SecretLifecycleState): void {
  state.actionError = ''
  state.confirmingRevoke = true
}

export function cancelRevokeConfirmation(state: SecretLifecycleState): void {
  state.confirmingRevoke = false
}

export async function runValidateSecret(
  state: SecretLifecycleState,
  client: Pick<SecretLifecycleClient, 'validateSecret'>,
  params: { provider: string; slug: string; repoSlug: string; vulnId: string },
): Promise<void> {
  if (state.busy) return
  state.busy = 'validate'
  state.actionError = ''
  try {
    const res = await client.validateSecret(
      params.provider,
      params.slug,
      params.repoSlug,
      params.vulnId,
      secretRequestBody(state.manualSecret),
    )
    state.validationResult = res.data
  } catch (err) {
    state.actionError = err instanceof Error ? err.message : 'Live validation failed'
  } finally {
    state.manualSecret = ''
    state.busy = null
  }
}

export async function runBlastRadiusSecret(
  state: SecretLifecycleState,
  client: Pick<SecretLifecycleClient, 'blastRadiusSecret'>,
  params: { provider: string; slug: string; repoSlug: string; vulnId: string },
): Promise<void> {
  if (state.busy) return
  state.busy = 'blast_radius'
  state.actionError = ''
  try {
    const res = await client.blastRadiusSecret(
      params.provider,
      params.slug,
      params.repoSlug,
      params.vulnId,
      secretRequestBody(state.manualSecret),
    )
    state.blastRadiusResult = res.data
  } catch (err) {
    state.actionError = err instanceof Error ? err.message : 'Blast radius inspection failed'
  } finally {
    state.manualSecret = ''
    state.busy = null
  }
}

export async function runConfirmRevokeSecret(
  state: SecretLifecycleState,
  client: Pick<SecretLifecycleClient, 'revokeSecretWithKingfisher'>,
  params: { provider: string; slug: string; repoSlug: string; vulnId: string },
): Promise<void> {
  if (!state.confirmingRevoke || state.busy) return
  state.busy = 'revoke'
  state.actionError = ''
  try {
    const res = await client.revokeSecretWithKingfisher(
      params.provider,
      params.slug,
      params.repoSlug,
      params.vulnId,
      {
        confirm: true,
        ...secretRequestBody(state.manualSecret),
      },
    )
    state.revocationResult = res.data
    state.confirmingRevoke = false
  } catch (err) {
    state.actionError = err instanceof Error ? err.message : 'Revocation failed'
  } finally {
    state.manualSecret = ''
    state.busy = null
  }
}
