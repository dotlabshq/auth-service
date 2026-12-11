/**
 * Minting the realm's identity tokens, in one place.
 *
 * Three routes need a token — the OIDC callback (browser cookie), `/token`
 * (same JWT handed to a page) and `/approve` (CLI device flow) — and before
 * this they each reached for a shared secret themselves. One place means the
 * claim set and the algorithm cannot drift apart between them. ES256 only.
 */

import { mint as mintEs256, type IdentityType } from '@baseworks/auth/identity'
import { realm } from './realm.js'

export interface MintInput {
  sub: string
  type: IdentityType
  expires_in_seconds: number
  /** Audience of this token when it is not the realm's (an MCP access token: the MCP server's URL). */
  audience?: string
  /** Extra claims — a narrowed token's org and scope, for instance. */
  claims?: Record<string, unknown>
}

/**
 * Returns the signed token. The realm always has a signing key: `realm()`
 * throws without one, and the service does not start.
 */
export async function mintIdentityToken(input: MintInput): Promise<string> {
  const r = await realm()
  return mintEs256(
    r.signing,
    { sub: input.sub, type: input.type, ...(input.claims ?? {}) },
    { issuer: r.issuer, audience: input.audience ?? r.audience, expires_in_seconds: input.expires_in_seconds },
  )
}
