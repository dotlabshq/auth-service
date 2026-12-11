/**
 * A signed client assertion (`private_key_jwt`, RFC 7523 §2.2): the one check,
 * used by OAuth's `/token` and by `/service-token`.
 *
 * The client signs a short JWT with its private key: `iss` = `sub` = its client
 * id, `aud` = this server, ES256. The server holds only public keys, so nothing
 * it stores can be used to speak for the client.
 */
import { decodeJwt, decodeProtectedHeader, importJWK, jwtVerify, errors, type JSONWebKeySet, type JWK } from 'jose'

export const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'

/** The client an assertion names (`sub`, else `iss`), read before it is verified: it says which key to verify with. */
export function assertedClient(assertion: string): string | null {
  try {
    const p = decodeJwt(assertion)
    const id = typeof p.sub === 'string' ? p.sub : typeof p.iss === 'string' ? p.iss : ''
    return id || null
  } catch {
    return null
  }
}

export interface AssertionRules {
  /** What `aud` may be: any one of these. */
  audience: string[]
  /** Refuse an assertion whose `exp` is further ahead than this many seconds. */
  max_lifetime_seconds?: number
  /** Require a `jti` (needed to refuse a replay). */
  require_jti?: boolean
  /** Seconds of clock difference allowed on `exp` and `nbf`. Default 0. */
  clock_tolerance_seconds?: number
}

export type AssertionReason =
  | 'assertion_invalid'
  | 'assertion_signature'
  | 'assertion_expired'
  | 'assertion_audience'
  | 'assertion_issuer'
  | 'assertion_lifetime'
  | 'assertion_no_jti'

export type AssertionCheck =
  | { ok: true; exp: number; jti?: string }
  | { ok: false; reason: AssertionReason }

/** A key's `kid` when it has one; keys without one are candidates for every assertion. */
function candidates(jwks: JSONWebKeySet, kid: string | undefined): JWK[] {
  const keys = (jwks.keys ?? []).filter((k) => k.kty === 'EC' && k.crv === 'P-256')
  if (!kid) return keys
  const named = keys.filter((k) => k.kid === kid)
  return named.length ? named : keys.filter((k) => !k.kid)
}

/**
 * Verify `assertion` as `client_id`'s, against that client's public keys.
 *
 * Each key is tried in turn (a client holds two while it replaces one); a
 * failed claim check ends the search, since it does not depend on the key.
 * Never throws.
 */
export async function verifyClientAssertion(
  assertion: string,
  client_id: string,
  jwks: JSONWebKeySet,
  rules: AssertionRules,
): Promise<AssertionCheck> {
  let kid: string | undefined
  try {
    const h = decodeProtectedHeader(assertion)
    if (h.alg !== 'ES256') return { ok: false, reason: 'assertion_invalid' }
    kid = typeof h.kid === 'string' ? h.kid : undefined
  } catch {
    return { ok: false, reason: 'assertion_invalid' }
  }
  const tolerance = rules.clock_tolerance_seconds ?? 0

  for (const jwk of candidates(jwks, kid)) {
    let key: Awaited<ReturnType<typeof importJWK>>
    try { key = await importJWK({ ...jwk, alg: 'ES256' }, 'ES256') } catch { continue }
    try {
      const { payload } = await jwtVerify(assertion, key, {
        issuer: client_id,
        subject: client_id,
        audience: rules.audience,
        algorithms: ['ES256'],
        requiredClaims: ['exp'],
        clockTolerance: tolerance,
      })
      const now = Math.floor(Date.now() / 1000)
      const exp = payload.exp!
      if (rules.max_lifetime_seconds !== undefined && exp - now > rules.max_lifetime_seconds + tolerance) {
        return { ok: false, reason: 'assertion_lifetime' }
      }
      const jti = typeof payload.jti === 'string' && payload.jti ? payload.jti : undefined
      if (rules.require_jti && (!jti || jti.length > 256)) return { ok: false, reason: 'assertion_no_jti' }
      return { ok: true, exp, ...(jti ? { jti } : {}) }
    } catch (err) {
      if (err instanceof errors.JWSSignatureVerificationFailed) continue
      if (err instanceof errors.JWTExpired) return { ok: false, reason: 'assertion_expired' }
      if (err instanceof errors.JWTClaimValidationFailed) {
        if (err.claim === 'aud') return { ok: false, reason: 'assertion_audience' }
        if (err.claim === 'iss' || err.claim === 'sub') return { ok: false, reason: 'assertion_issuer' }
      }
      return { ok: false, reason: 'assertion_invalid' }
    }
  }
  return { ok: false, reason: 'assertion_signature' }
}
