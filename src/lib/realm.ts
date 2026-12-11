/**
 * The realm's signing identity: one key pair, one issuer, one audience.
 *
 * auth-service is the only issuer in a realm. Everyone else verifies with the
 * public key served at /.well-known/jwks.json and cannot mint anything — which
 * is the difference from the shared HMAC secret this replaces, where every
 * service holding the secret could also issue tokens, including tokens claiming
 * to be another user.
 *
 * Configuration:
 *
 *   AUTH_SIGNING_KEY          EC P-256 private key, PKCS#8 PEM or base64 of it.
 *                             Required: auth refuses to start without it (3.0 of
 *                             @baseworks/auth and auth 2.10 removed the shared
 *                             HS256 secret, ADR 0013 D1/D7)
 *   AUTH_SIGNING_KID          override the derived key id (rarely needed)
 *   AUTH_RETIRED_PUBLIC_KEYS  comma/newline separated SPKI PEMs, still published
 *   AUTH_ISSUER               defaults to APP_PUBLIC_URL
 *   AUTH_AUDIENCE             realm name; defaults to the issuer's hostname
 *
 * Generate a key pair with:
 *   pnpm --filter @dotlabshq/auth-service keygen
 */

import { loadPublicKey, loadSigningKey, jwks, type SigningKey } from '@baseworks/auth/identity'
import type { JSONWebKeySet } from 'jose'

export interface Realm {
  signing: SigningKey
  jwks: JSONWebKeySet
  issuer: string
  audience: string
}

export const NO_SIGNING_KEY = 'AUTH_SIGNING_KEY is not set: auth-service signs every token with it and has no other way to sign. Generate one with `pnpm --filter @dotlabshq/auth-service keygen`.'

let cached: Realm | undefined

function splitKeys(raw: string): string[] {
  // PEM blocks contain newlines themselves, so only split on commas or on blank
  // lines between blocks — splitting on every newline would shred the PEM.
  return raw
    .split(/,|\n\s*\n/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export async function realm(env: NodeJS.ProcessEnv = process.env): Promise<Realm> {
  if (cached) return cached

  const issuer = (env['AUTH_ISSUER'] ?? env['APP_PUBLIC_URL'] ?? '').replace(/\/+$/, '')
  const audience = env['AUTH_AUDIENCE'] ?? hostnameOf(issuer)

  // `||`: a variable left empty in a .env file is unset, not a key.
  const privateKey = env['AUTH_SIGNING_KEY'] || ''
  if (!privateKey) throw new Error(NO_SIGNING_KEY)

  const signing = await loadSigningKey(privateKey, env['AUTH_SIGNING_KID'])
  const retired = await Promise.all(
    splitKeys(env['AUTH_RETIRED_PUBLIC_KEYS'] ?? '').map((pem) => loadPublicKey(pem)),
  )

  cached = {
    signing,
    jwks: jwks(signing, retired),
    issuer,
    audience,
  }
  console.log(
    `[realm] signing ES256 as ${issuer} (aud ${audience}), kid ${signing.kid}` +
      (retired.length ? `, ${retired.length} retired key(s) still published` : ''),
  )
  return cached
}

function hostnameOf(url: string): string {
  try {
    return new URL(url).hostname
  } catch {
    return url || 'realm'
  }
}

/** Tests reconfigure the environment between cases. */
export function resetRealm(): void {
  cached = undefined
}
