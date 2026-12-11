/**
 * Which public keys speak for which service at `/service-token` (method B,
 * `private_key_jwt`; ADR 0013 D4).
 *
 *   AUTH_SERVICE_KEYS=billing=<key>;stripe-service=<key>,<key>
 *
 * `<client id>=<key>[,<key>]`, clients separated by `;` or a newline. A key is
 * the service's EC P-256 public key, SPKI PEM, base64-encoded as a whole (the
 * same encoding as `AUTH_RETIRED_PUBLIC_KEYS`): base64 has no `;`, `,` or
 * newline, so the value survives an environment variable, a Kubernetes Secret
 * and a CI variable. One key per client, two while it is being replaced. The
 * keys are public: they may sit in plain configuration.
 *
 * `pnpm --filter @dotlabshq/auth-service keygen service <client id>` prints a
 * pair: the private half for the service (`SERVICE_PRIVATE_KEY`), the public
 * half as an entry of this list.
 *
 * A malformed value stops the service at boot (`createApp`), as
 * `AUTH_SERVICE_AUDIENCES` does: a key that silently failed to load would
 * lock a service out in production, and one silently attached to the wrong
 * client would let another service in.
 */
import { createHash, createPublicKey } from 'node:crypto'
import type { JSONWebKeySet, JWK } from 'jose'

/** RFC 7638 thumbprint of an EC key, as the client computes it for its `kid`. */
export function ecThumbprint(jwk: { crv: string; x: string; y: string }): string {
  return createHash('sha256').update(JSON.stringify({ crv: jwk.crv, kty: 'EC', x: jwk.x, y: jwk.y })).digest('base64url')
}

function loadKey(b64: string, id: string, bad: (why: string) => Error): JWK {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) throw bad(`a key of ${id} is not base64`)
  const pem = Buffer.from(b64, 'base64').toString('utf8')
  if (!pem.includes('-----BEGIN PUBLIC KEY-----')) throw bad(`a key of ${id} is not an SPKI PEM public key`)
  let jwk: JWK
  try {
    const key = createPublicKey(pem)
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('not P-256')
    jwk = key.export({ format: 'jwk' }) as JWK
  } catch {
    throw bad(`a key of ${id} is not an EC P-256 public key`)
  }
  const { crv, x, y } = jwk as { crv: string; x: string; y: string }
  return { kty: 'EC', crv, x, y, alg: 'ES256', use: 'sig', kid: ecThumbprint({ crv, x, y }) }
}

const CLIENT_ID = /^[A-Za-z0-9._-]{1,64}$/

let cache: { raw: string; keys: Map<string, JSONWebKeySet> } | undefined

export function serviceKeys(env: NodeJS.ProcessEnv = process.env): Map<string, JSONWebKeySet> {
  const raw = env['AUTH_SERVICE_KEYS'] ?? ''
  if (cache?.raw === raw) return cache.keys
  const out = new Map<string, JSONWebKeySet>()
  const bad = (why: string) => new Error(`AUTH_SERVICE_KEYS: ${why}; expected <client id>=<base64 SPKI PEM>[,<key>][;<client id>=…]`)
  for (const entry of raw.split(/[;\n]/).map((s) => s.trim()).filter(Boolean)) {
    // The first `=` ends the client id; base64 padding is `=` too.
    const at = entry.indexOf('=')
    const id = at > 0 ? entry.slice(0, at).trim() : ''
    // A client id is short and plain. Anything else is a malformed entry, most
    // often a key with no `<client id>=` before it (its padding is then the
    // first `=`), and the message must not repeat it.
    if (!CLIENT_ID.test(id)) throw bad('an entry is not <client id>=<keys> (a client id is 1 to 64 of A-Z a-z 0-9 . _ -)')
    if (out.has(id)) throw bad(`${id} appears twice`)
    const keys = entry.slice(at + 1).split(',').map((s) => s.trim()).filter(Boolean)
    if (!keys.length) throw bad(`${id} has no key`)
    if (keys.length > 2) throw bad(`${id} has more than two keys`)
    out.set(id, { keys: keys.map((k) => loadKey(k, id, bad)) })
  }
  cache = { raw, keys: out }
  return out
}
