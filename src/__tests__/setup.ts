import { createHmac, generateKeyPairSync } from 'node:crypto'
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, type JWTPayload } from 'jose'
import { mint, type IdentityClaims } from '@baseworks/auth/identity'
import { createApp } from '../app.js'
import { encodeSession } from '../lib/cookies.js'
import { realm, resetRealm } from '../lib/realm.js'
import type { OidcRouterOptions } from '../routes/oidc.js'

/**
 * The realm key every test app signs with (auth signs nothing without one
 * since 2.10). Generated once per test file, base64 of the PKCS#8 PEM as an
 * operator sets it.
 */
export const TEST_SIGNING_KEY = Buffer.from(
  generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'pem', type: 'pkcs8' }) as string,
).toString('base64')

/** The session cookie's own key: stable whatever signing key a test swaps in. */
export const SESSION_SECRET = 'test-session-secret-32-chars-long!'
// Set at import time: a test may build a cookie before createTestApp() runs,
// and the cookie's tag has to be keyed the same way the service will key it.
process.env['AUTH_SESSION_SECRET'] = SESSION_SECRET
process.env['AUTH_SIGNING_KEY'] ||= TEST_SIGNING_KEY
delete process.env['JWT_SECRET']
export const SESSION_COOKIE_NAME = 'oidc_session'

/** A token as this realm would mint it: for a test that needs a bearer auth accepts. */
export async function realmToken(claims: IdentityClaims, seconds = 3600): Promise<string> {
  const r = await realm()
  return mint(r.signing, claims, { issuer: r.issuer, audience: r.audience, expires_in_seconds: seconds })
}

/** The claims of a token this realm signed (ES256, its current key), or null. `iss`/`aud` are not checked. */
export async function verifyRealmToken(token: string): Promise<JWTPayload | null> {
  try {
    const r = await realm()
    if (decodeProtectedHeader(token).alg !== 'ES256') return null
    return (await jwtVerify(token, createLocalJWKSet(r.jwks), { algorithms: ['ES256'] })).payload
  } catch {
    return null
  }
}

// Simple in-memory KV that satisfies the KvClient interface used by cliRouter.
export class InMemoryKv {
  private store = new Map<string, string>()
  async get(key: string) { return this.store.get(key) ?? null }
  async set(key: string, value: string, _opts?: { ttl?: number }) { this.store.set(key, value); return this }
  async del(key: string) { this.store.delete(key); return this }
  async take(key: string) { const v = this.store.get(key) ?? null; this.store.delete(key); return v }
  _raw() { return this.store }
}

/**
 * A session cookie the service will accept: payload plus the HMAC tag, keyed
 * the way cookies.ts derives it from AUTH_SESSION_SECRET. A test that hand-rolled the
 * base64 would now be testing forgery, which is a different test (and there is
 * one).
 */
export function makeSessionCookie(data: Record<string, unknown>) {
  return encodeSession(data as never, { AUTH_SESSION_SECRET: SESSION_SECRET } as NodeJS.ProcessEnv)
}

/** The same payload with no tag — what an attacker can build unaided. */
export function makeForgedSessionCookie(data: Record<string, unknown>) {
  return Buffer.from(JSON.stringify(data), 'utf8').toString('base64url')
}

export async function createTestApp(opts: OidcRouterOptions = {}) {
  process.env['AUTH_SESSION_SECRET'] = SESSION_SECRET
  if (!process.env['AUTH_SIGNING_KEY']) {
    process.env['AUTH_SIGNING_KEY'] = TEST_SIGNING_KEY
    resetRealm()
  }
  process.env['APP_PUBLIC_URL'] = 'http://localhost'
  delete process.env['IAM_SERVICE_URL']

  const kv = new InMemoryKv()

  // The whole service, mounted as it runs: pages at the root, the API under
  // `/api`. A test asks for a path the way the process sees it, after the
  // gateway has replaced its prefix.
  const app = createApp({ dev: opts.dev, kv: kv as never })

  function req(method: string, path: string, o: {
    body?: unknown
    /** Sent verbatim — for a form post, whose body is not JSON. */
    rawBody?: string
    token?: string
    cookie?: string
    contentType?: string
  } = {}) {
    const headers: Record<string, string> = {}
    if (o.token) headers['Authorization'] = `Bearer ${o.token}`
    if (o.body !== undefined) headers['Content-Type'] = o.contentType ?? 'application/json'
    if (o.cookie) headers['Cookie'] = o.cookie
    const init: RequestInit = { method, headers }
    if (o.rawBody !== undefined) {
      headers['Content-Type'] = o.contentType ?? 'application/x-www-form-urlencoded'
      init.body = o.rawBody
    } else if (o.body !== undefined) {
      init.body = JSON.stringify(o.body)
    }
    return app.fetch(new Request(`http://localhost${path}`, init))
  }

  return {
    kv,
    /** A request built by hand, for a header the helpers do not set. */
    fetch: (request: Request) => app.fetch(request),
    get:  (path: string, o?: Parameters<typeof req>[2]) => req('GET', path, o),
    post: (path: string, body: unknown, o?: Omit<Parameters<typeof req>[2], 'body'>) =>
      req('POST', path, { body, ...o }),
    postForm: (path: string, form: string, o?: Omit<Parameters<typeof req>[2], 'body' | 'rawBody'>) =>
      req('POST', path, { rawBody: form, ...o }),
  }
}

/**
 * An HS256 JWT signed with `secret`: what a fake identity provider hands back
 * as its `id_token` in these tests, and what a 2.x realm minted with its shared
 * secret (refused since 2.10).
 */
export function hs256(claims: Record<string, unknown>, secret: string, seconds = 86400): string {
  const now = Math.floor(Date.now() / 1000)
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url')
  const head = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ iat: now, exp: now + seconds, ...claims })}`
  return `${head}.${createHmac('sha256', secret).update(head).digest('base64url')}`
}
