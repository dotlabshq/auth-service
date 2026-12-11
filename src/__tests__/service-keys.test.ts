/**
 * Method B at `/service-token` (workspace ADR 0013 D4): a service proves who it
 * is with a signed assertion (`private_key_jwt`), checked against the public
 * keys in `AUTH_SERVICE_KEYS`. And the parsing of that setting.
 */
import { execFileSync } from 'node:child_process'
import { generateKeyPairSync, randomUUID } from 'node:crypto'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Hono } from 'hono'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { SignJWT, calculateJwkThumbprint, decodeJwt, exportJWK, importPKCS8, importSPKI, type JWK } from 'jose'
import { verifier } from '@baseworks/auth/identity'
import { serviceTokens } from '@baseworks/auth/service-token'
import { createApp } from '../app.js'
import { realm, resetRealm } from '../lib/realm.js'
import { resetReplay } from '../lib/replay.js'
import { serviceKeys } from '../lib/service-keys.js'
import { tokensRouter } from '../routes/tokens.js'
import { InMemoryKv, TEST_SIGNING_KEY, hs256 } from './setup.js'

const ISSUER = 'https://auth.example.test/v1/auth'
const ORIGIN = 'https://auth.example.test'
const ENDPOINT = `${ORIGIN}/v1/auth/service-token`
const AUDIENCE = 'example-realm'
const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
const KEYS = ['AUTH_SIGNING_KEY', 'AUTH_ISSUER', 'AUTH_AUDIENCE', 'APP_PUBLIC_URL', 'AUTH_SERVICE_CLIENTS', 'AUTH_SERVICE_KEYS', 'AUTH_SERVICE_AUDIENCES', 'AUTH_AUDIT', 'JWT_SECRET'] as const
const saved: Record<string, string | undefined> = {}

interface Pair { pkcs8: string; spki: string; b64private: string; b64public: string }

function pair(curve: 'P-256' | 'P-384' = 'P-256'): Pair {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: curve })
  const pkcs8 = privateKey.export({ format: 'pem', type: 'pkcs8' }) as string
  const spki = publicKey.export({ format: 'pem', type: 'spki' }) as string
  return { pkcs8, spki, b64private: Buffer.from(pkcs8).toString('base64'), b64public: Buffer.from(spki).toString('base64') }
}

const billing = pair()
const billingNext = pair()
const stranger = pair()

/** An assertion as a service signs it, with any part overridden. */
async function assertion(o: { key?: Pair; iss?: string; sub?: string; aud?: string | string[]; exp?: number; jti?: string | null; kid?: string; alg?: string } = {}): Promise<string> {
  const now = Math.floor(Date.now() / 1000)
  const key = await importPKCS8((o.key ?? billing).pkcs8, 'ES256')
  const payload: Record<string, unknown> = {
    iss: o.iss ?? 'billing', sub: o.sub ?? 'billing', aud: o.aud ?? ISSUER, iat: now, exp: o.exp ?? now + 60,
    ...(o.jti === null ? {} : { jti: o.jti ?? randomUUID() }),
  }
  return new SignJWT(payload).setProtectedHeader({ alg: 'ES256', ...(o.kid ? { kid: o.kid } : {}) }).sign(key)
}

function app() {
  const a = new Hono()
  a.route('/', tokensRouter())
  return a
}

const post = (body: unknown, a = app()) =>
  a.request('/service-token', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })

const withAssertion = async (jwt: string | Promise<string>, extra: Record<string, unknown> = {}) =>
  post({ client_assertion_type: ASSERTION_TYPE, client_assertion: await jwt, ...extra })

/** The audit lines written while `fn` ran. */
async function audited(fn: () => Promise<unknown>): Promise<Array<Record<string, string>>> {
  const lines: string[] = []
  const spy = vi.spyOn(process.stdout, 'write').mockImplementation(((chunk: unknown) => { lines.push(String(chunk)); return true }) as never)
  try { await fn() } finally { spy.mockRestore() }
  return lines.join('').split('\n').filter(Boolean).flatMap((l) => { try { const o = JSON.parse(l); return o?.audit === 1 ? [o] : [] } catch { return [] } })
}

async function claimsOf(res: Response) {
  const { token } = (await res.json()) as { token: string }
  const r = await realm()
  return verifier({ jwks: r.jwks, issuer: ISSUER })(token)
}

beforeEach(() => {
  for (const k of KEYS) saved[k] = process.env[k]
  process.env['AUTH_SIGNING_KEY'] = TEST_SIGNING_KEY
  process.env['AUTH_ISSUER'] = ISSUER
  process.env['AUTH_AUDIENCE'] = AUDIENCE
  process.env['APP_PUBLIC_URL'] = ORIGIN
  process.env['AUTH_SERVICE_KEYS'] = `billing=${billing.b64public}`
  delete process.env['AUTH_SERVICE_CLIENTS']
  delete process.env['AUTH_SERVICE_AUDIENCES']
  delete process.env['AUTH_AUDIT']
  delete process.env['JWT_SECRET']
  resetRealm()
  resetReplay()
})

afterEach(() => {
  for (const k of KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k] }
  resetRealm()
  resetReplay()
  vi.restoreAllMocks()
})

// ─── AUTH_SERVICE_KEYS ───────────────────────────────────────────────────────

describe('AUTH_SERVICE_KEYS', () => {
  const parse = (v: string) => serviceKeys({ AUTH_SERVICE_KEYS: v } as NodeJS.ProcessEnv)

  it('unset or empty: no client has a key', () => {
    expect(serviceKeys({} as NodeJS.ProcessEnv).size).toBe(0)
    expect(parse('').size).toBe(0)
    expect(parse(' ; \n ').size).toBe(0)
  })

  it('reads client = key, one or two keys, clients split by ; or a newline, base64 padding and all', async () => {
    const keys = parse(` billing = ${billing.b64public} , ${billingNext.b64public} ;\nledger=${stranger.b64public}\n`)
    expect([...keys.keys()]).toEqual(['billing', 'ledger'])
    expect(keys.get('billing')!.keys).toHaveLength(2)
    expect(keys.get('ledger')!.keys).toHaveLength(1)
    expect(billing.b64public).toMatch(/=$/) // the case the first `=` rule is for
  })

  it('gives each key the RFC 7638 thumbprint as its kid, the one a client derives, and no private part', async () => {
    const jwk = parse(`billing=${billing.b64public}`).get('billing')!.keys[0] as JWK
    const expected = await calculateJwkThumbprint(await exportJWK(await importSPKI(billing.spki, 'ES256')))
    expect(jwk).toMatchObject({ kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig', kid: expected })
    expect(jwk).not.toHaveProperty('d')
  })

  it.each([
    ['no =', `billing${billing.b64public}`, /not <client id>=<keys>/],
    ['no client id', `=${billing.b64public}`, /not <client id>=<keys>/],
    ['a space in the client id', `bil ling=${billing.b64public}`, /not <client id>=<keys>/],
    ['no key', 'billing=', /billing has no key/],
    ['three keys', `billing=${billing.b64public},${billingNext.b64public},${stranger.b64public}`, /more than two keys/],
    ['the same client twice', `billing=${billing.b64public};billing=${billingNext.b64public}`, /billing appears twice/],
    ['not base64', 'billing=-----BEGIN PUBLIC KEY-----', /not base64/],
    ['base64 of something else', `billing=${Buffer.from('hello').toString('base64')}`, /not an SPKI PEM public key/],
    ['a private key', `billing=${billing.b64private}`, /not an SPKI PEM public key/],
    ['a P-384 key', `billing=${pair('P-384').b64public}`, /not an EC P-256 public key/],
    ['an RSA key', `billing=${Buffer.from(generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'pem', type: 'spki' }) as string).toString('base64')}`, /not an EC P-256 public key/],
    ['a broken PEM', `billing=${Buffer.from('-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----').toString('base64')}`, /not an EC P-256 public key/],
  ])('refuses %s, naming the setting and the client but never a key', (_name, value, why) => {
    let err: Error | undefined
    try { parse(value) } catch (e) { err = e as Error }
    expect(err?.message).toMatch(/^AUTH_SERVICE_KEYS: /)
    expect(err?.message).toMatch(why)
    expect(err?.message).not.toContain(billing.b64public.slice(0, 40))
  })

  it('a malformed value stops the service at boot', () => {
    process.env['AUTH_SERVICE_KEYS'] = 'billing=nope!'
    expect(() => createApp({ kv: new InMemoryKv() as never })).toThrow(/AUTH_SERVICE_KEYS/)
    process.env['AUTH_SERVICE_KEYS'] = `billing=${billing.b64public}`
    expect(() => createApp({ kv: new InMemoryKv() as never })).not.toThrow()
  })
})

// ─── /service-token, method B ────────────────────────────────────────────────

describe('/service-token with a signed assertion', () => {
  it('ok: a token for the service, nobody else; the audit line says private_key_jwt', async () => {
    let res!: Response
    const lines = await audited(async () => { res = await withAssertion(assertion()) })
    expect(res.status).toBe(200)
    expect(await claimsOf(res)).toMatchObject({ sub: 'billing', type: 'service', aud: AUDIENCE })
    expect(lines.at(-1)).toMatchObject({ event: 'service_token', outcome: 'ok', method: 'private_key_jwt', actor_id: 'billing' })
  })

  it('ok with aud = the published URL of /service-token, and with client_id sent beside it', async () => {
    expect((await withAssertion(assertion({ aud: ENDPOINT }))).status).toBe(200)
    expect((await withAssertion(assertion(), { client_id: 'billing' })).status).toBe(200)
  })

  it('needs no AUTH_SERVICE_CLIENTS: keys alone are a configuration', async () => {
    expect(process.env['AUTH_SERVICE_CLIENTS']).toBeUndefined()
    expect((await withAssertion(assertion())).status).toBe(200)
    delete process.env['AUTH_SERVICE_KEYS']
    expect((await withAssertion(assertion())).status).toBe(503)
  })

  it('either of two keys signs while one replaces the other, with or without a kid', async () => {
    process.env['AUTH_SERVICE_KEYS'] = `billing=${billing.b64public},${billingNext.b64public}`
    expect((await withAssertion(assertion({ key: billing }))).status).toBe(200)
    expect((await withAssertion(assertion({ key: billingNext }))).status).toBe(200)
    const kid = (serviceKeys().get('billing')!.keys[1] as JWK).kid!
    expect((await withAssertion(assertion({ key: billingNext, kid }))).status).toBe(200)
  })

  it.each([
    ['a wrong key', () => assertion({ key: stranger }), 'assertion_signature'],
    ['a wrong aud', () => assertion({ aud: 'https://elsewhere.test' }), 'assertion_audience'],
    ['aud = the address the request came in on, which the caller chooses', () => assertion({ aud: 'http://localhost/service-token' }), 'assertion_audience'],
    ['an expired one', () => assertion({ exp: Math.floor(Date.now() / 1000) - 30 }), 'assertion_expired'],
    ['one valid ten minutes', () => assertion({ exp: Math.floor(Date.now() / 1000) + 600 }), 'assertion_lifetime'],
    ['one with no jti', () => assertion({ jti: null }), 'assertion_no_jti'],
    ['iss not the client', () => assertion({ iss: 'ledger' }), 'assertion_issuer'],
    ['an unknown client', () => assertion({ iss: 'ledger', sub: 'ledger' }), 'invalid_client'],
  ])('refuses %s: 401 invalid_client, the reason only in the audit line', async (_name, make, reason) => {
    let res!: Response
    const lines = await audited(async () => { res = await withAssertion(make()) })
    expect(res.status).toBe(401)
    expect(await res.json()).toEqual({ error: 'invalid_client' })
    expect(lines.at(-1)).toMatchObject({ event: 'service_token', outcome: 'refused', reason, method: 'private_key_jwt' })
  })

  it('refuses a replayed jti within its lifetime; another client may use the same jti', async () => {
    process.env['AUTH_SERVICE_KEYS'] = `billing=${billing.b64public};ledger=${stranger.b64public}`
    const once = await assertion({ jti: 'j-1' })
    expect((await withAssertion(once)).status).toBe(200)
    let again!: Response
    const lines = await audited(async () => { again = await withAssertion(once) })
    expect(again.status).toBe(401)
    expect(lines.at(-1)).toMatchObject({ reason: 'assertion_replayed', client_id: 'billing' })
    // A fresh assertion with the same jti is the same replay.
    expect((await withAssertion(assertion({ jti: 'j-1' }))).status).toBe(401)
    expect((await withAssertion(assertion({ key: stranger, iss: 'ledger', sub: 'ledger', jti: 'j-1' }))).status).toBe(200)
  })

  it('a refused assertion does not use up its jti', async () => {
    expect((await withAssertion(assertion({ jti: 'j-2', aud: 'https://elsewhere.test' }))).status).toBe(401)
    expect((await withAssertion(assertion({ jti: 'j-2' }))).status).toBe(200)
  })

  it('refuses one signed HS256, or with alg none, whatever it says', async () => {
    const now = Math.floor(Date.now() / 1000)
    const claims = { iss: 'billing', sub: 'billing', aud: ISSUER, jti: randomUUID() }
    expect((await withAssertion(hs256(claims, 'anything', 60))).status).toBe(401)
    const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url')
    expect((await withAssertion(`${b64({ alg: 'none' })}.${b64({ ...claims, exp: now + 60 })}.`)).status).toBe(401)
  })

  it('refuses two methods at once, a client_id that is not the assertion\'s, and another assertion type', async () => {
    process.env['AUTH_SERVICE_CLIENTS'] = 'billing:s3cret'
    const reasons: string[] = []
    for (const body of [
      { client_assertion_type: ASSERTION_TYPE, client_assertion: await assertion(), client_secret: 's3cret' },
      { client_assertion_type: ASSERTION_TYPE, client_assertion: await assertion(), client_id: 'ledger' },
      { client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:saml2-bearer', client_assertion: await assertion() },
      { client_assertion_type: ASSERTION_TYPE },
      { client_assertion_type: ASSERTION_TYPE, client_assertion: 'not-a-jwt' },
    ]) {
      const lines = await audited(async () => { expect((await post(body)).status).toBe(401) })
      reasons.push(lines.at(-1)!['reason']!)
    }
    expect(reasons).toEqual(['more_than_one_method', 'client_id_mismatch', 'unsupported_assertion', 'unsupported_assertion', 'assertion_invalid'])
  })

  it('a client with keys and no secret cannot use a secret; listed in AUTH_SERVICE_CLIENTS too, it can', async () => {
    let res!: Response
    const lines = await audited(async () => { res = await post({ client_id: 'billing', client_secret: 'anything' }) })
    expect(res.status).toBe(401)
    expect(await res.json()).toEqual({ error: 'invalid_client' })
    expect(lines.at(-1)).toMatchObject({ reason: 'secret_not_allowed', method: 'client_secret' })

    process.env['AUTH_SERVICE_CLIENTS'] = 'billing:s3cret'
    const ok = await audited(async () => { res = await post({ client_id: 'billing', client_secret: 's3cret' }) })
    expect(res.status).toBe(200)
    expect(ok.at(-1)).toMatchObject({ outcome: 'ok', method: 'client_secret' })
    expect((await withAssertion(assertion())).status).toBe(200)
  })

  it('everything after is unchanged: an audience the client is listed for, five minutes, method in the audit line', async () => {
    process.env['AUTH_SERVICE_AUDIENCES'] = 'foldbase=billing,ledger'
    let res!: Response
    const lines = await audited(async () => { res = await withAssertion(assertion(), { audience: 'foldbase', expires_in: 3600 }) })
    expect(res.status).toBe(200)
    const body = (await res.json()) as { token: string; expires_in: number; audience: string }
    expect(body).toMatchObject({ expires_in: 300, audience: 'foldbase' })
    expect(decodeJwt(body.token)).toMatchObject({ sub: 'billing', type: 'service', aud: 'foldbase' })
    expect(lines.at(-1)).toMatchObject({ outcome: 'ok', method: 'private_key_jwt', client_id: 'billing', audience: 'foldbase' })

    process.env['AUTH_SERVICE_AUDIENCES'] = 'foldbase=ledger'
    const refused = await audited(async () => { res = await withAssertion(assertion(), { audience: 'foldbase' }) })
    expect(res.status).toBe(403)
    expect(refused.at(-1)).toMatchObject({ reason: 'audience_not_allowed', method: 'private_key_jwt' })
  })
})

// ─── The package's client against this endpoint ──────────────────────────────

describe('@baseworks/auth serviceTokens against the real endpoint', () => {
  it('signs with SERVICE_PRIVATE_KEY, and gets a realm token and a foldbase token, each once', async () => {
    process.env['AUTH_SERVICE_AUDIENCES'] = 'foldbase=billing'
    const a = createApp({ kv: new InMemoryKv() as never })
    const seen: Array<Record<string, unknown>> = []
    const fetch = (async (url: string, init?: RequestInit) => {
      seen.push(JSON.parse(String(init?.body)))
      return a.fetch(new Request(String(url).replace('http://auth:3000', 'http://localhost'), init))
    }) as typeof globalThis.fetch
    const tokens = serviceTokens({ auth_url: 'http://auth:3000/api', client_id: 'billing', fetch, env: { SERVICE_PRIVATE_KEY: billing.b64private, AUTH_ISSUER: ISSUER } })
    const foldbase = tokens.for('foldbase')
    expect(decodeJwt(await tokens())).toMatchObject({ sub: 'billing', aud: AUDIENCE })
    expect(decodeJwt(await foldbase())).toMatchObject({ sub: 'billing', aud: 'foldbase' })
    await tokens(); await foldbase()
    expect(seen).toHaveLength(2)
    for (const body of seen) {
      expect(body).not.toHaveProperty('client_secret')
      expect(body['client_assertion_type']).toBe(ASSERTION_TYPE)
    }
  })
})

// ─── keygen ──────────────────────────────────────────────────────────────────

describe('keygen service <client id>', () => {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
  const run = (...args: string[]) => execFileSync(resolve(root, 'node_modules/.bin/tsx'), ['src/keygen.ts', ...args], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })

  it('prints a private key for the service and an AUTH_SERVICE_KEYS entry for auth, that belong together', async () => {
    const out = run('service', 'billing')
    const priv = /^SERVICE_PRIVATE_KEY=(\S+)$/m.exec(out)![1]!
    const entry = /^AUTH_SERVICE_KEYS=(\S+)$/m.exec(out)![1]!
    process.env['AUTH_SERVICE_KEYS'] = entry
    expect([...serviceKeys().keys()]).toEqual(['billing'])
    const key = await importPKCS8(Buffer.from(priv, 'base64').toString('utf8'), 'ES256')
    const now = Math.floor(Date.now() / 1000)
    const jwt = await new SignJWT({ jti: randomUUID() }).setProtectedHeader({ alg: 'ES256' }).setIssuer('billing').setSubject('billing').setAudience(ISSUER).setIssuedAt(now).setExpirationTime(now + 60).sign(key)
    expect((await withAssertion(jwt)).status).toBe(200)
  }, 30_000)

  it('refuses a missing or odd client id', () => {
    expect(() => run('service')).toThrow()
    expect(() => run('service', 'bad id;x')).toThrow()
  }, 30_000)
})
