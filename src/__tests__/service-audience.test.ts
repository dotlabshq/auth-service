/**
 * `/service-token` with an `audience` (2.9.0; integrations ADR 0011, security
 * R4): a token for one receiver, five minutes at most, only for the clients
 * `AUTH_SERVICE_AUDIENCES` names. Asked through the whole service.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { decodeJwt, exportPKCS8, generateKeyPair } from 'jose'
import { verifier } from '@baseworks/auth/identity'
import { serviceToken } from '@baseworks/auth/service-token'
import { serviceAudiences } from '../lib/audiences.js'
import { mintIdentityToken } from '../lib/mint.js'
import { realm, resetRealm } from '../lib/realm.js'
import { createTestApp, JWT_SECRET } from './setup.js'

const ISSUER = 'https://auth.example.test'
const AUDIENCE = 'example-realm'
const VAULT = 'integrations-vault'
const SECRETS: Record<string, string> = {
  'mail-imap-worker': 'imap-secret-value',
  'mail-smtp-worker': 'smtp-secret-value',
  billing: 'billing-secret-value',
}
const KEYS = ['AUTH_SIGNING_KEY', 'AUTH_ISSUER', 'AUTH_AUDIENCE', 'AUTH_SERVICE_CLIENTS', 'AUTH_SERVICE_AUDIENCES', 'AUTH_AUDIT'] as const

let lines: string[] = []
let app: Awaited<ReturnType<typeof createTestApp>>

beforeEach(async () => {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true })
  process.env['AUTH_SIGNING_KEY'] = Buffer.from(await exportPKCS8(privateKey)).toString('base64')
  process.env['AUTH_ISSUER'] = ISSUER
  process.env['AUTH_AUDIENCE'] = AUDIENCE
  process.env['AUTH_SERVICE_CLIENTS'] = Object.entries(SECRETS).map(([id, s]) => `${id}:${s}`).join(',')
  process.env['AUTH_SERVICE_AUDIENCES'] = `${VAULT}=mail-imap-worker,mail-smtp-worker;other-receiver=billing`
  process.env['AUTH_AUDIT'] = 'on'
  resetRealm()
  app = await createTestApp()
  lines = []
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: unknown) => { lines.push(String(chunk)); return true })
  vi.spyOn(console, 'log').mockImplementation(() => {})
})

afterEach(() => {
  vi.restoreAllMocks()
  for (const k of KEYS) delete process.env[k]
  resetRealm()
})

const ask = (client: string, extra: Record<string, unknown> = {}) =>
  app.post('/api/service-token', { client_id: client, client_secret: SECRETS[client], ...extra })
const audits = () => lines.filter((l) => l.startsWith('{"audit":1')).map((l) => JSON.parse(l) as Record<string, unknown>)

/** A receiver as it verifies: the published JWKS, the issuer, the audience it requires. */
async function receiver(audience: string) {
  const jwks = (await (await app.get('/api/.well-known/jwks.json')).json()) as never
  return verifier({ jwks, issuer: ISSUER, audience })
}

describe('a client on the list', () => {
  it.each(['mail-imap-worker', 'mail-smtp-worker'])('%s gets a token for that audience only, five minutes', async (client) => {
    const res = await ask(client, { audience: VAULT })
    expect(res.status).toBe(200)
    const body = (await res.json()) as { token: string; token_type: string; expires_in: number; audience: string }
    expect(body).toMatchObject({ token_type: 'bearer', expires_in: 300, audience: VAULT })

    const claims = await (await receiver(VAULT))(body.token)
    expect(claims).toMatchObject({ sub: client, type: 'service', iss: ISSUER })
    expect(claims?.aud).toBe(VAULT) // one string: the realm's audience is not beside it
    expect(claims?.exp! - claims?.iat!).toBe(300)
    expect(claims).not.toHaveProperty('kind')
    expect(Object.keys(claims!).sort()).toEqual(['aud', 'exp', 'iat', 'iss', 'jti', 'sub', 'type'])
  })

  it('does not verify as a realm token, and auth-service itself refuses it', async () => {
    const { token } = (await (await ask('mail-imap-worker', { audience: VAULT })).json()) as { token: string }
    expect(await (await receiver(AUDIENCE))(token)).toBeNull()
    expect((await app.post('/api/exchange', {}, { token })).status).toBe(401)
  })

  it.each([
    [{ expires_in: 60 }, 60],
    [{ expires_in: 86400 }, 300],
    [{ expires_in: 301 }, 300],
    [{ expires_in: 0 }, 300],
    [{ expires_in: -5 }, 300],
    [{ expires_in: 0.5 }, 300],
    [{ expires_in: '3600' }, 300],
    [{ expires_in_seconds: 45 }, 45],
    [{ expires_in_seconds: 3600 }, 300],
  ])('asking %o gives %i seconds', async (extra, seconds) => {
    const body = (await (await ask('mail-smtp-worker', { audience: VAULT, ...extra })).json()) as { token: string; expires_in: number }
    expect(body.expires_in).toBe(seconds)
    const claims = decodeJwt(body.token)
    expect(claims.exp! - claims.iat!).toBe(seconds)
  })

  it('the SDK helper gets one as it is', async () => {
    const source = serviceToken({
      auth_url: 'http://localhost/api', client_id: 'mail-imap-worker', client_secret: SECRETS['mail-imap-worker']!, audience: VAULT,
      fetch: (async (url: string, init?: RequestInit) => app.fetch(new Request(url, init))) as typeof fetch,
    })
    expect(await (await receiver(VAULT))(await source())).toMatchObject({ sub: 'mail-imap-worker', type: 'service' })
  })

  it('is logged with client, audience and expiry, never the token or the secret', async () => {
    const { token } = (await (await ask('mail-imap-worker', { audience: VAULT })).json()) as { token: string }
    const line = audits().at(-1)!
    expect(line).toMatchObject({ event: 'service_token', outcome: 'ok', client_id: 'mail-imap-worker', audience: VAULT, actor: 'service:mail-imap-worker' })
    expect(line['expires_at']).toBe(new Date(decodeJwt(token).exp! * 1000).toISOString())
    const all = lines.join('')
    for (const part of token.split('.')) expect(all).not.toContain(part)
    expect(all).not.toContain(SECRETS['mail-imap-worker'])
  })
})

describe('refused', () => {
  it('a client not on that audience’s list: 403 audience_not_allowed', async () => {
    const res = await ask('billing', { audience: VAULT })
    expect(res.status).toBe(403)
    expect(await res.json()).toEqual({ error: 'audience_not_allowed' })
    expect((await ask('mail-imap-worker', { audience: 'other-receiver' })).status).toBe(403)
    expect(audits()[0]).toMatchObject({ outcome: 'refused', reason: 'audience_not_allowed', client_id: 'billing', audience: VAULT })
  })

  it.each([['nobody-knows-this'], [''], [AUDIENCE], [[VAULT]], [null], [7], ['INTEGRATIONS-VAULT']])('an unknown audience %o: 400', async (audience) => {
    const res = await ask('mail-imap-worker', { audience })
    expect(res.status).toBe(400)
    expect(await res.json()).toEqual({ error: 'unknown_audience' })
    expect(audits().at(-1)).toMatchObject({ outcome: 'refused', reason: 'unknown_audience' })
  })

  it('the realm’s own audience cannot be asked for, even when listed', async () => {
    process.env['AUTH_SERVICE_AUDIENCES'] = `${AUDIENCE}=billing`
    expect((await ask('billing', { audience: AUDIENCE })).status).toBe(400)
  })

  it('with no list configured every audience is unknown', async () => {
    delete process.env['AUTH_SERVICE_AUDIENCES']
    expect((await ask('mail-imap-worker', { audience: VAULT })).status).toBe(400)
  })

  it('a wrong secret says nothing about audiences', async () => {
    for (const audience of [VAULT, 'nobody-knows-this']) {
      const res = await app.post('/api/service-token', { client_id: 'mail-imap-worker', client_secret: 'wrong', audience })
      expect(res.status).toBe(401)
      expect(await res.json()).toEqual({ error: 'invalid_client' })
    }
  })

  it.each([
    ['a person', 'human', {}],
    ['an agent', 'assistant', { kind: 'agent', actor: 'agent:dev@ada' }],
    ['a service token', 'service', {}],
  ] as const)('%s token is no way in', async (_who, type, claims) => {
    const bearer = (await mintIdentityToken({ sub: 'mail-imap-worker', type, expires_in_seconds: 600, claims }))!
    const bare = await app.post('/api/service-token', { audience: VAULT }, { token: bearer })
    expect(bare.status).toBe(401)
    const asSecret = await app.post('/api/service-token', { client_id: 'mail-imap-worker', client_secret: bearer, audience: VAULT }, { token: bearer })
    expect(asSecret.status).toBe(401)
  })

  it('an API token is no way in', async () => {
    const api = 'bwt_some-api-token'
    expect((await app.post('/api/service-token', { token: api, audience: VAULT }, { token: api })).status).toBe(401)
    expect((await app.post('/api/service-token', { client_id: 'mail-imap-worker', client_secret: api, audience: VAULT })).status).toBe(401)
  })

  it('a realm without a signing key mints no audience token, only HS256 realm tokens', async () => {
    delete process.env['AUTH_SIGNING_KEY']
    process.env['JWT_SECRET'] = JWT_SECRET
    resetRealm()
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    expect((await realm()).signing).toBeUndefined()
    expect((await ask('mail-imap-worker', { audience: VAULT })).status).toBe(500)
    expect((await ask('mail-imap-worker')).status).toBe(200)
  })
})

describe('without an audience nothing changes', () => {
  it('a realm token for an hour, the same body and audit line', async () => {
    const res = await ask('mail-imap-worker')
    const body = (await res.json()) as { token: string; expires_in: number }
    expect(Object.keys(body).sort()).toEqual(['expires_in', 'token', 'token_type'])
    expect(body.expires_in).toBe(3600)
    expect(await (await receiver(AUDIENCE))(body.token)).toMatchObject({ sub: 'mail-imap-worker', type: 'service' })
    expect(await (await receiver(VAULT))(body.token)).toBeNull()
    const line = audits().at(-1)!
    for (const k of ['client_id', 'audience', 'expires_at']) expect(line).not.toHaveProperty(k)
  })

  it('expires_in_seconds is not read on this path', async () => {
    expect(((await (await ask('billing', { expires_in_seconds: 30 })).json()) as { expires_in: number }).expires_in).toBe(3600)
  })
})

describe('AUTH_SERVICE_AUDIENCES', () => {
  const parse = (v: string) => serviceAudiences({ AUTH_SERVICE_AUDIENCES: v })

  it('audiences by ; or newline, clients by comma', () => {
    const m = parse(' integrations-vault = mail-imap-worker , mail-smtp-worker ;\n https://x.test/y=billing; ')
    expect([...m.keys()]).toEqual([VAULT, 'https://x.test/y'])
    expect([...m.get(VAULT)!]).toEqual(['mail-imap-worker', 'mail-smtp-worker'])
  })

  it.each(['integrations-vault', 'integrations-vault=', '=billing', 'a=b=c', 'a=b;a=c', 'a=b,c=d', 'a=b c', 'a b=c'])('%j is refused', (v) => {
    expect(() => parse(v)).toThrow(/AUTH_SERVICE_AUDIENCES/)
  })

  it('a malformed list stops the service at boot', async () => {
    process.env['AUTH_SERVICE_AUDIENCES'] = 'integrations-vault'
    await expect(createTestApp()).rejects.toThrow(/AUTH_SERVICE_AUDIENCES/)
  })
})
