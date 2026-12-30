# Changelog

Releases before 2.9.0 are described in the README and the git history.

## 2.11.1

- The image upgrades busybox (CVE-2026-124747 in the base image's 1.38.0-r9).
- The node:22-alpine base image moves to digest `83d923b`.
- `@hono/zod-validator` ^0.9.1 (from ^0.4.3).
- `ioredis` 5.11.1 (from 5.10.1).
- No change to the service.

## 2.11.0

Workspace ADR 0014 and Flect RFC-0023: inside a realm a service is reached by its name. A minor: a
deployment that sets its addresses keeps working unchanged.

**Needs:** `@baseworks/auth` 3.1.0. iam-service and org-service at any version this release already supported.

- **The image defaults the other services to their names**: `IAM_SERVICE_URL=http://iam:3000`, `ORG_SERVICE_URL=http://org:3000`. In a compose file
  and in a Flect scope (RFC-0023) the service name is the host name, so a realm sets no addresses. Any of them
  can still be set; a value that is present but empty means that service is not there.
- iam and org are read through `serviceBases`: `<NAME>_SERVICE_URL` is the service's own address; its API is at
  `/api` and its internal routes at `/_` under it. `IAM_BASE_PATH` is honored as before.
- **The image carries its public routes as Traefik labels** (`/auth`, `/v1/auth`, the OAuth metadata), for a gateway that reads
  them from Docker. Flect ignores them; `expose` in `flect.toml` is as before.

- Tried locally in containers on 2026-12-14 with no address settings at all.

## 2.10.0

Workspace ADR 0013, steps 1 and 2 (auth's part).

- **Typecheck clean.** `role-agents.test.ts` imports iam-service's sources, like the two tests already excluded from `tsc`; it is excluded the same way (vitest still runs it). `tsc --noEmit` had 19 TS6059 errors from before this release, now none. No behaviour changes.

- `POST /service-token` takes a signed assertion (method B, RFC 7523
  `private_key_jwt`) beside the client secret: `client_assertion_type` =
  `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and `client_assertion`,
  ES256, `iss` = `sub` = the client id, `aud` = auth's issuer or the published URL
  of `/service-token`, `exp` at most 60 seconds ahead (10 s clock difference
  allowed), `jti` required and used once (in memory, per process: see README).
  Every failure is `401 invalid_client`; the audit line says why.
- New setting `AUTH_SERVICE_KEYS`: `<client id>=<base64 SPKI PEM>[,<key>]`,
  clients separated by `;` or a newline; one or two EC P-256 public keys per
  client. A malformed value stops the service at boot. A client with keys may use
  a secret only if `AUTH_SERVICE_CLIENTS` lists it too. With only keys configured,
  `/service-token` works (503 only when neither is set).
- Audit: `service_token` lines carry `method` (`private_key_jwt` | `client_secret`).
- `keygen service <client id>` prints a service's pair: `SERVICE_PRIVATE_KEY=…` for
  the service, an `AUTH_SERVICE_KEYS` entry for auth.
- The OAuth `/token` and `/service-token` share one assertion check
  (`src/lib/oauth/assertion.ts`). For `/token` the rules are unchanged (no `jti`
  or lifetime requirement); with several keys, each is tried in turn.
- foldbase is configuration, not code: `AUTH_SERVICE_AUDIENCES=foldbase=<client ids>`.
- `/.well-known/service` always lists `jwks`, and adds `service-token-private-key-jwt`.
- **Removed: the HS256 fallback (ADR 0013 D1, D7).** auth refuses to start
  without `AUTH_SIGNING_KEY` (an empty value is no key; a malformed one stops the
  boot too). `JWT_SECRET` is read nowhere: tokens are ES256 only, `/exchange`
  verifies through the realm's JWKS only, and the session cookie's key is
  `AUTH_SESSION_SECRET`, else `AUTH_SIGNING_KEY`. A realm that set `JWT_SECRET`
  without `AUTH_SESSION_SECRET` signs every browser out once on upgrade.
- Needs `@baseworks/auth` 3.0.0.

## 2.9.1

- Security: hono 4.13.24, @hono/node-server 1.19.19; advisories GHSA-h7mg-cq63-vhpq (RegExpRouter skips wildcard middleware), GHSA-4m76-xfj5-7975 (`mount()` bypass), GHSA-46wx-v44x-9hh2, GHSA-4h7h-rv7c-7m2v, GHSA-hxh3-vqpv-xpqv, GHSA-5r4p-p66f-jhc7, GHSA-3gg2-335m-rxc6 (hono); GHSA-jpvv-r467-5p4w (@hono/node-server, backslash as a path separator). No API change; a request whose path holds a raw backslash is now answered 400.

## 2.9.0

- `POST /service-token` takes an optional `audience`: a token whose `aud` is that
  value alone, for at most 300 seconds (the default), for integrations-service's
  vault and receivers like it (ADR 0011, security R4). Which service client may
  ask for which audience is `AUTH_SERVICE_AUDIENCES`; unset, none. `400
  unknown_audience`, `403 audience_not_allowed`. ES256 only. The answer repeats
  `audience`. A malformed list stops the service at boot.
- Audit: such an issue is logged with `client_id`, `audience` and `expires_at`.
- Without `audience` the endpoint is unchanged.
- With `@baseworks/auth` 2.5.0: `serviceToken({ audience })`, and every minted
  token's `exp - iat` is exactly the lifetime asked for (it could be one second
  longer when the clock turned over while signing).
