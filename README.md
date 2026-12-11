# auth-service

The realm's sign-in gate and its **only token issuer**.

A realm is one deployment of this plane: one auth-service, one signing key pair,
and the services that trust it. A token issued here is accepted by every service
in that realm and by no other.

It has two surfaces, and they do not overlap:

| | Inside the service | Published by a gateway at | For |
|---|---|---|---|
| **Pages** | `/ui` — `/ui/login`, `/ui/cli` | `/auth` — `/auth/login` | a person in a browser |
| **API** | `/api` — `/api/session`, `/api/token` | `/v1/auth` — `/v1/auth/session` | a program |

The gateway replaces the prefix; the service never names `/auth` or `/v1` in
its code and learns them from configuration ([Mounting](#mounting)). The
service root is not published at all: `/healthz` lives there, reachable from
the platform and the internal network only.

**In the local realm:** port 3003, pages at `/auth`, the API at `/v1/auth`.

**Where 2.x stands (2026-11-11).** `main` is 2.2.0 (2.0.0 had the pages at the
root, which left `/auth/healthz` reachable from outside; do not deploy it); 1.1.0 is kept on branch
`1.x` for the deployments still on it. The local realm runs 2.1: `Caddyfile`
and the console and doubletap rewrites publish both surfaces. Nothing deployed
runs it yet — clave.one, flect and driptab are on 1.1.0 and move when the
flect broker accepts the expose list below. The layout is the workspace's
([ADR 0003](../../docs/adr/0003-service-surfaces.md)); auth is the first
service on it. See [Upgrading from 1.x](#upgrading-from-1x).
From the workspace root: `just start auth` · `just logs auth` · `just restart auth`.
See the workspace [README](../../README.md) for the whole map and
[AGENTS.md](../../AGENTS.md) for the rules every service here follows.

## What a token is

An identity token and nothing more:

```
iss  the realm's issuer URL        sub  the platform user id
aud  the realm's name              iat / exp
jti  unique, so revocation is possible later
type human | service | assistant
```

**Organisation and role are deliberately absent.** Membership changes while a
token lives, so a token carrying a role goes stale and lies. A service that needs
org context asks the org service and caches the answer briefly.

## Why only this service signs

With ES256 the private key never leaves auth-service. Everyone else verifies
using the public key from `/.well-known/jwks.json`, and therefore cannot mint
anything.

The shared HMAC secret this replaces gave every holder the power to *issue*
tokens, not just check them — and that power was being used: a product API in
this plane minted `{ sub: <another user>, type: 'user' }` to act on that user's
behalf. There is deliberately no endpoint here that mints a token for an
arbitrary subject. What replaced those uses is narrower:

| Need | Endpoint | Limit |
|---|---|---|
| A service acting as itself | `POST /service-token` | Subject is the authenticated client; it cannot be chosen. It proves who it is with a key pair ([method B](#a-key-pair-instead-of-a-secret-2100)) or a client secret. With `audience`, for one receiver and at most five minutes ([below](#a-token-for-one-receiver-290)) |
| An assistant or CI job | `POST /exchange` | Same subject as the caller, one org, at most an hour |
| An API token (`bwt_…`) arriving at a service | `POST /exchange-key` | A realm token of at most five minutes saying what iam says the token is: a person, an agent for a person, or an organization's key |
| Acting as another user | — | Not offered. Grant the *service* the permission instead |

## Using it from your app

Add `@baseworks/auth` and let the middleware do the work. Your code never names
a key or an algorithm:

```ts
import { requireAuth } from '@baseworks/auth/hono'

app.use('*', requireAuth)
app.get('/things', (c) => {
  const { user_id, token_type } = c.get('auth')
})
```

```
AUTH_JWKS_URI=https://auth.example.com/v1/auth/.well-known/jwks.json
AUTH_ISSUER=https://auth.example.com
AUTH_AUDIENCE=example-realm
```

Set the issuer and audience in production. Without them, a token from any realm
whose key set you happen to fetch will verify.

Needing org context? Do **not** look for it in the token — it is not there, on
purpose. Ask the org service and cache the answer briefly.

### Signing in from a CLI

```ts
import { addAuthCommands } from '@baseworks/auth/cli'
import { createConfigManager } from '@baseworks/config'

const config = createConfigManager<{ token?: string }>('mycli', {}, {
  format: 'toml',
  scope: 'global',   // ~/.mycli/config.toml, 0600 — never inside a working tree
})

addAuthCommands(program, {
  cliName: 'mycli',
  authBase: () => 'https://auth.example.com/v1/auth',
  onToken:  (token) => config.patch({ token }),
  onLogout: () => config.patch({ token: undefined }),
  getToken: () => config.load().token,
  tokenOrigin: () => config.writePath,
})
```

```
$ mycli login
  Approve this sign-in in your browser:
  https://auth.example.com/auth/cli?state=dd6c62cb…
  Waiting for approval — the link is valid for 10m…
✓ Logged in.

$ mycli auth status
  user        01a05840-b6aa-7421-80d7-6eb192551584
  token type  human
  expires     2026-09-13 14:33 UTC (in 23h 57m)
```

### Getting a token for a service

For cron jobs, queue workers and anything else acting on its own behalf:

```bash
curl -sX POST https://auth.example.com/v1/auth/service-token \
  -H 'content-type: application/json' \
  -d '{"client_id":"billing","client_secret":"'"$BILLING_AUTH_SECRET"'"}'
```

The subject is the authenticated client and cannot be chosen. If you find
yourself wanting a token for a *user* from a backend, that is the thing this
service deliberately does not do — give the service its own identity and grant
that identity the permission it needs.

#### Giving a service its identity

A service proves who it is in one of two ways (workspace ADR 0013 D4); it does
not choose, its environment does. A key pair is the default for new realms.

1. **Key pair (method B).** `pnpm --filter @dotlabshq/auth-service keygen service <name>`
   prints the two halves. The private key goes to the service as
   `SERVICE_PRIVATE_KEY` (a secret); the public key is an entry of
   `AUTH_SERVICE_KEYS` here (not a secret). Auth never holds anything that can
   speak for the service. See [below](#a-key-pair-instead-of-a-secret-2100).
   **Client secret (method A).** Generate a secret, add `name:secret` to
   `AUTH_SERVICE_CLIENTS` here and give the service the same secret (both as
   secrets, never in a tracked file).
2. The service asks for a token at boot with `serviceTokens()` /
   `serviceToken()` from `@baseworks/auth/service-token` (3.0.0), which signs
   when `SERVICE_PRIVATE_KEY` is set and sends the secret otherwise, keeps a
   token per audience and renews it.
3. Whoever receives the token verifies it like any other, against the realm's
   published keys, and reads `sub` as the name of the calling service. That is
   how org-service knows an app is registering *itself*
   (`POST /_/apps/register`, [org-service README](../org-service/README.md#apps-actions-and-who-may-do-what)).

Every realm signs with ES256 since 2.10: the shared `JWT_SECRET`, with which any
holder could write itself a token with any `sub`, is no longer read.

#### A key pair instead of a secret (2.10.0)

`/service-token` takes a signed assertion (`private_key_jwt`, RFC 7523) beside
the client secret:

```bash
curl -sX POST https://auth.example.com/v1/auth/service-token \
  -H 'content-type: application/json' \
  -d '{"client_assertion_type":"urn:ietf:params:oauth:client-assertion-type:jwt-bearer","client_assertion":"'"$ASSERTION"'","audience":"foldbase"}'
```

| | |
|---|---|
| The assertion | a JWT the service signs with its private key: ES256; `iss` = `sub` = the client id; `aud` = auth's issuer (`AUTH_ISSUER`) or the published URL of this endpoint (`https://<host>/v1/auth/service-token`), never the address the request came in on; `exp` at most 60 seconds ahead (10 seconds of clock difference allowed); a `jti`; a `kid` (RFC 7638 thumbprint) optional |
| Single use | a `jti` is refused again until the assertion has expired. **In memory, per process**: with several auth instances each keeps its own list, so an assertion captured in transit could be used once more at each other instance within its 70 seconds; a restart forgets the list. A replay gets a token for the service that signed, nothing wider |
| Keys | `AUTH_SERVICE_KEYS`, [below](#configuration); one or two per client (two while one replaces the other) |
| A client with keys | uses its key. It may not use a secret unless it is also listed in `AUTH_SERVICE_CLIENTS`. Both methods in one request are refused |
| `client_id` | optional; when sent it must be the assertion's |
| Refusals | every way it can fail is `401 invalid_client`; the audit line says which (`assertion_signature`, `assertion_audience`, `assertion_expired`, `assertion_lifetime`, `assertion_no_jti`, `assertion_issuer`, `assertion_replayed`, `assertion_invalid`, `unsupported_assertion`, `more_than_one_method`, `client_id_mismatch`, `secret_not_allowed`, `invalid_client`) |
| After that | nothing changes: `audience` and `AUTH_SERVICE_AUDIENCES`, the lifetimes, the token. The audit line has `method`: `private_key_jwt` or `client_secret` |

`AUTH_SERVICE_KEYS` is `<client id>=<key>[,<key>]`, clients separated by `;` or
a newline. A key is the service's EC P-256 public key as SPKI PEM, base64-encoded
as a whole, as `keygen service` prints it and as `AUTH_RETIRED_PUBLIC_KEYS` is
written: base64 has no `;`, `,` or newline, so the value survives an environment
variable. A client id is 1 to 64 of `A-Z a-z 0-9 . _ -`. A malformed value stops
the service at boot.

```
AUTH_SERVICE_KEYS=billing=LS0tLS1CRUdJTi…;ledger=LS0tLS1CRUdJTi…,LS0tLS1CRUdJTi…
```

To replace a service's key: generate a pair, list the old and the new public key
for the client, give the service the new private key, then drop the old public key.

**foldbase** is an audience like any other (ADR 0013 D3): no code here names it.
A realm lets services ask for a foldbase token with
`AUTH_SERVICE_AUDIENCES=foldbase=<client id>,…` (with others, `;`-separated),
and a service uses `foldbaseTokenSource()` from `@baseworks/auth/service-token`.

#### A token for one receiver (2.9.0)

A receiver that must not take just any realm token, such as integrations-service's
vault (ADR 0011, security R4), asks for its own audience. The service names it:

```bash
curl -sX POST https://auth.example.com/v1/auth/service-token \
  -H 'content-type: application/json' \
  -d '{"client_id":"mail-imap-worker","client_secret":"'"$SECRET"'","audience":"integrations-vault"}'
# {"token":"…","token_type":"bearer","expires_in":300,"audience":"integrations-vault"}
```

```ts
const vaultToken = serviceToken({ auth_url, client_id, client_secret, audience: 'integrations-vault' }) // @baseworks/auth 2.5.0
const vault = createVaultClient({ base_url: env.INTEGRATIONS_VAULT_URL, token: vaultToken })
```

| | |
|---|---|
| Who may ask | a service client (`AUTH_SERVICE_KEYS` or `AUTH_SERVICE_CLIENTS`) listed for that audience in `AUTH_SERVICE_AUDIENCES`. No bearer token, a person's, an agent's or an API token, gets one |
| The token | `iss`, `aud` (**only** the audience asked for, never the realm's), `sub` (the client id), `type: service`, `iat`, `exp`, `jti`; ES256, verified against the JWKS like any other |
| Lifetime | `expires_in` (or `expires_in_seconds`) up to **300** seconds; 300 when not asked |
| Refusals | `401 invalid_client`; `400 unknown_audience` (not in the list, or the realm's own audience); `403 audience_not_allowed` (listed, not for this client) |
| Audit | the `service_token` line also has `client_id`, `audience` and `expires_at`; never the token |

Without `audience` the endpoint is as before: a realm token, at most an hour.

A receiver is protected only if it **requires** its audience, and the rest of
the realm only refuses such a token where `AUTH_AUDIENCE` is set: a verifier
with no expected audience takes it like any service token. It is still a bearer
token, replayable at its one receiver until it ends.

`AUTH_SERVICE_AUDIENCES` is `<audience>=<client id>,…`, several audiences
separated by `;` or a newline:

```
AUTH_SERVICE_AUDIENCES=integrations-vault=mail-imap-worker,mail-smtp-worker;foldbase=iam,org-service,billing,ledger
```

A malformed value stops the service at boot.

### Narrowing a token for an assistant or a CI job

```bash
curl -sX POST https://auth.example.com/v1/auth/exchange \
  -H "authorization: Bearer $USER_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"org_id":"org_1","scope":"read","expires_in":600}'
```

Same subject, one org, at most an hour. `org_id` is a restriction, not a grant:
the receiving service still checks membership, because auth knows nothing about
organisations.

## Configuration

| Variable | Meaning |
|---|---|
| `AUTH_SIGNING_KEY` | EC P-256 private key, PKCS#8 PEM **or base64 of it**. **Required** since 2.10: the service does not start without it |
| `AUTH_SIGNING_KID` | Override the derived key id; rarely needed |
| `AUTH_RETIRED_PUBLIC_KEYS` | SPKI PEMs still published during a rotation |
| `AUTH_ISSUER` | Expected `iss`; defaults to `APP_PUBLIC_URL` |
| `AUTH_AUDIENCE` | Realm name; defaults to the issuer's hostname |
| `AUTH_SERVICE_KEYS` | `name=<base64 SPKI PEM>[,<key>];name=…`: the public keys a service signs its `/service-token` assertion with (method B) — [key pair](#a-key-pair-instead-of-a-secret-2100) |
| `AUTH_SERVICE_CLIENTS` | `name:secret,name:secret` for `/service-token` (method A) |
| `AUTH_SERVICE_AUDIENCES` | `audience=client,client;audience=client`: which service client may ask `/service-token` for which audience; unset, none — [one receiver](#a-token-for-one-receiver-290) |
| `JWT_SECRET` | **Not read since 2.10.** Remove it — see below |
| `APP_PUBLIC_URL` | The origin the browser is on; behind a gateway, the gateway's |
| `AUTH_UI_PATH` · `AUTH_API_PATH` | Where the gateway publishes the pages and the API; default `/auth` and `/v1/auth` — [Mounting](#mounting) |
| `OIDC_REDIRECT_URI` | The `redirect_uri` handed to the provider; defaults to `APP_PUBLIC_URL` + `AUTH_UI_PATH` + `/oidc/callback` |
| `REALM_UI_NAME` · `REALM_UI_LOGO_URL` · `REALM_UI_HOME_URL` | The product's name and mark on every page, and where they link. Shared with every service that serves pages (org) |
| `REALM_UI_TERMS_URL` · `REALM_UI_PRIVACY_URL` · `REALM_UI_ACCENT` | The legal links under every page; the button colour (`#rgb` or `#rrggbb`) |
| `AUTH_UI_*` | The same six, for this service only; wins over `REALM_UI_*` when set (the names 2.0 and 2.1 used) |
| `AUTH_CLI_APPROVE_URL` | Where `/start` sends a person to approve a CLI sign-in; defaults to this service's own page, `/auth/cli` |
| `AUTH_RETURN_ORIGINS` | Extra origins `returnTo` may point at, comma-separated; `APP_PUBLIC_URL` is always allowed |
| `AUTH_DEV_MODE` | `1` to sign in with a password instead of the IdP — [dev mode](#dev-mode-a-password-instead-of-an-identity-provider); never in production |
| `AUTH_DEV_USER` · `AUTH_DEV_PASSWORD` | The dev account; default `admin` and a password made up at boot |
| `AUTH_SESSION_SECRET` | Key for the session cookie's signature; defaults to one derived from `AUTH_SIGNING_KEY` |
| `OIDC_IDPS` | `name:idp-id,name:idp-id` — the buttons on the sign-in page, and what `/login/:idp` can go straight to; ids are the provider's and are never published. `sso` is not a name an IdP can have |
| `OIDC_ORG_ID` | Optional: the provider organization whose login settings apply to `/login/:idp` |
| `OIDC_*`, `IAM_SERVICE_URL`, `KV_CACHE_URL` | Unchanged |

Base64 is accepted for key material because environment variables, Kubernetes
Secrets and CI variables all mangle the newlines a PEM needs.

### Generating a key

```
pnpm --filter @dotlabshq/auth-service keygen                      # the realm's signing key
pnpm --filter @dotlabshq/auth-service keygen service <client id>  # a service's key pair (method B)
```

Prints a fresh pair to stdout and never to a file: a private key written to disk
gets committed, backed up and copied. The key id is derived from the key itself
(RFC 7638 thumbprint), so it is not something to keep in step by hand.

### Rotating

1. Generate a new pair.
2. Put the **old public** key in `AUTH_RETIRED_PUBLIC_KEYS` and the new private
   key in `AUTH_SIGNING_KEY`. Both are now published; new tokens use the new key.
3. After the longest token lifetime has passed, drop the retired key.

### The session cookie is signed, and that has a cost

`oidc_session` carries an HMAC tag, because `/api/token` and the CLI approval mint a
token for whoever it names. The key comes from `AUTH_SESSION_SECRET` if set,
else from `AUTH_SIGNING_KEY` — so **changing whichever of those is in use signs
every browser out once**. Rotating the signing key does it, and so does the
upgrade to 2.10 in a realm that set `JWT_SECRET` and no `AUTH_SESSION_SECRET`
(the cookie key came from `JWT_SECRET` before). Set `AUTH_SESSION_SECRET` to make
the cookie independent of the signing key.

### The shared secret is gone (2.10)

auth signs ES256 only and refuses to start without `AUTH_SIGNING_KEY` (workspace
ADR 0013 D1, D7). `JWT_SECRET` is not read: not for tokens, not for `/exchange`,
not for the session cookie. A realm still on HS256 moves before upgrading:

1. Set `AUTH_SIGNING_KEY` on the auth it runs now (2.9). New tokens are ES256.
2. Give every verifier `AUTH_JWKS_URI` (`@baseworks/auth` 3.0 reads nothing else).
3. Move anything that *minted* with the secret onto `/service-token`.
4. Upgrade to 2.10 and remove `JWT_SECRET` everywhere.

## Mounting

The service mounts **pages under `/ui`** and **the API under `/api`**. A gateway
publishes the first at `/auth` and the second at `/v1/auth`, replacing the
prefix each time. **Nothing else is published**: the service root holds only
what the platform and the internal network need (`/healthz`).

```toml
# flect.toml — see flect.example.toml
expose = [
  { path = "/auth",    to = "/ui" },     # /auth/login       -> /ui/login
  { path = "/v1/auth", to = "/api" },    # /v1/auth/session  -> /api/session
]
```

```
# Caddy
handle /auth/* {
	uri strip_prefix /auth
	rewrite * /ui{uri}
	reverse_proxy 127.0.0.1:3003
}
handle /v1/auth/* {
	uri strip_prefix /v1/auth
	rewrite * /api{uri}
	reverse_proxy 127.0.0.1:3003
}
```

Why two mounts and not one: a page and an API call are different promises. A
page is an address to send a browser to and may change how it looks tomorrow;
an API route is a contract. Keeping them apart means a new screen never
collides with an endpoint, and the gateway can publish, version or protect each
on its own terms. **The version lives in the gateway.** `/v2/auth` can point at
another deployment, or at this same `/api`, without a release here.

A redirect, a form action and the OIDC `redirect_uri` are addresses the browser
follows, so they must be the published ones. The service builds them from
`APP_PUBLIC_URL`, `AUTH_UI_PATH` and `AUTH_API_PATH` and from nothing else. Run
alone on a port, with no gateway: `AUTH_UI_PATH=/ui` and `AUTH_API_PATH=/api`.

A service that calls auth **inside** the cluster reaches the process itself,
with no gateway in between, so it names the mount: `<AUTH_SERVICE_URL>/api/session`.

`/healthz` is on neither surface: it is at the root, which no gateway rule
reaches. Probe it on the service's own address (`http://auth:3000/healthz`).
An internal-only route added later goes at the root for the same reason.

## Pages

| Published | In the service (under `/ui`) | |
|---|---|---|
| `/auth/login` | `GET /login` | **The sign-in page.** A button per IdP in `OIDC_IDPS`, "Other sign-in options" for the provider's own screens, and a plain sentence when a sign-in failed (`?error=`). Someone already signed in is sent straight on to `returnTo`. In dev mode it is the password form |
| `/auth/login/sso` | `GET /login/sso` | Off to the provider's own sign-in |
| `/auth/login/google` | `GET /login/:idp` | Off to one IdP, past the provider's screens — [below](#signing-in-straight-with-an-idp) |
| `/auth/oidc/callback` | `GET /oidc/callback` | Back from the provider. Register this as the redirect URI |
| `/auth/logout` | `GET /logout` | Sign out by navigation, then on to `returnTo`; `?sso=1` also ends the provider's session |
| `/auth/cli?state=…` | `GET /cli` · `POST /cli/approve` · `GET /cli/done` | Approve a terminal's sign-in |

Send a person to `/auth/login?returnTo=<where they were going>`. `returnTo` is a
path, or an absolute URL on an origin the realm publishes (`APP_PUBLIC_URL`,
`AUTH_RETURN_ORIGINS`); anything else becomes `/`.

**Language and theme.** The pages are in English and Turkish. A product passes
its own choice once, `?lang=tr` or `?theme=dark` on the link; it is remembered
in a cookie on the host (`bw_lang`, `bw_theme`), so the pages that follow a trip
to the provider and back agree, and so do org-service's pages. With no choice
made the language is the browser's (`Accept-Language`) and the theme is the
system's. Strings are in `src/pages/strings.ts`.

**One frame for the realm.** The frame, stylesheet, branding and the
`returnTo` rule come from `@baseworks/core/pages`, which org-service's pages use
too: a person going from sign-in to the members page sees one system.

The pages are server-rendered HTML with the stylesheet inline: no script, no
build step, nothing fetched from elsewhere. Every one is drawn through
`src/pages/layout.ts`, so the next screen (an account page, a consent screen) is
one function and one route in `src/routes/pages.ts`. They are sent with a policy
that forbids framing and script, and are never cached.

A product may still draw its own login page and link its buttons to
`/auth/login/<idp>`; `GET /v1/auth/idps` lists the names.

## API

Full contract: [`openapi.yaml`](./openapi.yaml), also served at
`/v1/auth/openapi.yaml`. Paths below are as published; inside the service each
is under `/api`.

| | |
|---|---|
| `GET /v1/auth/.well-known/service` · `/.well-known/jwks.json` · `/openapi.yaml` | Discovery, unauthenticated |
| `GET /v1/auth/session` · `GET /v1/auth/token` · `POST /v1/auth/logout` | The browser session: is there one, a token for it, end it (204) |
| `GET /v1/auth/idps` | The IdP names configured |
| `GET /v1/auth/start` · `GET /v1/auth/poll/:state` · `POST /v1/auth/approve` | CLI device flow |
| `POST /v1/auth/service-token` · `POST /v1/auth/exchange` | Tokens that are not a browser login |
| `POST /v1/auth/exchange-key` | An API token (`bwt_…`) for a realm token (below) |

### Exchanging an API token (2.3.0)

`POST /api/exchange-key { token: "bwt_…" }` — no Authorization header; the token
is the credential. auth asks iam (`<IAM_SERVICE_URL>/_/tokens/verify`, with a
60-second service token of its own; `IAM_BASE_PATH` is not used for this
internal call) and mints a realm token that lives `min(300, seconds until the API
token expires)`: `sub` is the actor id, `type: assistant` for every kind,
`kind`, `actor`, `credential_id`, `via` (`token`, or `key` for a machine),
`on_behalf_of` (agent), `role` (machine), `org_id` when bound, `access` when iam
answered one. Anything not a `bwt_` token, and every way a token can be dead, is
`401 invalid_token`, and so is a live token that cannot stand in the realm (an
agent with no person behind it, such as an old organization key of type
`agent`; a machine with no role or organization: audit reason
`unsupported_credential`); iam unreachable or wrong is `502 iam_unavailable`; no
`IAM_SERVICE_URL` is `503 exchange_unavailable`. **A revoked API token keeps
working for up to five minutes**, as long as a realm token minted before it
lives. `@baseworks/auth` 2.2.0 calls this from `requireAuth` (`AUTH_URL`).

### Upgrading from 1.x

2.0 moves where things are mounted. What a caller **outside** reaches at
`/v1/auth/...` is unchanged, so consoles, products and `bw` keep working; what
changes is the gateway rule and three addresses.

1. **Gateway.** `/v1/auth` must now be replaced with `/api`, not stripped, and
   `/auth` must be published, replaced with `/ui`. With a strip-only rule the API answers
   404. On flect this needs the expose list with `to`; until the broker has it,
   stay on 1.x.
2. **Redirect URI.** The default is now `<origin>/auth/oidc/callback`. Add it to
   the OIDC app, or set `OIDC_REDIRECT_URI` to the old address until you have.
   Both callbacks are served.
3. **Internal callers.** A service using `AUTH_SERVICE_URL` directly calls
   `/api/session`, `/api/token`, `/api/idps` — the root answers only `/healthz`.

Still served under `/v1/auth`, deprecated, and removed in 3.0 — the sign-in
navigations at their old addresses:

| Old | Now |
|---|---|
| `GET /v1/auth/login` | still starts a sign-in at the provider; send people to the page, `/auth/login` |
| `GET /v1/auth/login/:idp` | `/auth/login/:idp` |
| `GET /v1/auth/oidc/callback` | `/auth/oidc/callback` |
| `GET /v1/auth/logout` | `/auth/logout` |
| `GET /v1/auth/token?state=…` | redirects to `/auth/cli?state=…` |

One behaviour changed on purpose: a sign-in that fails at the callback now lands
on the sign-in page with the reason. It used to go to `/v1/auth/login`, which
was itself a redirect to the provider, so a refusal looped into another attempt.

### Signing in straight with an IdP

A product can keep its own login page, on its own domain, with "Continue with
Google" on it — or use this service's page, which does the same — and the
person never sees the provider's login screens. The button links to
`/auth/login/google?returnTo=…`; auth sends the authorize request with the
provider's IdP hint scope (`urn:zitadel:iam:org:idp:id:<id>`), the provider
hands over to Google at once, and the way back is the ordinary
`/auth/oidc/callback`. The provider still owns the user, the session and
account linking.

- `GET /v1/auth/idps` answers `{ "idps": ["google", "github"] }`, so a page
  draws its buttons from configuration. Names only; the provider's ids stay in
  config.
- An unknown name answers `404 unknown_idp` rather than falling back to the
  provider's own screen.
- No `prompt` is sent: the IdP shows its own account chooser.
- `OIDC_ORG_ID` pins the organization whose login settings apply. On the
  provider side, creating a user on first sign-in needs that organization to
  allow registration.
- In dev mode every one of these lands on the dev form.

### The CLI flow, and the one mistake clients make

`/start` returns a handle and the URL to approve (the page, `/auth/cli?state=…`,
unless `AUTH_CLI_APPROVE_URL` names a console's own screen); poll `/poll/{state}` until it
answers `done`. Poll until exactly `expires_in` and no longer — a shorter client
timeout reports failure while the link still works. An unknown handle and an
expired one both answer `expired`, because from the client's side they mean the
same thing: nobody approved in time.

## Field naming

Bodies are `snake_case` (ADR-043), which the OAuth2 fields — `token_type`,
`expires_in`, `client_id` — already were; the plane had been mixing the two.

Since 2.4.0 the same holds in code (workspace ADR 0003): properties of objects and
types (`expires_in_seconds` for minting, `legacy_secret` in the realm, the OIDC
config's `client_id`, `is_prod`, …) and the session as the code holds it
(`is_authenticated`, `expires_at`, `user_id`). Local variables, functions and
types keep TypeScript naming.

The **session cookie** keeps its own shape. It is storage, not a contract, and
renaming its keys would invalidate every session already in a browser — signing
everyone out to tidy up a field name. So the cookie is written with the keys it
has always had (`isAuthenticated`, `expiresAt`, `userId`) and read in either
spelling: a cookie from before 2.4.0 still signs the person in, and a release
rolled back to 2.3 still reads what 2.4 wrote.

`@baseworks/auth` 2.3.0 keeps its deprecated camelCase spellings (`auth.userId`,
`c.get('requestId')`, `mint({ expiresInSeconds })` …) for services that have not
moved; auth-service reads only the new names. They go when the last service has
moved. `buildOidcAuthUrl({ clientId, … })` (`@baseworks/auth/pkce`) is the CLI's
shared helper and keeps its spelling; so does the page query `?returnTo=` (a wire
name published in `openapi.yaml`).

## Audit lines (2.5.0)

auth-service has no store of its own, so what it does is recorded as **audit lines on
stdout**: one JSON object per line, nothing else on that line, written by one function,
`audit(event, fields)` in `src/lib/audit.ts`. They are for the infra log collector;
**retention is infra's**, not this service's. `AUTH_AUDIT=off` turns them off.

Every line has `audit: 1`, `ts` (ISO 8601 UTC), `event`, `service: "auth-service"`,
`request_id` (the caller's `X-Request-Id` when it looks like one), `ip` (first
`X-Forwarded-For`, else the socket), `user_agent`, `outcome` (`ok` | `refused`), and the
workspace-ADR-0004 envelope fields known at that point (`kind`, `actor`, `actor_id`,
`on_behalf_of`, `via`, `credential_id`, `client`, `org_id`). A refusal adds `reason`, from a
fixed vocabulary.

| `event` | when | actor |
|---|---|---|
| `sign_in` | OIDC callback, dev login | the person (`user:<id>`, `via: session`); `degraded: iam_sync_failed` if iam did not answer and the provider's subject was used |
| `sign_out` | `GET`/`POST /logout` | the person, if the cookie still says who |
| `sign_in_refused` | callback error, no code, no PKCE verifier, token exchange failed, no id_token, dev login with a wrong pair | none (`reason`: `oidc_denied`, `missing_verifier`, `token_exchange`, `no_id_token`, `bad_credentials`) |
| `cli_approval` | the terminal approval page and `POST /approve`: approved or refused | the person (none when nobody was signed in) |
| `exchange` | `/exchange` narrowing | the person, with the `org_id` they restricted it to |
| `exchange_key` | `/exchange-key` | on `ok` the principal the realm token says (agent with `on_behalf_of`, machine, person) and its `credential_id`; refused: none |
| `service_token` | `/service-token` | on `ok` `service:<name>`; refused: the (sanitised) `client_id` offered. With a named `audience`: `client_id`, `audience` and `expires_at` on `ok`, `client_id`, `audience` and `reason` (`unknown_audience`, `audience_not_allowed`) when refused |

**Never in a line**: a token, key, code, cookie, secret, password or PKCE verifier, nor an
API token beyond its credential id. Only the fields above are written (anything else passed
to `audit` is dropped), control characters in a value cannot start a second line, and a
value that looks like a JWT or an API token is replaced with `[redacted]` even in an allowed
field. A test feeds every route a known secret and asserts that none appears in stdout.

Known limit: an audit line is best effort. If writing stdout fails the request still
completes; nothing here can lose a sign-in because a log failed.

## OAuth for MCP clients (2.6.0)

auth-service is an **OAuth 2.1 authorization server** for MCP clients (workspace ADR 0006, MCP authorization
specification 2026-07-28): Claude Code, Claude Desktop and claude.ai first. A consent becomes an **agent in
iam** (`agent:<client>@<handle>`) with a rotating refresh token; the person sees and ends it on the Agents tab.

| Where (this service's API mount, published at `/v1/auth`) | What |
|---|---|
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata: `S256`, `client_id_metadata_document_supported`, `authorization_response_iss_parameter_supported`, `none` and `private_key_jwt`, `registration_endpoint`, scopes `read`, `write`, `offline_access`, and `agents` when a resource offers it |
| `GET /authorize` | checks the client and the exact redirect URI (a loopback `localhost`/`127.0.0.1`/`[::1]` registration ignores the port), PKCE `S256` required, `resource` must be a known MCP server; signs the person in if needed; the **consent page** (client name, where they are sent, localhost warning, organization from their memberships, read or read+write, "acts as `agent:…`"); skips it when an identical grant exists; redirects with `code`, `state`, `iss` |
| `POST /token` | form-urlencoded. `authorization_code` (`code_verifier`, `resource`); `refresh_token` (rotating; every failure is `invalid_grant`); `urn:ietf:params:oauth:grant-type:token-exchange` for the realm's MCP server |
| `POST /register` | Dynamic Client Registration (RFC 7591): public clients, `https` or loopback `http` redirects, rate limited, kept by iam |
| `POST /revoke` | RFC 7009; always 200 |

**The issuer has a path** (`AUTH_ISSUER=https://host/v1/auth`, the `iss` of every token). The metadata's `issuer` is exactly
that, and the endpoints are absolute URLs under it. A client finds the document by RFC 8414 *path insertion*, at the web
host root: `https://host/.well-known/oauth-authorization-server/v1/auth`. This service serves it on its own mount
(`/api/.well-known/oauth-authorization-server`); the gateway must map the first to the second. Local Caddyfile (the
operator's, root checkout):

```
	handle /.well-known/oauth-authorization-server/v1/auth {
		rewrite * /api/.well-known/oauth-authorization-server
		reverse_proxy localhost:3003
	}
```

On Flect, an `expose` entry for `/.well-known/oauth-authorization-server/v1/auth` on the web host, to this service's
`/api/.well-known/oauth-authorization-server`. With `AUTH_ISSUER` a bare origin the document is at
`/.well-known/oauth-authorization-server` instead, and `/authorize`, `/token`, `/register`, `/revoke` still sit under
`/v1/auth`.

- **Clients**: a Client ID Metadata Document (`client_id` is an HTTPS URL, fetched through an **SSRF guard**: https
  only, no redirects, the address is checked at connect time against private/loopback/link-local/metadata ranges,
  a **total** 5 s deadline (DNS, connect, headers and body: a server that dribbles bytes is cut off) and a 64 KB limit, port 443 only, cached by `Cache-Control` for at most an hour; the document's `client_id` must equal the URL
  and it names redirect URIs, never a secret); a registered client (`bwc_…`); a pre-registered one
  (`AUTH_OAUTH_CLIENTS`, JSON).
- **Resources**: `AUTH_MCP_RESOURCES` (comma-separated MCP URLs: the realm's own and each product's; a manifest lookup replaces
  it later). **Each resource gets its own `aud`**, and a refresh token stays with the one it was made for. A client that
  omits `resource` gets the single URL when there is exactly one; with several it must say.
- **Access token**: a realm JWT (ES256 only), `type: assistant`, `kind: agent`, `via: oauth`, `actor`,
  `on_behalf_of`, `org_id`, `access`, `credential_id` (the grant), `client_id`, **`aud` = the MCP resource**, **60 minutes**
  (`AUTH_OAUTH_ACCESS_SECONDS`, 60 to 86400, default 3600; clients such as Claude Code refresh when about five minutes are
  left, and every refresh rotates the refresh token, so a five-minute token meant a refresh on nearly every request). It is not a realm token: a realm service rejects it. The MCP server exchanges it (`/token`, RFC 8693,
  authenticated with its own service token, `AUTH_OAUTH_EXCHANGERS`, default `mcp`; it says which server it is with
  `resource`, and a token made for another server is `invalid_grant`) for a realm-audience token for the
  same agent, five minutes at most and never longer than the one it came from. **Every exchange asks iam whether the grant is
  still live** (`GET /_/oauth/grants/:id`: revoked, expired, agent suspended or removed, owner removed: `invalid_grant`,
  audit reason `grant_not_live_*`; iam not answering is a 502), so a revocation on the Agents tab stops tool calls within the
  realm token's five minutes although the access token itself still verifies for the rest of its hour.
- **Refresh**: `bwr_…`, held by iam (hashed), rotated each use; reuse revokes the chain; 30 days idle, 90 absolute. It
  is issued whether or not `offline_access` was asked for.
- **State in this service's KV**: the authorization code (60 s, single use) and the pending consent (10 min). Nothing
  durable.
- **Scope**: a client that sends none (Claude Code sends none) is asking for `read write`, the resource's scopes. When write is
  on offer the consent page preselects "read and write"; when only `read` was asked only read is offered. The person can
  always narrow it, and the audit `scope` is what was granted.
- **`/register`** accepts what RFC 7591 lets a server ignore (token endpoint auth method, grant and response types, scope,
  unknown fields; a non-https `logo_uri` is dropped, a long `client_name` cut to 120 characters) and answers with what it
  registered: a public client, `none`. Refused: redirect URIs that are not https or loopback http, none, or more than ten.
  Every answer writes an `oauth_register` line (`ok` with `client_id` and the redirect **hosts**; refused with `reason` and the
  offending `field` name, never values).
- **Claude Desktop** refuses an `http` authorization URL even on localhost; the Claude Code CLI allows `http://localhost`.
  Testing with Desktop locally needs https.
- **Audit lines** `oauth_authorize` (`consent_shown`, `approved`, `approved_remembered`, `consent_refused`,
  `invalid_request`) and `oauth_token` (`code_exchanged`, `refreshed`, `refresh_reuse_detected`, `exchanged`,
  `revoked`, refusals with a `reason`), with the client id, the resource, `resource_sent: yes|no` and the agent's
  envelope. Never a code, verifier, token or request id.
- **Consent is remembered only for https callbacks** (2.6.1). A grant identical to a live one (same person, client, resource,
  organization, access) skips the page only when this request's `redirect_uri` is https and not loopback. A loopback redirect
  is a program on the person's computer, which anything can claim to be by naming a public client's id (RFC 8252 §8.6, OAuth 2.1
  §7.5): it always sees the page, with the remembered organization selected.
- **Who asks must be an iam user.** A session left over from a degraded sign-in names only the provider's subject; `/authorize`
  refuses it (403, the "another person" page).
- **Authorization codes are taken atomically** (KV `take`: Redis `GETDEL`, a synchronous take in the in-process store): of two
  redemptions at once one gets the code. A code presented again after it was redeemed revokes the grant it produced
  (`oauth_token` step `code_reuse_detected`).
- **No remote logo.** The consent page shows the client's name and the host of its `client_id`, never an `<img>` from the client's
  server: that would tell it who is looking at a consent page.
- **Dynamic Client Registration is capped globally per hour in iam** (`IAM_OAUTH_REGISTER_PER_HOUR`): a flood of registrations
  blocks new registrations for everyone for that hour (Client ID Metadata Document clients and already registered clients are
  unaffected). The per-address limit on `/register` in this service trusts `X-Forwarded-For`, which only the gateway may set.
- Needs `IAM_SERVICE_URL`, the realm's signing key and **`ORG_SERVICE_URL`** (org-service's address; on Flect: auth `calls` org). Without it the consent page cannot list the person's organizations: it says "Organizations are not available on this server" and every grant acts without one, and at boot auth logs a warning when `AUTH_MCP_RESOURCES` is set but `ORG_SERVICE_URL` is not.

### Acting as a role agent, and sessions (2.7.0)

One connection (Claude Code) can act as any of its person's agents (`software@basri`). Design:
`role-agents-and-sessions-design.md` §5. Nothing changes for a connection that does not ask: no `agent`, no `session`,
no `agents` scope is exactly 2.6.5.

- **`agents` is an OAuth scope.** `scopes_supported` lists it when some resource offers it. **Which resources offer it is
  `AUTH_MCP_AGENTS_RESOURCES`**: a comma-separated subset of `AUTH_MCP_RESOURCES` (default none, so quillpath's server is never
  asked for it; set it for the MCP server whose tools take `as`, e.g. clave's). On such a resource a client that sends no
  scope is asking for `read write agents`, and the consent page adds a line: "It can work as any of your agents (software,
  platform, and new ones it names)." A client that names scopes gets `agents` only if it named it; on a resource that does not
  offer it the scope is left out (the token response's `scope` says what was granted). The form cannot add it. The grant is
  created in iam with `scopes`; `/grants/find` is given `scopes` when `agents` is asked for, so a person who agreed without it is
  asked again once the client adds it (the step-up of the MCP authorization specification), and not again after. Existing grants
  are not migrated: they keep working as themselves.
- **Exchange, `agent=<name>`**: instead of the liveness call auth calls iam's `POST /_/oauth/grants/:id/act-as` (liveness,
  scope, name, standing and limits in one) and mints the realm token for the role agent: `sub`, `actor` (the role agent),
  `on_behalf_of`, `credential_id` (the grant), `act: { sub, actor }` (the connection, RFC 8693 §4.1), `access`, `org_id`,
  `client`, `client_id`. `access` is iam's answer cut by the subject token's: **never wider than the grant**. The answer is checked
  against the subject token (same connection, person, organization); a mismatch is `invalid_grant` and no token.
- **Exchange, `session=<id>`**: visible ASCII, 1 to 64 characters, written as `sid`, with or without `agent`.
- **Refusals** (nothing minted, nothing created): iam `grant_not_live` → `invalid_grant` (`grant_not_live_<reason>`);
  `invalid_agent_name`, `agent_inactive`, `agent_removed`, `agent_limit` → `invalid_target` (the audit `reason` is iam's code); a
  name that does not match `^[a-z][a-z0-9-]{0,31}$` is `invalid_target` (`agent_name_invalid`) without asking iam; a bad
  `session` is `invalid_request` (`session_invalid`); **`insufficient_scope` → 403 `{ error: "insufficient_scope", scope:
  "agents" }`**, the one refusal an MCP server tells apart, to send its client the step-up challenge naming `agents`; iam not
  answering or answering what it should not is a 502.
- **Audit**: an `oauth_token` line `exchanged` adds `agent` (the name asked for), `act` (the connection's actor) and
  `session_id`; `actor` is the role agent. Refusals carry `agent`, `session_id` when valid, and `grant_id`.
- Needs iam 0.11.0 for `agent=` and for the `agents` scope; without `agent`, iam 0.10.1 is enough.

### A connection never works as itself (2.8.0)

Design §3a. Before, a connection that named no role worked as its own agent (`claude-code@basri`), which stands for no role.
Now the connection is only a **credential**; every call works as a named agent of the person.

- **Consent page, "This connection works as"**: the person's active agents (the agents that stand for OAuth connections are not
  offered), or a new name (`^[a-z][a-z0-9-]{0,31}$`), preselected with the agent this client last used (iam's `suggested_agent`
  on `/preview` when it gives one), else the client's name. English and Turkish. A name typed wins over the list. **The choice is required**: the name field is `required` when there is no list, and a POST that
  sends neither `default_agent` nor `new_agent` (or empty ones) is a 400 page with the request kept, never a silent fallback. The
  client's name may be the prefilled suggestion, even when it is the connection agent's own name. A name that does not match, or a
  list value that is not one of the person's agents, is the same 400 page (Back works). The choice is `default_agent` on `POST
  /_/oauth/grants`; iam resolves or creates it by the rules of acting as (name, limits, removed name not re-created, suspended
  refused) **without needing the `agents` scope**: the person chose it on this page. The audit lines record it (`default_agent`).
- **Remembered consent** skips the page only for a grant that already has a chosen default agent. A grant from before 0.12 (its
  default is the connection itself) is asked once.
- **Exchange without `agent`**: the live answer of `GET /_/oauth/grants/:id` carries `default_agent { id, name, actor, state }`;
  the realm token is for that agent (`sub`, `actor`) with **`act { sub, actor }` = the connection, always**. A grant with no default
  agent chosen (old grants) works as the connection: `sub` = `act.sub`, `act` still present. A default agent that is suspended or
  removed is `400 invalid_target` with `error_description` `agent_inactive` or `agent_removed`; the grant is not revoked, and the
  person picks another default on the Agents tab.
- **Exchange with `agent`**: as 2.7.0 (needs the `agents` scope); `act` present.
- The MCP **access token** is still the connection's own (it is the credential); only the realm token names the working agent.
- **2.8.1, a choice that cannot work is never sent on to a code.** The suggestion (iam's `suggest-default`, else the client's name) is
  checked with iam (`POST /_/oauth/agents/check`, nothing written): one that was removed, is suspended or is over the limit is not offered,
  the field is empty and the page says why. The POST checks the chosen name the same way before a code is issued; if it cannot work, or
  is not one of the person's agents, the consent page is shown again with the reason in words (400) and the request kept; if iam does not
  answer the check, the page says "Try again" (503) and nothing is issued. **Remembered consent** (https callback) now applies only to a person
  with at most one organization, and only when the grant's default agent is active; with several organizations the page is always shown, with the
  organization chosen last (the grant that expires last) and the default agent preselected, so a person who reconnects can pick another
  organization. Loopback rules unchanged.
- Needs iam 0.12.0 (0.12.3 for the checks).

## Known gaps

- **No revocation.** A token is valid until it expires; signing out clears cookies
  only. Every token carries a `jti` so a deny list can be added without a format
  change.
- **Login state lives in the cache.** With no `KV_CACHE_URL` the service falls
  back to an in-process cache, which is correct for one replica and wrong for
  several: `/start` and `/poll` would land on different pods and the flow would
  break. Bind a Redis cache before scaling out.

## Development

```
pnpm dev     # tsx watch, reads .env.local
pnpm test    # vitest
pnpm build   # tsup
```

`.env.local` needs `AUTH_SIGNING_KEY` (from `pnpm keygen`) even on a laptop: since
2.10 there is no unsigned or HS256 mode, and the service does not start without it.

### Dev mode: a password instead of an identity provider

A realm on a laptop should not need a Zitadel project before anyone can open
the console. Set `AUTH_DEV_MODE=1` and the sign-in page becomes a
username/password form; the account is printed when the service starts:

```
  auth-service: DEV MODE — no identity provider, password sign-in
    sign in at  http://localhost:8080/auth/login
    user        admin
    password    1cbbrmMplLFHRcmp
```

The password is new on every start unless `AUTH_DEV_PASSWORD` fixes it;
`AUTH_DEV_USER` renames the account. Past the form everything is the ordinary
path — the same signed session, the same identity token, the same IAM `/sync`
— so the console and `bw login` work unchanged. The identity is always
`urn:baseworks:dev` + the username, so with IAM present it keeps one user id,
and its memberships, across restarts.

In dev mode `/oidc/callback` answers 404, `/logout?sso=1` is a local logout,
and every other way into a sign-in (`/login/sso`, `/login/:idp`, the deprecated
`/v1/auth/login`) redirects to the form.
**Under `NODE_ENV=production` the service refuses to start** with
`AUTH_DEV_MODE` set: a realm entered with a password from an env var has no
identity provider, and that must never be one flag away from production.
`/healthz` says `dev: true` and `/.well-known/service` lists `dev-login` in
place of `oidc-login`, so nothing has to guess.

Build the image from the monorepo root:

```
podman build -f projects/auth-service/Dockerfile.workspace -t auth-service:<tag> .
```

The standalone `Dockerfile` is deprecated: `npm ci` cannot resolve the
`workspace:*` dependencies this service now uses.
