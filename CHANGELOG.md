# Changelog

Releases before 2.9.0 are described in the README and the git history.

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
