# Security policy

Please report security issues privately through GitHub's
[Report a vulnerability](https://github.com/dotlabshq/auth-service/security/advisories/new) on this
repository, or by email to **security@dotlabs.dev** (English or Turkish). Do not open a public issue.

auth-service is a realm's only token issuer: a flaw that lets someone mint, forge, replay or widen a token, read a
signing key, or sign in as someone else is in scope and is treated as critical.

- We acknowledge within 5 business days and send a first assessment within 15.
- We coordinate disclosure: by default 90 days, or when a fix is released if sooner.
- Good-faith research within this policy is welcome. Please do not degrade a running service, access
  other people's data beyond what is needed to show the issue, or use social engineering.
- Scope: this code and the `ghcr.io/dotlabshq/auth-service` image. auth-service publishes no npm package;
  `@baseworks/auth` (the library services use to verify its tokens) has its own repository. For someone
  else's deployment, report issues in the code, not in that deployment.
- There is no bug bounty; we credit reporters in the release notes if they wish.

## Supported versions

| Version | Supported |
|---|---|
| the latest release (2.10.x) | yes: fixes ship as a new patch release |
| older releases | no: upgrade to the latest |
