# Roadmap

AnvilID aims to be the easiest open-source identity platform to self-host: one binary, no
configuration to start, and standards-correct OpenID Connect. This page summarizes what has been
released and what comes next. Plans can change; the [changelog](https://github.com/specianic/anvil-id/blob/main/CHANGELOG.md)
and the [releases page](https://github.com/specianic/anvil-id/releases) are the record of what
actually shipped.

## Released

| Version | Released | Theme |
| --- | --- | --- |
| 0.1.0 | 2026-11-25 | First login: zero-config binary, authorization code with PKCE, refresh tokens, client credentials, password sign-in, setup of the first administrator |
| 0.2.0 | 2026-11-25 | Secure by default: passkeys, TOTP and recovery codes, consent, sessions, brute-force protection, audit log, introspection and revocation, key rotation, admin console |
| 1.0.0 | 2026-11-28 | Credible for business: social sign-in and account linking, MFA policy, logout, theming and translations, multi-tenant administration, roles, webhooks, declarative configuration, dynamic client registration, organizations with enterprise SSO, pushed authorization requests, a headless flow API, user import and export, and a compatibility promise for 1.x |

0.3 and 0.4 were development milestones that were never published as releases; their features
shipped in 1.0.0. Release candidates 1.0.0-rc.1 to rc.4 preceded 1.0.0. See
[Upgrading](UPGRADING.md) for the details of each step and [Compatibility policy](COMPATIBILITY.md)
for what 1.x promises.

## Next: 1.1 Developer experience

The next minor release makes AnvilID the easiest identity provider to develop and test against,
locally and in CI. Planned:

- **Seed on start:** apply a tenant configuration document and import test users from files when
  the server starts, idempotently.
- **Admin access from the environment:** an admin API client whose secret comes from an environment
  variable, so CI needs no interactive setup link.
- **`anvilid dev`:** one command for a ready-to-use local instance with a sample client and users.
- **Development mailbox:** read verification, recovery and sign-in emails in development without
  running a separate SMTP server.
- **CI recipes and a GitHub Action:** start AnvilID as a service in CI pipelines, and Testcontainers
  recipes for integration tests.
- **Framework quickstarts:** guides with runnable, tested example applications.
- **Test helpers:** documented ways to sign test users in from automated tests, built on the real
  sign-in flows.

Every development and test capability is an explicitly enabled feature built on the existing flows;
none of them is a backdoor that mints tokens for arbitrary users.

## In parallel: certification track

- **OpenID certification:** the OpenID conformance suite already runs in CI; filing for formal
  certification is planned. AnvilID is **not** certified today.
- **External security review:** an independent review of the security-sensitive surface, with
  fixes released in 1.x ([scope](SECURITY-REVIEW-SCOPE.md)).
- **SAML 2.0 sign-in:** experimental and off by default in 1.0. It can leave experimental status
  after the external review and testing against real identity providers ([SAML](SAML.md)).

## Later: 2.0

Themes from the [product requirements](PRD.md) planned for 2.0 include:

- AnvilID as a **SAML identity provider** for applications that only speak SAML.
- A **Terraform provider** for the management API.
- SCIM 2.0 provisioning per organization and a read-only LDAP facade.
- Sender-constrained tokens (DPoP), token exchange for delegation, API keys and agents as
  first-class principals.
- A forward-auth endpoint for reverse proxies.

## Influence the roadmap

- Open a [feature request](https://github.com/specianic/anvil-id/issues/new/choose) that describes
  the problem you want solved.
- Start or join a conversation in GitHub Discussions.
- Pick up a good first issue from the
  [contributor guide](https://github.com/specianic/anvil-id/blob/main/CONTRIBUTING.md#good-first-issues).
