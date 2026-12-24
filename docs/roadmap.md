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
| 1.1.0 | 2026-12-10 | Developer experience: seed on start, an admin API client from the environment, `anvilid dev`, a development mailbox, a GitHub Action and CI recipes, Testcontainers recipes, and six framework quickstarts with examples that CI signs into |
| 1.1.1 | 2026-12-11 | ID token claims option: an optional, per-application setting (`id_token_scope_claims`, off by default, set only by an administrator) that also puts the claims of the granted `email` and `profile` scopes in the ID token, for client libraries that read only the ID token |
| 1.2.0 | 2026-12-19 | Operator setup: admin API clients created, rotated and deleted in the console (Security > Admin API access, secret shown once, no file or restart), the environment admin client read-only there and in the admin API, and an opt-in SAML login hint (`send_login_hint`, off by default) that passes the email entered at sign-in to the IdP |

0.3 and 0.4 were development milestones that were never published as releases; their features
shipped in 1.0.0. Release candidates 1.0.0-rc.1 to rc.4 preceded 1.0.0. See
[Upgrading](UPGRADING.md) for the details of each step and [Compatibility policy](COMPATIBILITY.md)
for what 1.x promises.

## Next: 1.x

- **1.6.0:** authenticator-app sign-in for people without a password, and OpenTelemetry logs and
  metrics next to traces, with child spans and new metrics.
- **1.5.0:** self-service account deletion, recovery codes for passkey-only users, and key set
  URLs (`jwks_uri`) for `private_key_jwt` applications.
- **1.4.0:** closes lifecycle gaps found after 1.3.0 (rename, cancel, resend, leave and decline
  where only create or view existed).
- **1.3.0:** a UI/UX overhaul of the admin console and the end-user pages: task
  language and grouped navigation, guided application, email and webhook flows, a phone layout, an
  account overview page, clearer sign-in pages, and an objective UX gate in the e2e suite.
- Smaller items deferred from 1.0 (see [Upgrading](UPGRADING.md)).

See the [testing guide](guides/testing-your-app.md) for what 1.1 added for developers.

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
