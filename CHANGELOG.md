# Changelog

All notable changes to AnvilID are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and from 1.0.0 on AnvilID follows
[semantic versioning](https://semver.org/) as described in
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md). Upgrade steps for every release are in
[docs/UPGRADING.md](docs/UPGRADING.md).

## [Unreleased]

### Added

### Changed

## [1.0.0] - 2026-11-28

The same code as 1.0.0-rc.4; only the documentation and the version number changed. No new
migrations, configuration, API or behaviour changes. From this release the 1.x compatibility
promise applies.

### Changed

- 1.0 prereleases receive no further fixes; 1.0.x is the supported line (SECURITY.md).

## [1.0.0-rc.4] - 2026-11-28

An operability and user-experience release.

### Added

- Management API: optional client fields `client_uri` and `initiate_login_uri` (a "Back to {app}"
  link on hosted pages for static clients), `POST .../users/{user_id}/recovery` to send a user the
  password-reset email, and `smtp_configured` in `GET /api/admin/v1/system/info`.
- Tenant YAML: `branding.logo` and `organizations[]`.

### Changed

- Enabling an incomplete upstream connection answers 422 naming the missing field; incomplete
  connections are hidden from sign-in.
- Sign-in, registration, recovery and verification pages use post/redirect/get: a refused form
  `POST` answers 303 to the same page.
- Detours (create account, forgot password, start over) keep the application's authorization
  request; used or expired emailed links fail when opened, before any input.
- Account pages show who is signed in, confirm destructive actions on a server-rendered page and
  show session times in UTC.
- Friendlier error pages; the technical detail line appears only in development mode.
- New default theme palette with self-hosted fonts.
- Migrations: SQLite `0011_release_1_0_rc4`, Postgres `0009_release_1_0_rc4` (additive).

## [1.0.0-rc.3] - 2026-11-27

### Added

- Admin-only server version (`GET /api/admin/v1/system/info`), shown in the console footer to
  signed-in administrators.

### Fixed

- Confirming a link to an upstream account whose address is not revealed (Microsoft) works without
  a password.
- Scrollable console tables are keyboard-focusable named regions.

## [1.0.0-rc.2] - 2026-11-27

### Added

- Automated SAML interop tests against real identity provider software in CI.

### Fixed

- Account-link confirmation works for users without a password; an expired flow shows a specific
  message.

## [1.0.0-rc.1] - 2026-11-27

First 1.0 release candidate. Includes everything developed for the unpublished 0.3 and 0.4
milestones and the 1.0 feature set.

### Added

- Social sign-in (Google, Apple, Microsoft, GitHub, generic OIDC and OAuth 2) with account
  linking, MFA policy and step-up, email code and magic link sign-in.
- RP-Initiated and Back-Channel Logout, resource indicators, branding, translated pages and an
  account page.
- Multi-tenant console, roles and permissions in tokens, custom user attributes, signed webhooks,
  declarative tenant configuration in YAML, dynamic client registration and Client ID Metadata
  Documents for MCP clients and AI agents.
- Organizations with members, roles, invitations, verified domains, per-organization OIDC
  connections with just-in-time accounts and home-realm discovery; SAML 2.0 sign-in as an
  experimental feature (off by default).
- Pushed authorization requests (RFC 9126), the headless flow API (`/api/flows/v1`), agent
  clients on the consent screen, user import and export (including a GDPR export).
- Multi-node operation on Postgres with shared rate limits in Redis, Prometheus metrics,
  OpenTelemetry traces, a Helm chart and Docker Compose examples.

## [0.2.0] - 2026-11-25

"Secure by default."

### Added

- Passkeys, TOTP with recovery codes, consent screen, session management, brute-force protection
  and rate limiting, audit log, token introspection and revocation, automatic signing-key rotation,
  `form_post` response mode, tenant email templates and SMTP settings, and the admin console at
  `/console/`.

### Changed

- Existing clients default to `consent_mode = required`; set `skip_first_party` to keep the 0.1
  behaviour.

## [0.1.0] - 2026-11-25

"First login." The first release.

### Added

- A single binary that starts with no configuration (SQLite by default, Postgres optional).
- OpenID Connect provider: authorization code with PKCE, refresh-token rotation, client
  credentials, discovery and JWKS.
- Password sign-in, registration, email verification and recovery; setup page for the first
  administrator; management API.

[Unreleased]: https://github.com/specianic/anvil-id/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/specianic/anvil-id/releases/tag/v1.0.0
[1.0.0-rc.4]: https://github.com/specianic/anvil-id/releases/tag/v1.0.0-rc.4
[1.0.0-rc.3]: https://github.com/specianic/anvil-id/releases/tag/v1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/specianic/anvil-id/releases/tag/v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/specianic/anvil-id/releases/tag/v1.0.0-rc.1
[0.2.0]: https://github.com/specianic/anvil-id/releases/tag/v0.2.0
[0.1.0]: https://github.com/specianic/anvil-id/releases/tag/v0.1.0
