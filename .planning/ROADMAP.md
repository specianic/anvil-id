# Roadmap: AnvilID

## Overview

AnvilID 1.0 is built in release-sized steps that mirror docs/ARCHITECTURE.md §18. Phase 1 (M0) proves
the stack: dual SQLite/Postgres storage, a static musl binary and the OpenID conformance suite in CI.
Phase 2 (0.1) delivers the core value: a zero-config binary that issues tokens exactly to spec through
authorization code + PKCE with every security check tested. Phases 3–5 (0.2–0.4) harden it (passkeys,
MFA, consent, audit), make it fit real-world logins (social, logout profiles, theming, i18n) and make
it operable (multi-tenant console, RBAC, webhooks, declarative config, HA, MCP basics). Milestone M5
(1.0) is split into two phases: Phase 6 delivers the B2B features (organizations, per-org SAML/OIDC
SSO, home-realm discovery), and Phase 7 completes the protocol surface and the release gate (PAR,
headless flow API, user import/export, OpenID certification, external security review).

## Phases

**Phase Numbering:**
- Integer phases (1, 2, 3): Planned milestone work
- Decimal phases (2.1, 2.2): Urgent insertions (marked with INSERTED)

Decimal phases appear between their surrounding integers in numeric order.

- [x] **Phase 1: Foundations and Spikes (M0)** - Workspace, CI and the three stack spikes (dual storage, static binary, conformance in CI) (completed 2026-11-25)
- [x] **Phase 2: Release 0.1 "First login"** - Zero-config binary with spec-correct auth code + PKCE, refresh, client credentials, password login and bootstrap admin (completed 2026-11-25)
- [x] **Phase 3: Release 0.2 "Secure by default"** - Passkeys, TOTP, consent, sessions, brute-force protection, audit log, introspection/revocation, key rotation, admin console v1 (completed 2026-11-25)
- [x] **Phase 4: Release 0.3 "Real-world logins"** - Social login, account linking, MFA policy, logout profiles, theming, i18n, account page, resource indicators
- [x] **Phase 5: Release 0.4 "Operate it"** - Multi-tenant console, RBAC, webhooks, declarative config, DCR, MCP basics, HA on Postgres, observability, Helm
- [x] **Phase 6: Release 1.0 "Credible for business" (Organizations and SSO)** - Organizations, per-org SAML/OIDC SSO with JIT, home-realm discovery, complete admin console
- [x] **Phase 7: Release 1.0 "Credible for business" (Certification and release)** - PAR, headless flow API, agent consent, user import/export, API stability, OpenID certification, external security review
- [x] **Phase 07.1: Operability and UX (rc.4)** (INSERTED) - UX review fixes, console user management, guided defaults, Specianic design system, YAML logos/orgs, e2e for every fix (completed 2026-11-28)
- [ ] **Phase 8: Release 1.x "Certified" (post-1.0)** - OpenID certification filed, external security review with fixes, SAML sign-in tested against real IdPs and experimental flag removed
- [x] **Phase 9: Release 1.1 "Developer experience" (post-1.0 priority)** - AnvilID as the easiest IdP to develop and test against: seed on start, `anvilid dev`, dev mailbox, CI recipes and GitHub Action, framework quickstarts with tested examples (completed 2026-12-11)
- [x] **Phase 09.1: ID token claims option (1.1.x)** (INSERTED) - Optional per-client setting to also put email/profile claims in the ID token (off by default); ships as 1.1.1 (completed 2026-12-11)
- [x] **Phase 09.2: Operator UX (1.2.0)** (INSERTED) - Admin API clients created from the console (secret shown once, rotate, delete), SAML login hint per connection (off by default) (completed 2026-12-19)
- [x] **Phase 09.3: UI/UX overhaul (1.3.0)** (INSERTED) - Fix the 2026-12-20 UI/UX audit: wayfinding, task language, shared primitives, guided next steps, designed phone layout, objective UX checks in e2e (completed 2026-12-21)

## Phase Details

### Phase 1: Foundations and Spikes (M0)
**Goal**: The chosen stack is proven viable: the workspace builds and tests with one command, CI enforces the architecture rules, and the three risk spikes succeed (or the stack decision is revisited per ARCHITECTURE.md §2.1)
**Depends on**: Nothing (first phase)
**Requirements**: FND-01, FND-02, FND-03, FND-04, FND-05
**Success Criteria** (what must be TRUE):
  1. A contributor runs one command to build, lint and test the Cargo workspace, and every PR runs fmt, clippy, cargo-deny and tests in CI
  2. CI fails a PR that adds an I/O dependency to the core crate or imports a concrete storage crate from the web crate
  3. The shared storage contract suite (tenant repository + atomic `consume_code`, including a concurrency test showing exactly one winner) passes on both SQLite and Postgres, and the duplication cost is recorded
  4. CI produces static musl release binaries for amd64 and arm64 (aws-lc-rs, mimalloc, embedded assets) and reports binary size and idle memory
  5. CI starts a fresh binary and runs the OpenID conformance suite against it end to end
**Plans**: 8 plans in 5 waves

Plans:
- [x] 01-01-PLAN.md — Workspace skeleton, toolchain, Cargo.lock, storage ports in anvil-core, justfile (wave 1)
- [x] 01-02-PLAN.md — cargo-deny policy, dependency-rule checker + self-test, ci.yml (wave 2)
- [x] 01-03-PLAN.md — Spike A: shared contract suite + SQLite backend + .sqlx (wave 2)
- [x] 01-04-PLAN.md — anvil-web router (discovery, assets, 501s) + `anvilid serve` with mimalloc (wave 2)
- [x] 01-05-PLAN.md — Spike A: Postgres backend on testcontainers + duplication cost (wave 3)
- [x] 01-06-PLAN.md — Spike C: conformance harness (Config OP plan, ratchet) + conformance.yml (wave 3)
- [x] 01-07-PLAN.md — Spike B: storage wiring in anvilid, static musl build, size/RSS, release-build.yml (wave 4)
- [x] 01-08-PLAN.md — Phase gate: `just ci`, push + CI green (checkpoint), spike verdicts (wave 5)

### Phase 2: Release 0.1 "First login"
**Goal**: Anyone can start one binary with zero configuration and have a sample app log users in through a standards-correct OIDC provider, with every in-scope security control enforced and covered by a negative test
**Depends on**: Phase 1
**Requirements**: OIDC-01, OIDC-02, OIDC-03, OIDC-04, OIDC-05, OIDC-06, OIDC-07, OIDC-08, OIDC-09, OIDC-24, AUTH-01, AUTH-02, AUTH-03, UI-01, ADM-01, ADM-03, OPS-01, OPS-02, OPS-05, SEC-01, SEC-04, SEC-06, SEC-07, QUAL-01, QUAL-02, QUAL-04
**Success Criteria** (what must be TRUE):
  1. The sample app in `examples/` logs a user in with authorization code + PKCE (S256), refreshes with rotation, and calls UserInfo, on both SQLite and Postgres
  2. OpenID conformance **Basic OP** and **Config OP** test plans pass in CI
  3. A scripted CI check goes from zero-config `docker run` to a completed login in the sample app in 2 minutes or less; on an empty database the operator gets a one-time setup URL and there are no default credentials
  4. Every ARCHITECTURE.md §11 control in scope has a passing negative test (wrong/unregistered redirect URI, missing or `plain` PKCE, code reuse, refresh reuse revoking the family, bad client secret, replayed `jti`, CSRF failure), and the test suite runs on both backends
  5. A user can self-register, verify their email, log in with a password and recover the account through built-in pages with no external assets, and an admin can manage tenants, clients and users through the OpenAPI management API
**Plans**: 23 plans in 7 waves

Plans:
- [x] 02-01-PLAN.md — Dependency foundation (all manifests, lockfile, recipes, workflows) + anvil-jose (keys, KEK, JWKS, signing, client assertions, PKCE) (wave 1)
- [x] 02-02-PLAN.md — Domain model, storage/service ports, CoreError, FormDescription, core module skeleton, full contract suite, transitional backend shims (wave 1)
- [x] 02-03-PLAN.md — Default theme: page + email templates, CSS, stable selector contract (wave 1)
- [x] 02-04-PLAN.md — Sample RP (examples/node-rp, openid-client) + Playwright skeleton and helpers (wave 1)
- [x] 02-05-PLAN.md — SQLite backend for all 0.1 ports, contract green, plaintext inspection (wave 2)
- [x] 02-06-PLAN.md — Postgres backend for all 0.1 ports, contract green, plaintext inspection (wave 2)
- [x] 02-07-PLAN.md — Core authorize: request validation, redirect matching, PKCE policy, prompt/max_age decisions, code issuance (wave 2)
- [x] 02-08-PLAN.md — Core token side: client auth, KeyService, grants, token minting, AT verification, UserInfo (wave 2)
- [x] 02-09-PLAN.md — Core flows (login, registration, verification, recovery, setup form) + SessionService (wave 2)
- [x] 02-10-PLAN.md — Core management: tenant/client/user services, admin scopes, BootstrapService (wave 2)
- [x] 02-11-PLAN.md — anvil-mail: templates, SMTP transport, outbox worker (wave 2)
- [x] 02-12-PLAN.md — Web shell: AppState, tenant resolution, errors, CSRF/CSP/cookies, renderer, Argon2/HIBP adapters, test harness (wave 2)
- [x] 02-13-PLAN.md — Discovery (both paths), JWKS, /authorize + continue, authorize-side security tests (wave 3)
- [x] 02-14-PLAN.md — /token and /userinfo, token-side security tests (wave 3)
- [x] 02-15-PLAN.md — UI handlers (login, registration, verification, recovery, setup) + CSRF/cookie/CSP/enumeration tests (wave 3)
- [x] 02-16-PLAN.md — OpenAPI 3.1 management API with admin scopes + drift check (wave 3)
- [x] 02-17-PLAN.md — Fuzz targets (JWT, assertion, authorize, redirect) + SEC-06 release-graph gate (wave 3)
- [x] 02-18-PLAN.md — Binary wiring: zero-config, figment config, CLI, bootstrap, TLS listener, jobs, conformance ratchet refresh (wave 4)
- [x] 02-19-PLAN.md — Conformance gate: Basic OP + Config OP over TLS (wave 5)
- [x] 02-20-PLAN.md — Container image < 50 MB, QUAL-04 ≤ 2 min on both backends, Playwright self-service e2e (wave 5)
- [x] 02-21-PLAN.md — Phase gate: security-test map, `just ci`, docs sync, push + CI green (checkpoint) (wave 6)
- [x] 02-22-PLAN.md — Gap closure: seal email outbox payloads at rest with the KEK; worker opens before render; plaintext tests on both backends (wave 3)
- [x] 02-23-PLAN.md — Gap closure (OPS-01): tag-triggered release pipeline; v0.1.0 published from `release/0.1` (binaries, checksums, multi-arch image) (wave 7)

Note: the multi-tenant data model and the `serve`, `migrate`, `config` and `admin setup-url` CLI commands land here; ORG-01 and ADM-07 are mapped to Phase 5, where they are completed.

### Phase 3: Release 0.2 "Secure by default"
**Goal**: Users can sign in with modern, phishing-resistant methods under hardened defaults, and admins can see and control what happens in their tenant
**Depends on**: Phase 2
**Requirements**: OIDC-10, OIDC-11, OIDC-13, OIDC-15, OIDC-25, AUTH-04, AUTH-05, AUTH-09, AUTH-10, UI-02, UI-07, ADM-04, SEC-02, SEC-05, OPS-04, OPS-06
**Success Criteria** (what must be TRUE):
  1. Passkey (including usernameless) and TOTP enrollment and login e2e tests pass with a virtual authenticator
  2. OpenID conformance **Form Post** plan passes; resource servers can introspect and clients can revoke tokens; tokens can be signed with RS256, ES256 or Ed25519, and signing keys rotate on schedule with JWKS overlap
  3. Brute-force and rate-limit tests pass (per-account and per-IP throttling, correct client IP behind a trusted proxy), and the axe accessibility audit of the login pages is clean, with the password flow working without JavaScript
  4. Users see a consent screen that is remembered and revocable, can list and revoke their sessions, and admins can review users, clients, sessions and the audit log in admin console v1
  5. An upgrade test migrates a 0.1 database to 0.2 in CI without data loss, and destructive migrations refuse to run without an explicit flag
**Plans**: 29 plans in 7 waves

Plans:
- [x] 03-01-PLAN.md — All Phase 3 dependencies (deny rsa wrapper) + anvil-jose ES256/Ed25519 JWS/JWK, per-alg at_hash, TOTP, peppered recovery codes (wave 1)
- [x] 03-02-PLAN.md — Core model/ports for all of Phase 3, AuditAction + AuditService, pre-declared modules, full contract suite, backend shims (wave 1)
- [x] 03-03-PLAN.md — Admin console SPA scaffold (Vite/React/TanStack/shadcn, OpenAPI types, oidc-client-ts), Users + Clients pages, Node CI job (wave 1)
- [x] 03-04-PLAN.md — E2E infra (CDP authenticator, axe, TOTP helper, nojs project) + WCAG 2.2 AA baseline of Phase 2 pages (wave 1)
- [x] 03-05-PLAN.md — SQLite 0.2 migrations (incl. no-transaction token_family rebuild) + all new repos, contract green (wave 2)
- [x] 03-06-PLAN.md — Postgres 0.2 migration + all new repos, contract green (wave 2)
- [x] 03-07-PLAN.md — The single keyed limiter in anvil-cache (governor GCRA + progressive backoff, two-tier gate) (wave 2)
- [x] 03-08-PLAN.md — Trusted-proxy client IP + RequestContext, ConnectInfo in the binary, skeleton route modules, TestApp::storage_arc (wave 2)
- [x] 03-09-PLAN.md — webauthn-rs adapter for PasskeyCeremonies, SVG QR renderer, webauthn.js (wave 2)
- [x] 03-10-PLAN.md — Rotation planner + KeyRotationService, per-client ID-token alg, JWKS cache headers (wave 3)
- [x] 03-11-PLAN.md — form_post response mode via one core response builder (wave 3)
- [x] 03-12-PLAN.md — Core login flow: usernameless passkey, TOTP/recovery second factor, attempts, audit, transactional recovery notice (wave 3)
- [x] 03-13-PLAN.md — Limiter wiring: route-class layer on by default, per-client token limit, brute-force helpers, CAPTCHA (wave 3)
- [x] 03-14-PLAN.md — Account security: passkey registration, TOTP enrolment + recovery codes, removal (wave 3)
- [x] 03-15-PLAN.md — Tenant email templates (fuel, compile check) + per-tenant SMTP + synchronous test send (wave 3)
- [x] 03-16-PLAN.md — Destructive-migration guard + flag, 0.1→0.2 upgrade tests on both backends, migration lint/immutability (wave 3)
- [x] 03-17-PLAN.md — Consent (decide/remember/deny/revoke) + connected apps page (wave 4)
- [x] 03-18-PLAN.md — Opaque vs JWT access tokens, /introspect, /revoke, Phase 3 discovery metadata (wave 4)
- [x] 03-19-PLAN.md — Sessions: idle/absolute timeouts, throttled touch, list/revoke (wave 4)
- [x] 03-20-PLAN.md — Login UI: passkey button, second-factor page, brute-force protection + CAPTCHA escalation (wave 4)
- [x] 03-21-PLAN.md — Core management: admin audit, new client/tenant settings, console client reconciliation (wave 4)
- [x] 03-22-PLAN.md — Console embedding at /console/* (pre-compressed negotiation, caching, SPA fallback, placeholder) (wave 4)
- [x] 03-23-PLAN.md — Management API 0.2: sessions, credentials, audit query, email templates/SMTP, new fields, OpenAPI (wave 5)
- [x] 03-24-PLAN.md — Binary wiring: proxy/rate-limit/rotation/retention config, leased jobs, `keys rotate`, audit JSON to stdout (wave 5)
- [x] 03-25-PLAN.md — Console pages (sessions, audit, email/SMTP, user tabs, client editing) + console e2e with axe (wave 6)
- [x] 03-26-PLAN.md — E2E: passkeys (usernameless, clone rollback, negatives) and TOTP/recovery codes (wave 6)
- [x] 03-27-PLAN.md — E2E: consent + sessions; full axe/no-JS/keyboard audit of Phase 3 pages (wave 6)
- [x] 03-28-PLAN.md — Conformance: Form Post OP plan in CI; Basic/Config re-run with consent-free clients (wave 6)
- [x] 03-29-PLAN.md — Phase gate: security-test map, `just ci`, release console check, migration pinning, docs sync, push + CI green (checkpoint) (wave 7)
- [x] 03-30-PLAN.md — Gap closure: account_security audit filtering, password-changed notice inside the recovery transaction (worker fills `email` from recipient) (wave 4)
- [x] 03-31-PLAN.md — Gap closure: deliver request_not_supported via the requested response mode (outer, else from the unverified request object) (wave 6)
- [x] 03-32-PLAN.md — Gap closure: SQLite uses the shared anvil-jose base64url; Postgres composite (tenant_id, user_id) FKs on every user-owned table (wave 7)
- [x] 03-33-PLAN.md — Gap closure: dedupe ETag/If-None-Match and date helpers, reuse audit request context, anvil-core tokio test runtime, flexible Turnstile width, release `artifact-metadata: write` (wave 7)
- [x] 03-34-PLAN.md — Gap closure: single base64 implementation (anvil_jose::encoding b64std/b64url) + check-deps guard; anvil-cache tokio, unused `anvilid` workspace dep, stale flow-engine doc (wave 8)

### Phase 4: Release 0.3 "Real-world logins"
**Goal**: AnvilID handles the login journeys real products need: social and passwordless sign-in, safe account linking, MFA policy and step-up, standard logout, and branded, translated pages
**Depends on**: Phase 3
**Requirements**: OIDC-12, OIDC-14, OIDC-16, AUTH-06, AUTH-07, AUTH-08, AUTH-11, AUTH-13, UI-03, UI-04, SEC-03
**Success Criteria** (what must be TRUE):
  1. OpenID conformance **RP-Initiated Logout** and **Back-Channel Logout** plans pass in CI
  2. Social login with Google, Apple, Microsoft, GitHub and a generic OIDC provider is tested against mock IdPs in CI (plus a documented manual real-provider checklist run before release); upstream identities link only on verified email or explicit confirmation, and upstream secrets are stored encrypted
  3. An admin edits theme settings in the console and sees the login pages change live; pages render in the language chosen from `ui_locales` or the browser
  4. A user can log in with email OTP or magic link, and manage profile, email, password, passkeys, MFA, sessions and connected apps from the account page
  5. Admin MFA policy (off/optional/required) is enforced per tenant and client, and clients can request step-up via `acr_values`, `prompt` and `max_age`, and audience-bound tokens via resource indicators
**Plans**: 37 plans in 11 waves

Plans:
- [x] 04-01-PLAN.md — Core foundation: all Phase 4 model/ports (connections, branding, logout deliveries, UpstreamClient), errors, audit actions, anvil-jose email code, Fluent/moka deps, contract suite, backend shims (wave 1)
- [x] 04-02-PLAN.md — The single SSRF-guarded outbound client + operator config, CAPTCHA/HIBP migrated, AppState handles, pre-registered web modules (wave 1)
- [x] 04-03-PLAN.md — E2E infra: Node mock IdP (Apple-like, GitHub-like), upstream/logout helpers, sample RP logout + back-channel endpoint, run.sh spec glob (wave 1)
- [x] 04-04-PLAN.md — SQLite 0005 (CHECK rebuilds, new tables/columns), repos, enqueue-on-revoke, upgrade + plaintext tests (wave 2)
- [x] 04-05-PLAN.md — Postgres 0004, repos (SKIP LOCKED delivery leasing), enqueue-on-revoke, upgrade + plaintext tests (wave 2)
- [x] 04-06-PLAN.md — i18n infrastructure: Fluent catalogs, negotiation, t(), localized forms, all templates converted, en catalog, ui_locales_supported (wave 2)
- [x] 04-07-PLAN.md — Pure upstream logic: provider presets, ID-token validation, claim normalisation, link decision (TDD) (wave 2)
- [x] 04-08-PLAN.md — Pure protocol decisions: end-session table, logout token + delivery classification, RFC 8707, MFA policy (TDD) (wave 2)
- [x] 04-09-PLAN.md — Pure theming rules: token/contrast validation, CSS validator, merge, stylesheet, logo sniffing (TDD) (wave 2)
- [x] 04-10-PLAN.md — Conformance harness: logout/backchannel selections, callback CA + leaf, outbound settings, browser tasks (wave 2)
- [x] 04-11-PLAN.md — Admin API 0.3: connections CRUD with sealed write-only secrets, client logout/resource/MFA fields, tenant settings, OpenAPI regen (wave 3)
- [x] 04-12-PLAN.md — Resource indicators end to end: multi-valued resource, invalid_target, downscoping, aud, introspection, UserInfo audience rule (wave 3)
- [x] 04-13-PLAN.md — RP-initiated logout: /logout GET+POST, hint validation, confirmation flow, signed-out/error pages, discovery fields (wave 3)
- [x] 04-14-PLAN.md — Upstream transport adapter on the guarded client: discovery, JWKS cache, token exchange, API calls, MockProvider (wave 3)
- [x] 04-15-PLAN.md — Account page: profile, email change with re-verification, password change, nav; login_code/email_change/email_changed emails (wave 3)
- [x] 04-16-PLAN.md — Login engine: MFA policy enforcement, in-flow enrolment, acr_values step-up, unmet acr, session switch, login_hint (wave 4)
- [x] 04-17-PLAN.md — Back-channel logout delivery worker: sign at send, status classification, retries, binary wiring with wake (wave 4)
- [x] 04-18-PLAN.md — Theming backend: BrandingService, theme CSS/logo routes, base.html link, branding API + preview, OpenAPI regen (wave 4)
- [x] 04-19-PLAN.md — Console: connections pages, client logout/resource/MFA fields, tenant login settings (wave 4)
- [x] 04-20-PLAN.md — prompt=select_account and prompt=create, discovery prompt/acr values (wave 5)
- [x] 04-21-PLAN.md — Upstream sign-in + account linking: Lax binding cookie, Apple form_post hop, link confirmation, JIT, Link purpose (wave 5)
- [x] 04-22-PLAN.md — Console theme editor with live preview (wave 5)
- [x] 04-23-PLAN.md — Conformance: RP-Initiated Logout + Back-Channel Logout plans green and in `all` (wave 5)
- [x] 04-24-PLAN.md — Email OTP + magic link sign-in (wave 6)
- [x] 04-25-PLAN.md — Linked identities on the account page (connect, guarded unlink) (wave 6)
- [x] 04-26-PLAN.md — Provider suites against wiremock mocks: Google, Microsoft, Apple, GitHub, generic OAuth2 (wave 6)
- [x] 04-27-PLAN.md — E2E: social sign-in across sites, linking journeys, console connections (wave 7)
- [x] 04-28-PLAN.md — E2E: RP-initiated + back-channel logout, MFA policy/step-up, prompt values (wave 7)
- [x] 04-29-PLAN.md — E2E: email code/magic link, account page, live theming (wave 7)
- [x] 04-30-PLAN.md — German catalog, catalog parity test, i18n e2e (wave 7)
- [x] 04-31-PLAN.md — Docs: ARCHITECTURE (incl. sid divergence, SSRF), PRD, UPGRADING 0.2→0.3, theme README, manual social-login checklist (wave 7)
- [x] 04-34-PLAN.md — Gap closure (storage): logout-token iss per RP session (SQLite 0006 / Postgres 0005), atomic unlink guard, logo + client-branding purge, Postgres token-family purge, verification-aware create_user_with_link (wave 8)
- [x] 04-35-PLAN.md — Gap closure: independent email_otp / magic_link (optional login_code variables, per-toggle routes) (wave 8)
- [x] 04-36-PLAN.md — Gap closure: back-channel wake on every revocation path, upstream buttons on lock/CAPTCHA/passkey pages, console client card, body-limit regression test (wave 8)
- [x] 04-37-PLAN.md — Gap closure: require_verified_email for upstream accounts, binding-cookie clear rule, link redirect, docs for the closed gaps (wave 9)
- [x] 04-32-PLAN.md — Phase gate: security-test map, `just ci`, version 0.3.0 + migration pins, push main, all workflows green (wave 10)
- [x] 04-33-PLAN.md — **Dropped:** tag v0.3.0 skipped by owner decision 2026-11-27 (Q9 waiver, folded into 1.0.0-rc.1); the social-login real-provider checklist (docs/social-login-checklist.md) has no recorded run. Original scope: Release: manual real-provider checklist sign-off (checkpoint), tag v0.3.0 at the recorded release commit 9f88363 + verify (wave 11)

### Phase 5: Release 0.4 "Operate it"
**Goal**: Operators can run AnvilID for many tenants in production with high availability, and integrators can automate and extend it (RBAC, webhooks, declarative config, DCR, MCP clients)
**Depends on**: Phase 4
**Requirements**: ORG-01, ORG-05, ADM-05, ADM-06, ADM-07, OIDC-17, AGT-01, AGT-02, AUTH-14, OPS-03, OPS-07, OPS-08, OPS-09, QUAL-05
**Success Criteria** (what must be TRUE):
  1. The HA test (3 stateless nodes on one Postgres, shared rate limiting, under load) shows no errors through node restarts, and the token endpoint meets the PRD §6.3 targets (≥1,000 req/s at p99 < 50 ms on 4 vCPU; idle memory < 100 MB)
  2. A tenant's configuration exported as YAML re-applies idempotently and round-trips into a fresh instance; the CLI can also back up and restore online, rotate keys and recover admin access
  3. An MCP client completes authorization using a Client ID Metadata Document and resource indicators, and dynamic client registration obeys the admin policy (disabled / allow-listed / open)
  4. An operator manages multiple isolated tenants (each with its own issuer) from the console, defines roles, permissions and custom attributes that appear in tokens, and receives signed, retried webhooks for lifecycle events
  5. The in-repo Helm chart and Docker Compose examples deploy a working instance that exposes health endpoints, Prometheus metrics, OpenTelemetry traces and JSON logs
**Plans**: 33 plans in 10 waves

Plans:
- [x] 05-01-PLAN.md — Foundation A: every Phase 5 runtime + dev dependency, domain model, errors, audit actions, compile fixes, OpenAPI (wave 1)
- [x] 05-02-PLAN.md — Foundation B: storage + non-storage ports, pre-added service fields/AppState accessors, TRANSITIONAL shims, module skeletons, contract suite (wave 2)
- [x] 05-03-PLAN.md — CI hygiene: fuzz build on push, unified 413 for streamed bodies, k6 load/HA harness skeleton + HA compose (wave 1)
- [x] 05-04-PLAN.md — Multi-tenant console: $tenant routes, tenant switcher, tenants list/create, redirects, e2e (wave 1)
- [x] 05-05-PLAN.md — Installation config + observability: health aliases, readiness drain, metrics (one owner per metric), OTLP traces, request layer, pool size, worker abstraction, limiter hook, pre-declared AppState handles, idle-memory gate (wave 2)
- [x] 05-06-PLAN.md — SQLite 0007 + Phase 5 repos, webhook enqueue in audit append, administrator backfill, upgrade test (wave 3)
- [x] 05-07-PLAN.md — Postgres 0006 + Phase 5 repos (SKIP LOCKED webhook claims), backfill, upgrade test (wave 3)
- [x] 05-08-PLAN.md — Redis limiter backend behind the one RateLimiter trait + limiter contract suite + failure policy (wave 2)
- [x] 05-09-PLAN.md — Pure RFC 7591 and CIMD draft-03 validators (dev-only http-loopback flag, jwks_uri rejected) (TDD) + fuzz targets (wave 3)
- [x] 05-10-PLAN.md — Pure claim mapping, webhook event mapping, Standard Webhooks signature, config plan diff, offline JSON Schema adapter (wave 3)
- [x] 05-11-PLAN.md — Carry-over: in-flow passkey enrolment under MFA required (wave 2)
- [x] 05-12-PLAN.md — RBAC end to end: RoleService, claims, admin scopes bounded by roles, lockout + escalation guards, role admin API (wave 4)
- [x] 05-13-PLAN.md — Carry-over: resource-aware remembered consent + CIMD consent display (wave 4)
- [x] 05-14-PLAN.md — Webhooks: WebhookService, enqueue from AuditService, leased signed delivery worker (lease sized to batch/concurrency) (wave 4)
- [x] 05-15-PLAN.md — CIMD: ClientResolver, fetcher on OutboundClient, materialised clients, discovery flag, abuse controls (wave 4)
- [x] 05-16-PLAN.md — Shared limiter wiring + failure modes, concurrency-safe first start for N nodes (wave 4)
- [x] 05-17-PLAN.md — CLI: online SQLite backup/restore, Postgres guidance, admin recover (incl. fresh admin on lockout), healthcheck (wave 4)
- [x] 05-18-PLAN.md — Token-endpoint performance: content-addressed signer cache, optional direct aws-lc signing, host negative cache (wave 3)
- [x] 05-19-PLAN.md — Custom attributes: AttributeService + account-page editing (wave 4)
- [x] 05-20-PLAN.md — Declarative tenant config: export/plan/apply (system tenant rules), admin JSON routes, YAML CLI, JSON Schema (wave 5)
- [x] 05-21-PLAN.md — DCR: RFC 7591/7592 endpoints under policy, initial access tokens (wave 5)
- [x] 05-22-PLAN.md — Helm chart (database.type, Redis guard for replicas), Compose examples, Docker HEALTHCHECK, deploy CI (wave 5)
- [x] 05-23-PLAN.md — Admin API: attributes, webhooks + delivery log, DCR/CIMD policy, IATs, client/tenant DTO fields (wave 6)
- [x] 05-24-PLAN.md — Console pages: roles, attributes, webhooks, registration policy, config, e2e (wave 7)
- [x] 05-25-PLAN.md — MCP: mock client/resource server e2e with CIMD + resource indicators, docs/MCP.md (wave 7)
- [x] 05-26-PLAN.md — HA + perf gates in CI (restarts, shared limit, exactly-once webhooks, PRD targets, host VmRSS), telemetry redaction test; sole wave-7 owner of Rust fixes (wave 7)
- [x] 05-27-PLAN.md — Feature e2e (attributes, webhooks, DCR, RBAC claims) + UPGRADING/OPERATIONS/WEBHOOKS/ARCHITECTURE docs (wave 7)
- [x] 05-30-PLAN.md — Gap: passkey accepted as the second factor under MFA required (no enrolment loop), negative tests (wave 8)
- [x] 05-31-PLAN.md — Gap: one hmac_sha256 in anvil-jose for the limiter, shared outbound client for the CLI, jobs shutdown timeout >= webhook timeout, stale comments (wave 8)
- [x] 05-32-PLAN.md — Gap: no admin scopes on non-system static clients, 1 MiB config document limit, schema bounds, OIDC path-insertion discovery (wave 8)
- [x] 05-33-PLAN.md — Gap: Attributes nav on every account page, CIMD consent CSS, console client secrets shown once (wave 8)
- [x] 05-28-PLAN.md — Phase gate: security map (incl. gap-plan tests), plaintext scan of 0.4 secrets, just ci, version 0.4.0 + migration pins, requirements, all workflows green incl. deploy + load; owner checkpoint after 3 failed perf runs (wave 9)
- [x] 05-29-PLAN.md — **Dropped:** tag v0.4.0 skipped by owner decision 2026-11-27 (Q9 waiver, folded into 1.0.0-rc.1). Original scope: Release v0.4.0 after owner sign-off, tagged at the recorded release commit f80dcb4 (v0.3.0 tagged first; `latest` = 0.4.0) (wave 10)

### Phase 6: Release 1.0 "Credible for business" (Organizations and SSO)
**Goal**: SaaS builders can serve business customers: organizations with members and roles, each able to bring its own SAML or OIDC identity provider, with users routed automatically by email domain
**Depends on**: Phase 5
**Requirements**: ORG-02, ORG-03, ORG-04, ADM-02
**Success Criteria** (what must be TRUE):
  1. A tenant admin creates an organization, invites members, assigns org-scoped roles, and the org claim appears in tokens; a user in several orgs can switch between them
  2. An organization admin configures an OIDC or SAML 2.0 connection and users log in through it with just-in-time provisioning; SAML stays flagged experimental unless it passes the signature-wrapping attack corpus (decision D4)
  3. After a domain is verified by DNS TXT record, a user entering an email on that domain is routed to the organization's IdP
  4. Every managed object (tenants, users, clients, organizations, connections, branding, keys, sessions, audit log) can be administered from the console
**Plans**: 31 plans in 11 waves

Plans:
- [x] 06-01-PLAN.md — Dependencies (bergshamra-dsig on aws-lc, uppsala, hickory, psl, flate2), scoped chrono deny exception (Q2), D4 spike, ARCHITECTURE verdict (wave 1)
- [x] 06-02-PLAN.md — Foundation A: org/SAML model, org_id fields, errors, audit actions + webhook events, reserved org claims, compile fixes, TRANSITIONAL converters, OpenAPI (wave 1)
- [x] 06-03-PLAN.md — E2E infra: mock SAML IdP (xml-crypto) and a suite-wide mock DNS with an HTTP control channel, self-tests (wave 1)
- [x] 06-04-PLAN.md — Foundation B: ports (OrgRepo, DomainTxtLookup, SamlXml), shims, AppDeps/AppConfig + operator keys, module/route skeletons, contract suite (wave 2)
- [x] 06-05-PLAN.md — Pure core: domain rules + routing, TXT record format, active-org resolution + org claims + org:admin bounding, org MFA, SAML request/validation (TDD) (wave 2)
- [x] 06-06-PLAN.md — Carry-over: passkey picker narrowed to the step user at the second factor (wave 2)
- [x] 06-07-PLAN.md — SQLite 0008 additive + 0009 no-transaction rebuild, org repos, 0.4 -> 1.0 upgrade with row counts (wave 3)
- [x] 06-08-PLAN.md — Postgres 0007, org repos, 0.4 -> 1.0 upgrade (wave 3)
- [x] 06-09-PLAN.md — SAML XML adapter (one parser, strict pre-check, verify-then-read), D4 attack corpus, fuzz targets (wave 3)
- [x] 06-10-PLAN.md — DNS TXT adapter (hickory, FQDN, bounded, uncached) + single domain check, UDP stub tests (wave 3)
- [x] 06-11-PLAN.md — Signing keys admin API (list, rotate) (wave 3)
- [x] 06-12-PLAN.md — Org admin API: orgs, members, org roles, invitations; org-admin principal (Q1: audience, per-request org:admin re-check, last-admin lockout) (wave 4)
- [x] 06-13-PLAN.md — Org in the grant: organization parameter, org claims in all token surfaces, refresh re-check, opaque/introspection claims (wave 4)
- [x] 06-14-PLAN.md — Enterprise OIDC per org: shared completion path, domain-bound email trust, JIT membership (wave 4)
- [x] 06-15-PLAN.md — org:admin reservation (DCR/CIMD/system tenant), client org policy rules, tenant YAML excludes org objects (wave 4)
- [x] 06-16-PLAN.md — Console: signing keys page + e2e (wave 4)
- [x] 06-17-PLAN.md — Org SSO admin API: OIDC/SAML connections (flag, metadata import), DNS-verified domains + routing, org branding (wave 5)
- [x] 06-18-PLAN.md — SAML login: start, ACS POST, continue GET, replay cache, SP metadata, behind the experimental flag (wave 5)
- [x] 06-19-PLAN.md — Org switcher + org MFA strictest-wins (wave 5)
- [x] 06-20-PLAN.md — Invitation acceptance (email template, pages, registration via invite) + daily domain re-check job (wave 5)
- [x] 06-21-PLAN.md — Console: organizations section (members, invitations, roles, user memberships, client policy) + e2e (wave 5)
- [x] 06-22-PLAN.md — Identifier-first login with home-realm discovery, allow_local_password policy, enumeration-safe (wave 6)
- [x] 06-23-PLAN.md — Console: org SSO tabs (connections incl. SAML, domains, branding), e2e runner env + e2e (wave 6)
- [x] 06-24-PLAN.md — E2E: org switch, invitations, SAML, HRD (+ no-JS) (wave 7)
- [x] 06-25-PLAN.md — Docs: ORGANIZATIONS, SAML (experimental profile, interop checklist), UPGRADING 0.4 -> 1.0, ARCHITECTURE/OPERATIONS/CONFIG/WEBHOOKS/theme (wave 7)
- [x] 06-28-PLAN.md — Gap: email-first decision follows the flag-aware routable rule, lock/CAPTCHA page shows the email-first form, org JIT allowed under closed registration for the org's verified domains (wave 8)
- [x] 06-29-PLAN.md — Gap: admin API per-user organizations + listUsers ?email=, console on them, connection page uses SecretRotation (wave 8)
- [x] 06-30-PLAN.md — Gap: remove forwarding effective_policy, stale contract comments, Cargo.lock-based single aws-lc check (wave 8)
- [x] 06-31-PLAN.md — Gap: invitation return-to after sign-in (allowlisted, sealed), sign-in after invitation registration, docs (wave 9)
- [x] 06-26-PLAN.md — Phase gate: security map (incl. gap-plan tests), plaintext scan, just ci, version 1.0.0-beta.1 + migration pins, requirements; owner checkpoint (push + Q8 tags); all workflows green (wave 10)
- [x] 06-27-PLAN.md — **Dropped:** v1.0.0-beta.1 skipped by owner decision 2026-11-27 (Q9 waiver extended to 1.0.0). Original scope: Prerelease v1.0.0-beta.1 after owner sign-off (v0.3.0/v0.4.0 tagged first; 1.0.0 ships in Phase 7) (wave 11)

### Phase 7: Release 1.0 "Credible for business" (Certification and release)
**Goal**: AnvilID 1.0 ships as a certified, externally reviewed, stable platform that teams can migrate onto from other systems
**Depends on**: Phase 6
**Requirements**: OIDC-18, OIDC-23, UI-05, AGT-03, ADM-08, ADM-09, QUAL-03, SEC-08
**Success Criteria** (what must be TRUE):
  1. OpenID conformance passes in CI for Basic OP, Config OP, Form Post, RP-Initiated Logout and Back-Channel Logout, and certification is submitted for all target profiles
  2. An external security review is completed and its findings fixed; the project publishes a security policy
  3. An admin imports users with existing password hashes (bcrypt, scrypt incl. Firebase, PBKDF2, Argon2, salted SHA-2) who can then log in with their old passwords, and can export users individually, in bulk and as a GDPR data-subject export
  4. Clients can use pushed authorization requests, SPAs and native apps can drive login through the versioned headless flow API, and the consent screen clearly identifies agent clients with incremental scope step-up
  5. The upgrade path from 0.4 to 1.0 is tested, public APIs are versioned with a documented compatibility policy, and the documentation site covers install, integrations and migration guides
**Plans**: 27 plans in 10 waves (review/SAML gap plans 07-28+ are added once private findings or owner decisions exist)

Plans:
- [x] 07-01-PLAN.md — Legacy-hash verifiers (bcrypt, scrypt, Firebase, PBKDF2, SHA-2) with KATs, scoped RustCrypto deny exception; owner checkpoint approves the crypto exception (wave 1)
- [x] 07-02-PLAN.md — Import policy (core): stored `$anvil-*` encoding, caps and floors, vendor-format conversion, fuzz target (TDD) (wave 1)
- [x] 07-03-PLAN.md — Foundation A: client PAR/agent/native fields, tenant PAR/headless settings, PAR + hash-profile models, audit actions, admin:users:export scope, hasher port, single scope rule (role.rs), console audit keys, TRANSITIONAL converter refusals (wave 1)
- [x] 07-04-PLAN.md — Skeletons: PAR/flows/import/export/profile modules and empty routers, CLI `users import|export`, rate-limit classes (wave 1)
- [x] 07-05-PLAN.md — Extract the shared ui::flow_driver (guard, CAPTCHA, submit, record, methods) with no UI behaviour change (wave 1)
- [x] 07-06-PLAN.md — SECURITY.md, external review scope + brief, threat model; owner checkpoint enables private vulnerability reporting (wave 1)
- [x] 07-07-PLAN.md — Docs site skeleton: mdBook, SUMMARY, check script (no tracking, no research, links), docs.yml with owner-dispatched publish, out-of-book links made absolute (wave 1)
- [x] 07-08-PLAN.md — Foundation B: storage ports, SQLite 0010 + repos, contract suite (PAR single winner, password CAS), Postgres shims, SQLite upgrade from 0.4 and beta.1; preflight requires 06-26 complete (wave 2)
- [x] 07-09-PLAN.md — PasswordDispatcher: caps before hashing (incl. stored Argon2 params), legacy routing in the bounded pool, rehash flag, wiring (wave 2)
- [x] 07-10-PLAN.md — Headless flow API v1, browser mode: DTO over flow_driver, origin allow-list + CSRF header + JSON-only layers, flows-v1.json drift test, SPA e2e (wave 2)
- [x] 07-11-PLAN.md — Postgres 0008 + repos + .sqlx, upgrade from 0.4 and beta.1 (wave 3)
- [x] 07-12-PLAN.md — Client/tenant field exposure (admin API, YAML, DCR, CIMD) with one validation function (agents never skip consent, native eligibility) (wave 3)
- [x] 07-13-PLAN.md — PAR (RFC 9126): /par, request_uri consumption at /authorize, require flags, discovery, negative tests (wave 3)
- [x] 07-14-PLAN.md — User import service, Firebase hash profiles (sealed signer key), first-login CAS rehash, CLI import, IMPORT-EXPORT docs (wave 3)
- [x] 07-15-PLAN.md — User export service: single, bulk stream, GDPR bundle with redaction, no-secrets guarantee, CLI export with opt-in hash flag (wave 3)
- [x] 07-16-PLAN.md — Agent consent: agent badge, provenance, incremental step-up (deny keeps grant), en/de catalogs, e2e (wave 4)
- [x] 07-17-PLAN.md — Admin API: import, hash profiles, single/bulk/GDPR export with admin:users:export, body-limit branch, docs (wave 4)
- [x] 07-18-PLAN.md — Headless native mode: PAR + PKCE + flow token, code as JSON, first-party only, negative tests (wave 4)
- [x] 07-19-PLAN.md — Certification package: conformance green with PAR metadata, tag-run evidence retention, setup.sh --public, CERTIFICATION runbook (wave 4)
- [x] 07-20-PLAN.md — Console: client PAR/agent/native fields, tenant PAR/origins, users import + export, hash profiles, e2e (wave 5)
- [x] 07-21-PLAN.md — Compatibility policy, 1.0 OpenAPI baselines + in-repo breaking-change test, config-version tests, UPGRADING 1.0 (incl. Q8 deferral) (wave 5)
- [x] 07-22-PLAN.md — Docs site content: install, integration and migration guides (owner checkpoint picks vendors), SUMMARY, ARCHITECTURE (wave 6)
- [x] 07-23-PLAN.md — Phase gate: security map, plaintext scans, just ci, 1.0.0-rc.1 + 1.0 migration pins, ticks (OIDC-23/SEC-08 wait); owner checkpoint (push + rc tag); all workflows green (wave 7) — done: tag v1.0.0-rc.1 on ab40031
- [ ] 07-24-PLAN.md — Owner: OpenID certification on the hosted suite and submission; public status (wave 8)
- [ ] 07-25-PLAN.md — Owner: external security review commissioned and completed, findings private; triggers review gap plans (wave 8)
- [ ] 07-26-PLAN.md — Owner: real-IdP SAML interop checklist, SAML flag and chrono decisions, AUTH-07 status (wave 9) — progress 2026-12-19: Okta checklist run (docs/SAML.md); owner keeps the experimental flag until the external review
- [x] 07-27-PLAN.md — Release v1.0.0 after owner sign-off: version, pins, ticks OIDC-23/SEC-08, tag, verify, publish Pages (wave 10)

### Phase 07.1: Operability and UX (rc.4) (INSERTED)
**Goal**: A self-hoster and their end users can complete every common task without dead ends, broken defaults or click-only configuration gaps, on a consistent visual system, before 1.0 final
**Depends on**: Phase 7 implementation (07-01..07-23, 07-28); 07-27 (1.0.0 final) depends on this phase
**Requirements**: UX findings of the 2026-11-28 hands-on review (end-user H1-H7, M1-M16, L1-L9; console H1-H7, M1-M15, L1-L8), tenant YAML logos and organizations
**Success Criteria** (what must be TRUE):
  1. An end user who leaves the sign-in page for any detour (registration, recovery, email code, second factor, MFA enrolment, upstream link confirmation, verification) returns to the app that started the flow; no page in the end-user UI is a dead end (signed in, signed out, every error page and the tenant root offer a way forward)
  2. Account pages show who is signed in, offer sign-out and a way back to the app, return to the requested page after sign-in, and confirm destructive actions; failed form posts follow Post/Redirect/Get and stale or reloaded flows fail before the user types credentials, without losing recovery codes
  3. An admin can create, invite, edit, block, reset and delete users and add a second admin from the console, change the sign-up mode, and is guided from setup to a first working app
  4. Console defaults cannot produce a broken setup: app creation is guided by app type with correct defaults (native and SPA public with PKCE), issuer and discovery URL are shown with every app, upstream connections stay disabled until complete and show their redirect URI before save, and destructive actions sit in a confirmed danger zone
  5. The console and the default end-user theme use the Specianic design system tokens and fonts (no Specianic wordmark shipped); customer branding (tokens, logo) still overrides the default theme, and the logo upload is discoverable
  6. Tenant YAML export/plan/apply carries logos and organizations
  7. Every fix has an e2e assertion; the review journeys (setup to console, console app creation, user lifecycle, sign-up mode, second admin, incomplete connection, all end-user detours) are covered by specs
**Plans**: 21 plans in 6 waves

Plans:
- [x] 07.1-01-PLAN.md — Flow navigation context: one NavContext link builder, detours keep the request, emailed links carry it, stale request on GET, signed-in way forward (wave 1)
- [x] 07.1-02-PLAN.md — End-user Specianic theme: tokens, official self-hosted fonts with OFL + pinned sha256, CSP font-src, customer overrides kept (wave 1)
- [x] 07.1-03-PLAN.md — Console foundation: Specianic tokens and font stacks, grouped nav + mobile menu, admin email in header, shared DangerZone/CopyField/unsaved guard/slug fill, lucide-react (wave 1)
- [x] 07.1-04-PLAN.md — Storage: client_uri/initiate_login_uri (SQLite 0011, Postgres 0009, rc.3 upgrade tests), read-only self-service token peek, console client profile/email scopes (wave 1)
- [x] 07.1-05-PLAN.md — e2e helper port from the UX review (ux-state, console-ux, layout) + smoke spec (wave 1)
- [x] 07.1-06-PLAN.md — Admin API additions: client home URLs (admin/DCR/CIMD), console client delete guard, admin password reset, smtp_configured, redirect URI messages, OpenAPI regen (wave 2)
- [x] 07.1-07-PLAN.md — PRG for every flow form: derived CSRF, sealed flash, stale reset/verification links on GET, migrated security tests (wave 2)
- [x] 07.1-08-PLAN.md — Error pages (localized, way forward, dev-only detail), tenant root, setup to console, app-home rule for static clients only (wave 2)
- [x] 07.1-09-PLAN.md — Upstream connection safety: server-side enablement rule with discovery check, sign-in filter, console form disabled by default with redirect URI before save (wave 2)
- [x] 07.1-10-PLAN.md — Console orgs/roles/attributes/webhooks: slug fill, typed org delete, unsaved guards, attributes/new; console wiring of the self-hosted fonts (wave 2)
- [x] 07.1-11-PLAN.md — Tenant YAML: logos (tenant/client/org), organizations section, client home URLs; docs, schema, security map rows (wave 3)
- [x] 07.1-12-PLAN.md — Account area: return_to to account pages (negative tests), header with identity/sign-out/back to app (static clients only) (wave 3)
- [x] 07.1-13-PLAN.md — Sign-in screens: reload-safe recovery codes page, otpauth in-flow, one email field, empty submit, focus, upstream link confirmation (wave 3)
- [x] 07.1-14-PLAN.md — Consent account + switch, consent copy, org non-member page (still access_denied), org chooser, magic-link guidance (wave 3)
- [x] 07.1-15-PLAN.md — Console users: create/invite/search/edit/block/reset/delete, second administrator, CSV import, readable audit log (wave 3)
- [x] 07.1-16-PLAN.md — Console apps: type picker with correct defaults, integration card, client home URLs, danger zone, console client protected (wave 3)
- [x] 07.1-17-PLAN.md — Console guided start: getting-started overview, sign-up mode, tenant created page, SMTP truth, logo discoverability, settings safety (wave 3)
- [x] 07.1-18-PLAN.md — End-user journey e2e (detours chromium + nojs), 390px sweep, axe on changed pages, fonts, full SQLite e2e (wave 5)
- [x] 07.1-19-PLAN.md — Gate: security map, theme contract, UPGRADING rc.4 + deferred list, just ci, both e2e backends, conformance, 1.0.0-rc.4 + migration pins; owner checkpoint (push + tag) (wave 6)
- [x] 07.1-20-PLAN.md — Logout ways forward: signed-out page, no prompt without session, Stay signed in back to the app; conformance-safe (wave 3)
- [x] 07.1-21-PLAN.md — Account safety and readability: no-JS destructive confirmations, account PRG, otpauth, readable sessions, Low items (wave 4)

### Phase 8: Release 1.x "Certified" (post-1.0)
**Goal**: The shipped 1.0 line earns its external credentials without blocking adoption: certified, externally reviewed, SAML sign-in stable
**Depends on**: Phase 7 (1.0.0 released)
**Requirements**: OIDC-23, SEC-08 (review part), SAML stabilisation (Phase 6 Q3)
**Moved here from Phase 7 by owner decision 2026-11-28** (ship 1.0.0 first; see 07 deferred-items.md)
**Success Criteria** (what must be TRUE):
  1. OpenID certification is filed for the target profiles against the public deployment, and the public status is updated
  2. An external security review (scope docs/SECURITY-REVIEW-SCOPE.md, incl. SAML) is completed and its findings fixed in 1.x releases (gap plans), within the compatibility policy
  3. SAML sign-in passes the manual real-IdP checklist (e.g. AWS IAM Identity Center, Okta) in addition to the CI interop suite, and the experimental flag is removed (owner decision)
**Plans**: 07-24, 07-25 (+ review gap plans), 07-26 carried over from Phase 7 (plan files stay in the Phase 7 directory)

### Phase 9: Release 1.1 "Developer experience" (post-1.0 priority)
**Goal**: A developer can put AnvilID into their local setup or CI in under a minute and test sign-in, email flows and APIs against it with no manual steps, which builds the developer audience 2.0 grows from
**Depends on**: Phase 7 (1.0.0). Runs before any 2.0 work; Phase 8 (owner-gated) proceeds in parallel
**Requirements**: DX-01, DX-02, DX-03, DX-04, DX-05, DX-06, DX-07, DX-08
**Priority**: owner decision 2026-12-10 ("build docs and feature focused on the devex aspect to win hearts and build a audience ... put in the post v1 roadmap as priority")
**Constraint**: CLAUDE.md applies; no test backdoors (e.g. minting tokens for arbitrary users). Every dev/test capability is a real, explicitly enabled feature built on the existing flows, refused or inert where unsafe
**Success Criteria** (what must be TRUE):
  1. Seed on start: AnvilID applies a tenant config document and imports test users from files at startup (idempotent), and CI can obtain admin API access with a client whose secret comes from the environment, without the interactive setup link
  2. `anvilid dev` starts an ephemeral instance with a localhost app and a test user and prints ready-to-paste issuer, client and user details
  3. An explicitly enabled dev mailbox (refused outside development URLs) captures outgoing email and exposes it in a page and a JSON endpoint so tests can read codes and links
  4. An official GitHub Action plus GitHub service-container, GitLab CI and docker compose recipes start AnvilID with a seed and wait for readiness; each is exercised in AnvilID's own CI
  5. A "Test your app against AnvilID" guide and framework quickstarts (at least Next.js/Auth.js, Express, Spring Boot, FastAPI, Go, Rust) each ship a runnable example under examples/ that CI signs into
  6. Should-haves considered in planning: Testcontainers modules (Node, Java, Go, Python, Rust), headless-API test login helpers (e.g. a Playwright fixture), dev-mode simulated social providers, published startup/size/memory numbers
  7. Community groundwork: GitHub Discussions, CONTRIBUTING with good first issues, public roadmap and readable release notes (owner actions where needed)
**Plans**: 20 plans in 8 waves

Plans:
- [x] 09-01-PLAN.md — Config keys (seed, dev_mailbox, env admin client) + shared ConfigService builder/apply (wave 1)
- [x] 09-02-PLAN.md — Dev-only `plaintext` import scheme (verify-before-hash) + shared import_reader (wave 1)
- [x] 09-03-PLAN.md — DevMailbox transport (ring buffer, MailTransport + TransportFactory, mail metadata) (wave 1)
- [x] 09-04-PLAN.md — BootstrapService::ensure_automation_client (create/rotate/refuse) (wave 1)
- [x] 09-05-PLAN.md — Community: CONTRIBUTING + good first issues, issue/PR templates, roadmap page, CHANGELOG (wave 1)
- [x] 09-06-PLAN.md — Dev mailbox page + JSON API, tenant-scoped, absent when disabled (wave 2)
- [x] 09-07-PLAN.md — Env admin client wiring + dx.rs test binary + map rows (wave 2)
- [x] 09-08-PLAN.md — Seed on start + dev mailbox wiring + shared examples/seed (wave 3)
- [x] 09-09-PLAN.md — `anvilid dev` (wave 4)
- [x] 09-10-PLAN.md — GitHub Action, shared start script, compose/service/GitLab recipes, dx.yml (wave 4)
- [x] 09-11-PLAN.md — Startup/size/memory measurement script, CI job, performance page (wave 5)
- [x] 09-12-PLAN.md — Example harness, Playwright headless helper, examples.yml, Express (node-rp) quickstart (wave 5)
- [x] 09-13-PLAN.md — Testcontainers recipes (Node, Rust tested; Java/Go/Python documented) + upstream-tenant check (wave 5)
- [x] 09-14-PLAN.md — Next.js / Auth.js example (wave 6)
- [x] 09-15-PLAN.md — Spring Boot example (wave 6)
- [x] 09-16-PLAN.md — FastAPI example (wave 6)
- [x] 09-17-PLAN.md — Go example (wave 6)
- [x] 09-18-PLAN.md — Rust example (wave 6)
- [x] 09-19-PLAN.md — Testing guide, CI recipes page, quickstart pages, OPERATIONS/README (wave 7)
- [x] 09-20-PLAN.md — Gate: security map, 1.1.0 bump, UPGRADING/CHANGELOG, full gate, owner checkpoint for push + tag (wave 8)


### Phase 09.1: ID token claims option (1.1.x) (INSERTED)
**Goal**: Client libraries that read only the ID token (e.g. Auth.js defaults, openidconnect without a UserInfo call) get the user's email and profile claims, when the operator opts in per client, without weakening the default
**Depends on**: Phase 9 (1.1.0)
**Requirements**: DX-09
**Source**: owner decision 2026-12-11 ("Yes, as 1.1.x follow-up (Recommended)") after the Phase 9 examples needed `idToken: false` (Auth.js) and a UserInfo fallback (Rust)
**Success Criteria** (what must be TRUE):
  1. A per-client setting (off by default) makes the ID token also carry the claims of the granted `email` and `profile` scopes; with it off, ID tokens are unchanged from 1.1.0 (regression test)
  2. The setting is available wherever client metadata is managed (admin API + OpenAPI, console, tenant YAML + JSON Schema; DCR/CIMD only if it fits their trust model, otherwise refused with a clear error) and has a migration on both backends with an upgrade test
  3. Only claims of granted scopes are added; consent, organization and attribute visibility rules apply exactly as for UserInfo (negative tests: ungranted scope, claim hidden from the client, agent clients)
  4. OpenID conformance plans in CI stay green
  5. Docs: testing guide troubleshooting and the affected quickstarts explain the option; examples keep their tested workarounds unless CI proves the option path
  6. Ships as 1.1.1 (tag and release only with owner go-ahead)
**Plans**: 7 plans in 4 waves

Plans:
- [x] 09.1-01-PLAN.md — Client field `id_token_scope_claims`: model, service options, static-only policy, migrations (SQLite 0012, Postgres 0010), repos + .sqlx, contract (wave 1)
- [x] 09.1-02-PLAN.md — 1.1.0 → 1.1.1 upgrade tests on both backends (wave 2)
- [x] 09.1-03-PLAN.md — Shared scope-claim helper in ID token minting, default-off regression, opt-in and negative tests, security map (wave 2)
- [x] 09.1-04-PLAN.md — Admin API + OpenAPI, tenant YAML + JSON Schema, DCR/RFC 7592/CIMD ignore it (negative tests) (wave 2)
- [x] 09.1-05-PLAN.md — Console checkbox (Advanced → Tokens) + e2e (wave 3)
- [x] 09.1-06-PLAN.md — Testing guide, quickstarts, ARCHITECTURE; security-map rows for 09.1-04 (wave 3)
- [x] 09.1-07-PLAN.md — Gate: 1.1.1 bump, migration pins, UPGRADING/CHANGELOG, full gate, owner checkpoint for push + tag (wave 4) — done: released as v1.1.1 on f8d4b1d

### Phase 09.2: Operator UX: admin API clients in the console and SAML login hint (1.2.0) (INSERTED)
**Goal**: An operator sets up automation and enterprise SSO without passing secrets through files or retyping identities: admin API clients are created from the console, and a user routed to a SAML IdP is not asked for their email a second time where the IdP honours the hint
**Depends on**: Phase 09.1 (1.1.1)
**Source**: todos 2026-12-19 "Operator setup without secret files" and "Pass the entered email to the SAML IdP", found during the Phase 8 hosted conformance run and Okta SAML check. The guided SAML connection setup (metadata import, SP values with copy, domain verify) already exists in the console and is out of scope.
**Requirements**: ADM-13, ORG-07
**Success Criteria** (what must be TRUE):
  1. In the system tenant, an administrator creates an admin API client from a guided console page (client credentials, confidential, scopes chosen from full admin, read-only or granular admin scopes); the secret is shown once with a copy button; the client can be rotated and deleted; every change is audited; no restart and no file are involved
  2. The environment admin client (ANVILID_ADMIN_CLIENT_ID) stays for unattended CI and is shown in the console as managed by the environment, not editable there
  3. A per-connection SAML setting, off by default, puts the email entered on the email-first page into the AuthnRequest as a subject hint (saml:Subject/NameID, SAML Core 3.4.1); it is available in the admin API, console and tenant YAML; unit tests cover escaping and the default-off request
  4. The saml-interop CI exercises the hint against Keycloak, SimpleSAMLphp and Shibboleth IdP, and docs/SAML.md records only the behaviour CI proved
  5. Every new security check has a negative test; the console flows have e2e specs; OPERATIONS, CI and testing guides lead with the console path and keep the environment path for CI
  6. Ships as 1.2.0 (tag and release only with owner go-ahead)
**Plans**: 8 plans in 6 waves (waves 3-5 hold one e2e plan each: tests/e2e/run.sh uses fixed ports)

Plans:
- [x] 09.2-01-PLAN.md — Env admin client read-only: core 409 refusal (update/rotate/set_secret/delete), AppConfig wiring, YAML export/prune exclusion, negative tests (wave 1)
- [x] 09.2-02-PLAN.md — SAML login hint core: `SamlConfig.send_login_hint`, Subject in the AuthnRequest template (emailAddress, escaped, schema order), `IdpStart.login_hint` from `hrd_route`, hint-not-identity test, upgrade tests on both backends (wave 1)
- [x] 09.2-03-PLAN.md — API surfaces with the single OpenAPI regeneration: `ClientView.managed_by` (environment/built_in), `send_login_hint` in the admin DTO, tenant YAML JSON Schema + CONFIG-YAML, ORG-07 security-map rows (wave 2)
- [x] 09.2-07-PLAN.md — Docs lead with the console path: OPERATIONS (Admin API clients, env lifecycle 409), CI and testing guides, CERTIFICATION/conformance, setup.sh secret from env (wave 2)
- [x] 09.2-04-PLAN.md — Console "Admin API access" page (presets/granular scopes generated from OpenAPI, secret once + curl, rotate, delete, env read-only), e2e (wave 3)
- [x] 09.2-05-PLAN.md — Console SAML form toggle + mock-IdP e2e (Subject on/off) (wave 4)
- [x] 09.2-06-PLAN.md — saml-interop hint on/off per IdP (Keycloak, SimpleSAMLphp, Shibboleth), docs/SAML.md records only observed behaviour (wave 5)
- [x] 09.2-08-PLAN.md — Gate: 1.2.0 bump, UPGRADING/CHANGELOG (env client 409 behaviour change), full gate, owner checkpoint for push + tag (wave 6)

### Phase 09.3: UI/UX overhaul (1.3.0) (INSERTED)

**Goal:** The console and the end-user pages read and navigate like the easiest identity platform: every page says where you are and how to get back, labels describe the task rather than the protocol, shared primitives replace drifting copies, the main flows end with a concrete next step, and the phone layout is designed. Source: the 2026-12-20 audit (.planning/ux-audit/2026-12-20-AUDIT.md), produced by tests/e2e/specs/ux-tour.spec.ts and three critical reviews; owner request 2026-12-20.

**Success criteria:**
1. A console admin reaches their own account (password, passkeys, MFA, sessions) from the console header and gets back to the console; `/ui/account` is an account overview, and every account page has a way back to the app or console.
2. Every console route has a unique title and a breadcrumb; the system tenant is visibly and navigationally distinct; the console says "Applications".
3. All audit blockers (B1-B7) are fixed, and each major finding is fixed or recorded as deferred with a reason.
4. The objective tour checks run in the default e2e suite and pass: no 390 px overflow, unique console titles, zero axe violations, no console errors on healthy pages, a way back from every account page.
5. No-JS end-user flows, existing e2e and conformance keep passing; a re-run of the tour and a fresh critical review record before/after.
**Requirements**: UI-09, UI-10, UI-11, UI-12, UI-13, UI-14
**Depends on:** Phase 09.2
**Plans:** 23/24 plans complete

Plans:
- [x] 09.3-01-PLAN.md — Console primitives: PageHeader (titles, breadcrumb), EmptyState, StatusBadge, FormActions, ChoiceCard, CodeBlock, DataTable upgrade (wave 1)
- [x] 09.3-02-PLAN.md — Console nav model and IA: groups, "Applications", system scope, installation nav, Tenant settings page, label renames + spec sweep (wave 1)
- [x] 09.3-03-PLAN.md — End-user design primitives (button variants, form controls, B3) and the account layout frame (wave 1)
- [x] 09.3-04-PLAN.md — Additive admin API: email-delivery status and template preview, negatives, OpenAPI/schema regeneration, useEmailDelivery (wave 1)
- [x] 09.3-05-PLAN.md — Tour extraction into lib/ux-tour.ts and expectWayBack (wave 1)
- [x] 09.3-06-PLAN.md — Console shell: account menu (B1), sticky bar + drawer, route announcer, shell specs (wave 3)
- [x] 09.3-07-PLAN.md — Applications: minimal create, .env CodeBlock (B5), next steps per kind (B6), app-kind column, empty state (B7) (wave 2)
- [x] 09.3-08-PLAN.md — Users, roles, sessions, attributes (type picker) on the primitives (wave 2)
- [x] 09.3-09-PLAN.md — Organizations on the primitives, SSO tab, summary strip (wave 2)
- [x] 09.3-10-PLAN.md — Sign-in & sign-up anchored sections, overview Getting started, tenants, keys, audit (wave 2)
- [x] 09.3-11-PLAN.md — Email (status, test send, preview) and webhooks (grouped events, test after create) (wave 2)
- [x] 09.3-12-PLAN.md — Branding (contrast, preview error), connections (guided, ChoiceCard), password import (wave 2)
- [x] 09.3-13-PLAN.md — Account overview at /ui/account/ (B2), return_to allowlist, Back to console, security rows (wave 2)
- [x] 09.3-14-PLAN.md — Sessions relative times, connected apps, profile layout, invitation landing (wave 3)
- [x] 09.3-15-PLAN.md — Signed-in page (B4), failed sign-in, error/logout pages, registration order, monogram, system label, language switcher (wave 3)
- [x] 09.3-16-PLAN.md — ux-gate.spec.ts in the default suite, cross-plan leftovers, full suite green (wave 4)
- [x] 09.3-17-PLAN.md — Phase gate: docs labels, 1.3.0, CHANGELOG/UPGRADING, tour re-run + AFTER review, owner push/tag checkpoint (wave 5)
- [x] 09.3-18-PLAN.md — Gap closure, end-user: one action row (N1), phone account nav keeps the current section visible without JS (N2), plain error page (N3), one security method row (N4), console-admin 2-step warning (N5), end-user minors (wave 1)
- [x] 09.3-19-PLAN.md — Gap closure, console primitives: shared controls (N8), one empty-state rule (N9), table truncation + clip gate check (N10), mobile column roles (N11), tenant in phone bar (N13), header actions (N14), link/create-wording/list minors (wave 1)
- [x] 09.3-20-PLAN.md — Gap closure, console pages: email preview sizing (N6), attribute label (N7), Getting started count (N12), plain labels, webhook DangerZone, client header and ID (wave 1)
- [x] 09.3-21-PLAN.md — Gap closure gate: account nav gate check, handoffs, `just ci` + full e2e, tour re-run (sticky-bar gap), CHANGELOG/UPGRADING, stop for re-review and owner checkpoint (wave 2)
- [x] 09.3-22-PLAN.md — Second re-review polish, end-user: passkey row layout (R1), one-line CTA (R2), one rule above "or" (R3), empty status (R7), measure and card links (R8), console name (R9), 404 states it once, phone nav wayfinding ("All settings", group label) (wave 1)
- [x] 09.3-23-PLAN.md — Second re-review polish, console: readable truncated cells (N10), phone card roles (N11), not-found states, consistent breadcrumbs (wave 1)
- [x] 09.3-24-PLAN.md — Close the 22/23 handoffs, finish the 1.3.0 release notes, full local gate and tour (wave 2; stops at the owner checkpoint for push and tag)

## Progress

**Execution Order:**
Phases execute in numeric order: 1 → 2 → 3 → 4 → 5 → 6 → 7 → 7.1 (07-24..07-27 owner gates run alongside; 07-27 1.0 final waits for 7.1)

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 1. Foundations and Spikes (M0) | 8/8 | Complete    | 2026-11-25 |
| 2. Release 0.1 "First login" | 23/23 | Complete    | 2026-11-25 |
| 3. Release 0.2 "Secure by default" | 34/34 | Complete    | 2026-11-25 |
| 4. Release 0.3 "Real-world logins" | 37/37 | Complete (shipped in 1.0.0; v0.3.0 tag skipped) | 2026-11-28 |
| 5. Release 0.4 "Operate it" | 33/33 | Complete (shipped in 1.0.0; v0.4.0 tag skipped) | 2026-11-28 |
| 6. Release 1.0 (Organizations and SSO) | 31/31 | Complete (shipped in 1.0.0; beta.1 skipped) | 2026-11-28 |
| 7. Release 1.0 (Certification and release) | 24/27 | Complete for 1.0.0 (07-24..07-26 moved to Phase 8) | 2026-11-28 |
| 7.1 Operability and UX (rc.4) | 21/21 | Complete (v1.0.0-rc.4) | 2026-11-28 |
| 9. Release 1.1 "Developer experience" | 20/20 | Complete    | 2026-12-11 |
| 8. Release 1.x "Certified" | 0/3 | Owner-gated (hosted conformance test run clean and Okta SAML checklist done 2026-12-19) |  |
| 9.1 ID token claims option (1.1.x) | 7/7 | Complete (v1.1.1) | 2026-12-11 |
| 9.2 Operator UX (1.2.0) | 8/8 | Complete (v1.2.0) | 2026-12-19 |
| 9.3 UI/UX overhaul (1.3.0) | 24/24 | Complete (owner go-ahead 2026-12-21; tag after green CI) | 2026-12-21 |

---
*Roadmap created: 2026-11-25*
