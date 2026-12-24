# Changelog

All notable changes to AnvilID are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and from 1.0.0 on AnvilID follows
[semantic versioning](https://semver.org/) as described in
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md). Upgrade steps for every release are in
[docs/UPGRADING.md](docs/UPGRADING.md).

## [Unreleased]

## [1.6.0] - 2026-12-24

Authenticator-app sign-in for people without a password, a list of the ways to sign in on the
Security page, and OpenTelemetry logs and metrics next to traces, with child spans and new
metrics. There is no migration. Authenticator-app sign-in is on by default, and a node that
already sets `otel_endpoint` now also sends logs and metrics; see
[docs/UPGRADING.md](docs/UPGRADING.md#150-to-160).

### Added

- Authenticator-app sign-in for people without a password: someone who signs in with a passkey
  and set up an authenticator app (such as Google Authenticator) can sign in with their email
  address and a code from the app when they lose the passkey. The sign-in page's "Lost your
  passkey? Sign in with a code" opens the authenticator-app form first and offers the recovery
  code from there (and back); without JavaScript too, and in the headless flow API (method
  `authenticator_code_sign_in`, method kind `authenticator_code`). A code is accepted once (the
  second factor's replay protection), attempts share the brute-force limits of a password for the
  address, and refusals do not reveal whether an account exists or what it uses. For anyone with
  a password the app stays a second factor and never replaces the password. The session is
  single factor (`amr` `otp`) and never satisfies a multi-factor requirement, but unlike the
  recovery code it is a normal sign-in that continues to the application; a step-up of such a
  session asks for a passkey, never for an authenticator code. On by default; the tenant setting
  `authenticator_sign_in` (admin API, tenant YAML, console sign-in settings) turns it off.
  When the MFA policy is `required` and such a user has no passkey, the enrolment step offers
  only a passkey (no second authenticator app, which could not be added) and says why; a code
  posted there is refused, and the headless `mfa-enroll` form then has no `code` field and no
  `totp`. Where passkeys cannot be used either, the step says plainly that nothing can be added.
- Removing the last passkey is allowed when the authenticator app signs the user in, and
  removing the authenticator app is refused when it is the user's last way to sign in (the
  self-service last-sign-in-method guard; administrators may still remove either).
- The account Security page lists the ways the user can sign in now (password, passkeys, the
  authenticator app, recovery codes, email code or link when the tenant offers them, linked
  accounts) and asks for another one when only one is left; the authenticator app's description
  says when it also signs the user in.
- OpenTelemetry: with `otel_endpoint` set, AnvilID now also exports **logs** (`/v1/logs`) and
  pushes **metrics** (`/v1/metrics`) over OTLP/HTTP (protobuf), next to traces. Log export covers
  the operational log (same `RUST_LOG` filter as stderr) and every audit event, as one record in
  scope `anvilid.audit` with `event.domain = "audit"` and the audit JSON as body, independent of
  `RUST_LOG`. Log records carry the trace and span id of the current span. The pushed metrics are
  the Prometheus metrics (same names, labels and latency buckets) and are collected even when
  `/metrics` is not configured (it still answers 404 then). New keys, each with an `ANVILID_*`
  variable and a flag: `otel_logs` and `otel_metrics` (default `true`) and
  `otel_metrics_interval` (seconds, default 60, 1 to 3600). Shutdown flushes all three signals.
- Logs: JSON log lines written inside a request or other span start with `trace_id` and
  `span_id`, also without `otel_endpoint` (ids are generated locally; nothing is sampled or
  exported then).
- Traces: child spans under each `http.request` and a root `job.run` span per background job run
  (leased periodic jobs, and webhook, back-channel logout and outbox batches that claimed work):
  `db.<entity>.<operation>` for every storage call (`db.system`, `db.operation`),
  `password.hash` / `password.verify`, `token.sign`, `http.client` for every outbound request
  (method, host and status only) and `email.send` (template kind only). Spans record no
  arguments: no SQL parameters, ids, addresses, secrets or query strings. See
  [docs/OPERATIONS.md](docs/OPERATIONS.md#span-tree).
- Outbound requests (upstream IdPs, webhooks, back-channel logout, client key set and metadata
  URLs) carry a W3C `traceparent` when trace export is on. Only `traceparent` is sent, never
  `tracestate` or baggage; webhook receivers see a `traceparent` and nothing else. Without
  `otel_endpoint` no trace header is sent.
- Metrics: `anvil_build_info{version}` (constant 1); `anvil_emails_sent_total{kind,outcome}`
  (outbox delivery attempts by template kind, `sent` or `failed`);
  `anvil_db_pool_connections{state}` (`idle`, `in_use`) and `anvil_db_pool_max_connections`,
  sampled every 5 seconds; `anvil_sessions_created_total{kind}` (sign-in sessions by how the user
  authenticated, such as `password`, `second_factor`, `passkey`, `federated`, `email_code`);
  `anvil_upstream_requests_total{operation,outcome}` (calls to upstream identity providers:
  discovery, JWKS, token exchange and API calls);
  `anvil_webhook_delivery_duration_seconds{outcome}` (webhook POST duration). All labels are
  closed sets; see
  [docs/OPERATIONS.md](docs/OPERATIONS.md#metrics).

### Changed

- Metrics: `anvil_auth_attempts_total` has a `method` label (`password`, `passkey`, `totp`,
  `recovery_code`, `authenticator_code`, `email_code`), named like the `method` of the
  `login_succeeded` and `login_failed` audit events. Second-factor checks are the `totp` and
  `recovery_code` attempts. Queries that sum over `outcome` keep working. Requests for a sign-in
  email and email verification resends are no longer counted as failed attempts (they are still
  rate limited).
- With `otel_endpoint` already set, logs and metrics now flow to the collector as well; set
  `otel_logs = false` and `otel_metrics = false` to keep traces only.
- Prometheus: every histogram whose name ends in `_seconds` uses the latency buckets (before:
  only `anvil_http_request_duration_seconds`, the one such histogram).
- An `otel_endpoint` that ends in `/v1/traces` is treated as the base URL with that path, so logs
  and metrics go to `/v1/logs` and `/v1/metrics` next to it.

## [1.5.0] - 2026-12-21

Self-service account deletion, recovery codes for people who sign in with a passkey only, and key
set URLs (`jwks_uri`) for `private_key_jwt` applications. One additive migration. Both new
end-user features are on by default; see [docs/UPGRADING.md](docs/UPGRADING.md#140-to-150) to turn
them off before or right after upgrading.

### Added

- Clients: `private_key_jwt` keys from a `jwks_uri` (key set URL) as an alternative to an inline
  `jwks` (never both), on the admin API, the console, the configuration file, dynamic registration
  and Client ID Metadata Documents. The set is fetched through the SSRF-guarded outbound client,
  cached per `Cache-Control` (5 minutes to 24 hours), refetched at most once a minute for an
  unknown `kid`, and served stale for up to an hour while the URL fails. Adds a migration (the
  nullable `client.jwks_uri` column).
- Account: users can delete their own account from the Security page (recent sign-in and a
  confirmation step, no JavaScript needed). It is the same deletion as the admin API's (sessions,
  tokens, back-channel logout, `user_deleted` audit with the user as actor, `user.deleted`
  webhook); the system tenant's last administrator is refused. On by default; turn it off per
  tenant with the new setting `allow_account_deletion` (admin API, tenant YAML, console
  "Account deletion").
- Recovery codes for people who sign in with a passkey only (no password, no authenticator
  app): they create them on the account security page and sign in with one from "Lost your
  passkey? Use a recovery code" on the sign-in page (also in the headless flow API, method
  `recovery_code_sign_in`). Each code works once; attempts share the brute-force limits of a
  password for the address; refusals do not reveal whether an account exists. The session is
  single factor (`amr` `otp`) and never satisfies a multi-factor requirement; the user is sent to
  the security page to add a new passkey. Removing the last passkey without an authenticator
  app deletes the codes. On by default; the tenant setting `passkey_recovery_codes` (admin API,
  console sign-in settings) turns it off.

## [1.4.0] - 2026-12-21

Closes the lifecycle gaps found by a review of 1.3.0: things that could be created or seen but
not edited, removed or acted on. No migration. The admin API gains two additive operations
(`PATCH` on password hash profiles and on initial access tokens) and new audit actions; the
headless passkey enrolment gains an optional `label`.

### Added

- Account: rename a passkey; name a passkey enrolled at sign-in.
- Account: send a new verification email (rate limited); a pending email change shows with
  "Send the link again" and "Cancel the change" (a cancelled or replaced link stops working).
- Account: an Organizations page lists the user's organizations and lets them leave one.
- Invitations: decline; the "confirm your email first" step links to the verification resend;
  signing out from the wrong-account step returns to the invitation.
- Console: rename a tenant and set or clear its custom host; enable ES256 and Ed25519 signing;
  CAPTCHA, "require verified email" and organization claim-rule settings.
- Console: edit user profile claims (and set them at create); remove a role holder from the role
  page; add a user to or remove them from organizations on the user page; organization metadata.
- Console and admin API: rename password hash profiles (also while imports use them); edit an
  initial access token's description.
- Audit actions: `passkey_renamed`, `verification_email_sent`, `email_change_cancelled`,
  `org_invitation_declined`, `password_profile_renamed`, `initial_access_token_updated`.

### Changed

- Removing your own last passkey is refused when nothing else would let you sign in (no
  password, other passkey, linked account or email sign-in). Admin removal is unchanged.
- After adding a passkey, one message names it instead of two lines.

## [1.3.0] - 2026-12-21

UI/UX overhaul of the admin console and the end-user pages, driven by a recorded UX audit. No
migration, and every public API stays compatible; the admin API gains two additive operations.
The registration form's field order changed (headless clients select fields by name). See
[docs/UPGRADING.md](docs/UPGRADING.md#120-to-130).

### Added

- **Account overview** at `/ui/account/`, the new landing of the account area: name, email and
  verification, 2-step verification status, active session count and a link to each section.
  `/ui/account` answers `303` to it, and `/ui/account/` joins the exact-match `return_to`
  allowlist (near misses are refused, with tests).
- **Admin API:** `GET …/tenants/{slug}/email-delivery` (which SMTP server delivers the tenant's
  email: `tenant`, `installation` or `none`; always `200`) and
  `POST …/tenants/{slug}/email-templates/{kind}/preview` (renders a submitted template with the
  save check's sample values; `422` with field and line; stores and sends nothing). OpenAPI updated.
- **Console:** an account menu in the header; a phone layout with a navigation drawer; a Tenant
  settings page; guided application creation (app type, name, home page, redirect URIs, then one
  `.env` block and next steps per app kind); a live, sandboxed email template preview with variable
  insertion; the Email page states where mail goes; webhook events picked by group and a test
  delivery on the "Endpoint created" step; an "On this page" index on Sign-in & sign-up; a guided
  new-connection page; a brand colour contrast warning in the branding editor.
- **End-user pages:** button variants (primary, secondary, ghost, danger, link) and form building
  blocks in the default theme; the tenant initial when there is no logo; "to continue to <app>"
  during an authorization request; a language switcher that works without JavaScript; relative
  session times and a "This device" marker; "Back to console" in the account header for
  system-tenant users; a 2-step verification status line and method rows on the security page.
- **Info message `password.min_length`** (`args.min`) on the new-password field of registration and
  password reset, in the HTML pages and the headless API.
- **UX gate in the default e2e suite:** axe at 1440 and 390 px, no horizontal overflow at 390 px,
  no console errors on healthy pages, unique page titles and a way back on every account page. It
  also checks styled form controls, unclipped console tables at desktop width, the one empty-state
  rule, and (at 390 px, with JavaScript on and off) that the current account navigation item is
  visible.
- **Theme:** `account_method_row.html`, one macro for the security page's method rows (passkeys,
  authenticator app, recovery codes), importable by theme overrides; `#two-step-cta` (links to the
  authenticator app row); `#two-step-warning` on the security page and the overview for console
  administrators without 2-step verification; `#passkey-name-hint`; the `.anvil-actions` row with
  the ids `message-actions`, `error-actions`, `logout-actions` and `root-actions`; the classes
  `.anvil-divider`, `.anvil-error-sentence` and `.anvil-method-*`.
- **Console:** an attribute's schema `title` is its Label (new Label field); titled choice
  attributes open in the type picker instead of as Custom JSON Schema.
- **Console not-found state:** a detail page for a missing user or administrator, application,
  role, organization, webhook endpoint, attribute or connection shows "<Kind> not found" with a
  way back to the list instead of a raw `404` alert.
- **Theme:** `#account-nav-all` ("All settings", the last account navigation link on a phone) and
  `linked-none-hint` (message `linked.none_hint`): Linked accounts explains an empty list when the
  tenant offers nothing to connect.

### Changed

- **Console wording:** task language and grouped navigation. Clients is Applications, Connections is
  Social & enterprise login, Login settings is Sign-in & sign-up (system tenant: Admin sign-in),
  Password hash profiles is Password import, Dynamic client registration is App registration, and
  the system tenant's Users is Administrators. Protocol terms stay in the help text. The admin API,
  configuration and CLI names are unchanged. Full table in UPGRADING.
- **Tenant deletion** moved from the Login settings page to Tenant settings.
- **Registration field order** is name, email, password (was email, name, password). Fields, names
  and kinds are unchanged; headless clients must select fields by `name`
  ([docs/HEADLESS.md](docs/HEADLESS.md)).
- **Account navigation** starts with Overview, sits in three labelled groups, and shows Linked
  accounts only when the tenant has upstream connections. The signed-in, root and message pages and
  an accepted invitation lead to the overview.
- **Error pages** show one heading, the label "Error {status}" and button-styled ways forward. The
  logout confirmation names the account.
- Console pages share one page header (breadcrumb, title, description, actions), data table, empty
  state, status badge, form actions and code block implementation.
- **Sign-in-side ways forward and Sign out share one action row** on the signed-in, signed-out,
  root, logout confirmation and error pages: the first link is primary, the rest secondary; equal
  widths in the card, stacked at full width on a phone.
- **Error pages:** the contract sentence (`#error-message`) is plain body text and no longer
  `role="alert"`; the sentence and `data-error-key` are unchanged. Signed in, an error page offers
  "Go to your account" next to Sign out.
- **Account area on phones:** the navigation shows the current section's group with the group's
  name above its sections, and "All settings" (`#account-nav-all`) leads to the overview's list of
  every section; it never scrolls sideways. The overview shows no navigation on a phone, and its
  section list comes before the cards. From 48rem the list is hidden, because the side navigation
  shows the same sections. `#account-nav-linked` is no longer shown on `/ui/account/linked` when
  the tenant has no connections.
- **Account pages** no longer repeat their heading as a second heading (the ids `profile-heading`,
  `email-heading`, `email-confirm-heading`, `password-heading`, `sessions-heading` and
  `linked-heading` are removed). The security page shows each method once with one status and one
  action; "This device" Sign out is a secondary button; the password page states the policy's
  minimum length; the Email page's "Verified" is a badge; the sign-in "or" is a divider.
- **Console controls:** checkboxes, radios and selects use one styled look; file inputs share one
  style. Page actions stay on the page title's row; on a phone the top bar shows the current
  tenant.
- **Console tables** no longer scroll sideways on desktop; long values are cut to one line with
  the full text on hover. Phone cards show the title, subtitle and status first.
- **Console empty lists** show one "Create <thing>" button and no search; create buttons read
  "Create <thing>" throughout.
- **Console labels:** "URL name" (slug), "Unpublished on" (signing keys), "Options", "Export all
  users", "JSON Lines"; client authentication methods read "Client secret in the Authorization
  header", "Client secret in the request body" and "Signed JWT (private key)"; the template syntax
  hint names MiniJinja. The audit log names users, applications, organizations, connections and
  webhook endpoints.
- **Console pages:** the Applications list dropped the "Created by" column (dynamically registered
  apps keep a badge); the application header shows Type, Authentication, Created and Updated, and
  "Created by" only for self-registered apps. Getting started counts only the required steps; the
  sign-up choice and sign-in connections are marked Optional. Webhook endpoint deletion moved into
  the Danger zone (type the name to confirm).
- **Theme, security and sign-in pages:** the passkeys row puts its name field and button under the
  description (`account_method_row.html` takes `block_action=true`, class
  `anvil-method-action--block`). Buttons in an action row start from their label's width, so
  "Manage your account" no longer wraps. The sign-in page draws a single rule above "or"
  (`.anvil-passkey` has no border of its own). Empty passkey status lines
  (`[data-webauthn-status]:empty`) take no space on any page. "Back to console" and "Back to
  <app>" in the account header are secondary buttons. The console sign-in reads "to continue to
  AnvilID console", matching the brand.
- **Page not found states the problem once:** the heading, the status code ("Error 404", no longer
  upper case) and the explanation. The contract sentence `#error-message` keeps its text and
  `data-error-key` but is visually hidden (`anvil-visually-hidden`) when the heading already says
  it. This applies to not_found and the generic error.
- **Console create pages** are titled like their buttons: Create organization, role, attribute,
  connection, endpoint, admin API client and tenant. The installation sidebar entry is "Create
  tenant".
- **Console tenant list:** no Discovery URL column; copy it from the row's copy icon or the
  tenant's Overview. Tenant and audit phone cards are shorter; truncated table columns keep at
  least 10rem, so a cut cell stays readable.
- **Console user page:** Export and GDPR export are under "More actions" in the header, next to
  Edit and Block. Rotate key (signing keys) is a secondary button.
- **Console breadcrumbs:** sidebar pages no longer show an "Overview ›" breadcrumb; pages below
  them do.
- **Console email template preview** is shown at 90 % or more on wide screens (below the form under
  1280 px) and is 520 px high, scrolling inside.

### Fixed

- Checkboxes and radios in the end-user theme no longer stretch to the field width.
- No horizontal overflow at 390 px on the console and account pages covered by the gate.
- The sticky phone bar no longer covers a focused element (`scroll-padding-top`).
- Code blocks in the console have one focusable scroll region instead of two nested ones.
- The console no longer probes `GET …/smtp` (and logs a `404`) to find out whether email is
  configured.
- The console's email template preview shows the HTML version at email width (600 px), scaled to
  fit its column on desktop and phone, instead of a cut-off frame.
- Issuer and other copyable URLs wrap instead of being cut off on phones.
- Email addresses no longer break mid-word on the end-user pages; links inside small text use the
  body size; the branding preview's sample error is a sentence; the account header on a phone keeps
  the address on one line.
- The overview's email address breaks only after "@" or before a dot.

### Known limitations

- Footer privacy and terms links are not shown (no setting holds them yet).
- A language chosen on the sign-in page is not carried to the consent page.
- The users list has no prefix search, total count or status filter; there is no "Test sign-in"
  button; the SMTP test send uses the stored settings only.
- In the email template preview, inline `style=` in an override is not applied and logs a CSP
  message (the preview frame inherits the console's `style-src 'self'`); the sent email is not
  affected.
- The audit log shows a name only for users, applications, organizations, connections and webhook
  endpoints. Sessions and tokens, signing keys, roles and organization roles, invitations,
  organization domains, tenants, settings, templates, attributes, password profiles and initial
  access tokens show the name the event carries or a shortened id (no admin lookup by id returns
  their name).
- The email template preview frame has a fixed height (520 px, scrolling inside) instead of
  following the email's length: the frame stays sandboxed without `allow-same-origin`, so the
  console cannot measure its content.

## [1.2.0] - 2026-12-19

Operator UX: admin API clients are managed in the console, and SAML connections can pass the email
entered at sign-in to the IdP. No migration. One behaviour change: the environment admin client is
read-only in the console and the admin API. See
[docs/UPGRADING.md](docs/UPGRADING.md#111-to-120).

### Added

- **Admin API access page** in the console (system tenant, Security > Admin API access): create
  client-credentials clients for the management API with Full administration, Read only or chosen
  scopes (the list is generated from the OpenAPI document), see the secret once with a token request
  that uses a `$CLIENT_SECRET` placeholder, and rotate or delete them. It uses the existing clients
  API; create, rotate and delete need `admin:write`. The environment client is shown as "Managed by
  the environment" without controls, on this page and on the client page.
- **`managed_by` on the client resource** (admin API, OpenAPI updated): `environment` for the
  `ANVILID_ADMIN_CLIENT_ID` client and `built_in` for `anvil-console`, in the system tenant only;
  `null` otherwise.
- **SAML login hint** (`send_login_hint`, off by default; SAML stays experimental): when on, the
  email that home-realm discovery routed to the connection (email-first page, SSO choice, or a
  routed OIDC `login_hint`) is sent as the AuthnRequest `Subject` with an `emailAddress` NameID.
  Never stored and never used as identity. Settable through the admin API, the console and the
  tenant configuration document and JSON schema; exports omit it while it is `false`. The
  saml-interop harness records each IdP's behaviour: in local runs Keycloak prefilled the user
  name, SimpleSAMLphp ignored the hint and Shibboleth IdP refused the request
  ([docs/SAML.md](docs/SAML.md)).
- Operations docs: a console-first "Admin API clients" section; the CI and testing guides point
  long-lived instances to it.
- `tests/conformance/setup.sh` accepts the admin client secret from `ANVILID_ADMIN_CLIENT_SECRET`
  as well as from the `_FILE` variable.

### Changed

- **The environment admin client is read-only in the console and the admin API.** Update, secret
  rotation, secret replacement and deletion of the `ANVILID_ADMIN_CLIENT_ID` client in the system
  tenant answer `409` while the variables are set (1.1.x accepted them and the next start undid
  them). Tenant documents naming it are refused, export omits it and prune never deletes it.
  Startup reconcile is unchanged.

### Known limitations

- An IdP error Response without an assertion is audited with reason `structure`, not
  `status_not_success`.

## [1.1.1] - 2026-12-11

An opt-in ID token claims option for client libraries that read the user only from the ID token.
It is off by default; an instance that does not set it issues the same tokens as 1.1.0. One
additive migration per backend. See [docs/UPGRADING.md](docs/UPGRADING.md#110-to-111).

### Added

- **Per-client `id_token_scope_claims`** (default `false`): when an administrator turns it on, the
  ID token also carries the claims of the granted `profile` and `email` scopes, built by the same
  code as UserInfo (UserInfo is unchanged; `address` and `phone` stay in UserInfo only). A
  refreshed ID token follows the scope issued on that refresh. Settable through the admin API
  (OpenAPI updated), the console (app settings, Advanced, Tokens) and the tenant configuration
  document and JSON schema; exports omit it while it is `false`. Dynamic client registration
  (RFC 7591, RFC 7592) and Client ID Metadata Documents ignore it, and the admin API refuses to
  enable it for such clients.
- Migrations SQLite `0012_release_1_1_1.sql` and Postgres `0010_release_1_1_1.sql` (adds
  `client.id_token_scope_claims`, `NOT NULL DEFAULT false`), with 1.1.0 upgrade tests on both
  backends.
- Testing guide, quickstarts and CONFIG-YAML document the option next to the existing UserInfo
  workarounds.

## [1.1.0] - 2026-12-10

The developer-experience release: AnvilID becomes easy to develop and test against, locally and in
CI. Every change is additive and off by default; there are no new migrations, and an instance that
sets none of the new keys behaves as 1.0.0 did. See
[docs/UPGRADING.md](docs/UPGRADING.md#10-to-11).

### Added

- **Seed on start:** `ANVILID_SEED` (`seed`) applies tenant configuration documents and NDJSON user
  files from a file or directory on every start, before the listener binds. It reuses the
  `anvilid tenant apply` and `anvilid users import` code, never prunes or updates existing users,
  stops startup on any error and runs under a cluster-wide lease. `examples/seed/` is the shared
  seed of the examples and CI recipes.
- **Admin client from the environment:** `ANVILID_ADMIN_CLIENT_ID` with
  `ANVILID_ADMIN_CLIENT_SECRET` or `ANVILID_ADMIN_CLIENT_SECRET_FILE` creates, reconciles or rotates
  a system-tenant client-credentials client for the management API at startup, so CI needs no setup
  link. Changes are audited; foreign client shapes and the console client id are refused.
- **`anvilid dev`:** one command for a ready local instance on `http://localhost:8080` with a
  throwaway SQLite database, a sample client, a verified test user, an admin client and the
  development mailbox. It prints issuer, credentials and URLs; `--data` keeps the directory and
  the credentials.
- **Development mailbox:** `ANVILID_DEV_MAILBOX` (`dev_mailbox`) captures outgoing mail in memory
  (500 messages, tenant-scoped) and shows it at `/dev/mailbox`, with a JSON API
  (`/dev/mailbox/api/messages`, `.../latest?to=`) that returns extracted links and codes for
  tests. Only allowed with a development public URL. New theme template `dev_mailbox.html`.
- **Plaintext import scheme** for test fixtures, accepted only on development URLs (new reject
  reason `plaintext_not_allowed`).
- **GitHub Action** (`uses: specianic/anvil-id@v1.1.0`) that starts a seeded AnvilID container and
  outputs the issuer, admin credentials and mailbox URL, plus CI recipes for docker compose, GitHub
  service containers and GitLab CI (`examples/ci/`), all tested in the new `dx` workflow.
- **Framework quickstarts** with tested example applications for Express, Next.js with Auth.js,
  Spring Boot, FastAPI, Go and Rust (`docs/quickstarts/`, `examples/`). The new `examples`
  workflow signs in to each of them through the hosted login page and headlessly.
- **Testcontainers recipes:** tested for Node and Rust, documented for Java, Go and Python
  (`examples/testcontainers/`).
- **Playwright headless sign-in helper** (`tests/e2e/lib/headless-signin.ts`) built on the
  headless flow API.
- **Guides:** [Test your app against AnvilID](docs/guides/testing-your-app.md) (including using a
  second tenant as an upstream OIDC provider in tests) and [CI recipes](docs/guides/ci.md).
- **Performance page** ([docs/performance.md](docs/performance.md)): measured startup time, image
  size and idle memory, and the script that measures them.
- **Contributor documentation:** CONTRIBUTING.md with curated good first issues, issue forms, a
  pull request template, a public roadmap page and this changelog.

### Deferred

- Publishing the Testcontainers recipes as packages (npm, Maven, PyPI, crates.io).
- Simulated social providers in development mode; the testing guide shows a second AnvilID tenant
  as an upstream OIDC provider instead.
- The small UX items listed in docs/UPGRADING.md (resend verification email, U-L9, C-L4, C-L6,
  C-L7) are planned for 1.2.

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

[Unreleased]: https://github.com/specianic/anvil-id/compare/v1.6.0...HEAD
[1.6.0]: https://github.com/specianic/anvil-id/releases/tag/v1.6.0
[1.5.0]: https://github.com/specianic/anvil-id/releases/tag/v1.5.0
[1.4.0]: https://github.com/specianic/anvil-id/releases/tag/v1.4.0
[1.3.0]: https://github.com/specianic/anvil-id/releases/tag/v1.3.0
[1.2.0]: https://github.com/specianic/anvil-id/releases/tag/v1.2.0
[1.1.1]: https://github.com/specianic/anvil-id/releases/tag/v1.1.1
[1.1.0]: https://github.com/specianic/anvil-id/releases/tag/v1.1.0
[1.0.0]: https://github.com/specianic/anvil-id/releases/tag/v1.0.0
[1.0.0-rc.4]: https://github.com/specianic/anvil-id/releases/tag/v1.0.0-rc.4
[1.0.0-rc.3]: https://github.com/specianic/anvil-id/releases/tag/v1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/specianic/anvil-id/releases/tag/v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/specianic/anvil-id/releases/tag/v1.0.0-rc.1
[0.2.0]: https://github.com/specianic/anvil-id/releases/tag/v0.2.0
[0.1.0]: https://github.com/specianic/anvil-id/releases/tag/v0.1.0
