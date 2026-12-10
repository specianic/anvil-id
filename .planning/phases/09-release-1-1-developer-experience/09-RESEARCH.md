# Phase 9: Release 1.1 "Developer experience" - Research

**Researched:** 2026-12-10
**Domain:** IdP developer experience: startup seeding, bootstrap admin client, dev CLI, captured mail, CI recipes, framework quickstarts
**Confidence:** HIGH for codebase facts (read from source), MEDIUM-HIGH for third-party library facts (registry metadata and package source), MEDIUM for CI-platform behavior

## Summary

Most of what Phase 9 needs already exists in-process. `anvilid tenant apply` and `anvilid users import` do
**not** go over HTTP. Both open storage directly and call the same core services the admin API uses
(`ConfigService::apply` in `crates/anvil-core/src/service/config.rs` and `UserImportService::import` in
`crates/anvil-core/src/service/user_import.rs`). `ConfigService::apply` creates a missing tenant and
plans to empty on re-apply. That makes "seed on start" a refactor of `crates/anvilid/src/tenant_config.rs`
and `crates/anvilid/src/users_import.rs`. Their service construction and file reading move out of the
CLI wrappers into functions that take an existing `Arc<dyn Storage>` / `Arc<Kek>` / clock, and
`startup::start` calls them before the listener binds. No second implementation is needed.

There are three real design gaps. (1) The import format has **no plaintext password**, and the import
service has **no hasher**. All conversion goes through the synchronous `policy::password_import::convert_import`.
Idempotency compares SHA-256 of the stored hash, so a naively hashed plaintext (random Argon2 salt) would
report `conflict` on every restart. Plaintext needs an async path in `UserImportService` (hasher + dev flag)
that verifies against the stored hash before re-hashing. (2) The mail worker
(`crates/anvil-mail/src/worker.rs`) already has the right seam: the `MailTransport` trait plus a
`TransportFactory` for tenant SMTP. A `DevMailbox` transport fits as both the installation transport and
the factory result. But `OutgoingMail` carries no tenant id or template kind, so tenant scoping and
code extraction need two added fields. (3) The "development URL" rule exists twice in name only.
`PublicUrl::is_dev_mode()` (`crates/anvil-core/src/model/tenant.rs:454`, http plus
`localhost`/`127.0.0.1`/`[::1]`) is the locked definition. `AppConfig::dev_mode()`
(`crates/anvil-web/src/config.rs:100`) is that rule OR `insecure_http`. Mailbox and plaintext gating must
call `PublicUrl::is_dev_mode()` and not `AppConfig::dev_mode()`.

The biggest CI-recipe risk is networking. The issuer is fixed by `public_url`. http redirect URIs are only
accepted for `localhost`/loopback (`crates/anvil-core/src/oauth/redirect.rs`). Dev features only work on a
loopback public URL. So every recipe must let the browser, the app **and** AnvilID agree on
`http://localhost:<port>`. GitHub runners (service container or `docker run -p`) and Testcontainers with a
fixed or pre-chosen host port satisfy this. Docker-executor GitLab services (reached by hostname) and
compose apps on a bridge network do not. GitHub/GitLab service containers also start **before checkout**,
so they cannot read seed files from the repo.

**Primary recommendation:** Build everything inside the existing `anvilid` binary crate (new modules `seed.rs`, `dev.rs`) plus small extensions in `anvil-core` (import plaintext path, automation-client reconcile), `anvil-mail` (`DevMailbox` transport) and `anvil-web` (mailbox routes). Gate on `PublicUrl::is_dev_mode()`. Make the GitHub Action (`docker run` after checkout, port bound to 127.0.0.1) the primary CI path. Document service-container recipes as "start, then seed through the admin API using the env-provisioned admin client".

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions
- All CLAUDE.md rules apply: no test hooks or mock fallbacks in production paths, no stubs that return
  success, one implementation per concern, a negative test for every security control, persistence
  only through storage traits, public-repo hygiene, no unverified claims about other products.
- **No backdoors.** No endpoint that mints tokens or sessions for arbitrary users, no "skip password"
  switch. Every dev/test feature is a real, explicitly enabled feature built on existing flows, and is
  refused (startup error) or inert where unsafe.
- **"Development URL" has one definition**, the existing dev-mode rule (public URL is http on a
  loopback host). Reuse it; do not add a second check.

#### Seed on start (DX-01)
- Startup option (config + env, e.g. `ANVILID_SEED=<file or dir>`) applies tenant config documents
  through the **same plan/apply code** the CLI uses (one implementation), and imports users through the
  **existing user import pipeline and NDJSON format** (answer to the open design question: reuse
  NDJSON, no second user format). Idempotent: re-running on every start converges and never duplicates.
- Test users need a known password. Allowed: the import format's existing password-hash support. A
  plaintext `password` field is accepted **only in development mode** (refused otherwise with a clear
  error); the planner confirms what the import format supports today and extends it minimally.
- Seed failures stop startup with an actionable error (no partial silent success).

#### Automation admin client (DX-02)
- A system-admin client created/updated at startup from environment or file
  (`ANVILID_ADMIN_CLIENT_ID` + `ANVILID_ADMIN_CLIENT_SECRET` or `_SECRET_FILE`), client-credentials
  only, same admin RBAC as today. Works in production too (like other bootstrap mechanisms); secret
  never logged, minimum length enforced, rotated when the env value changes; audit event recorded.
  Negative tests: weak/short secret refused, wrong secret rejected, client cannot use other grants.
- The interactive setup link stays the default when the variables are absent.

#### `anvilid dev` (DX-03)
- One subcommand: ephemeral data (temp SQLite, removed on exit unless `--data` given), loopback public
  URL, dev mailbox on, a localhost app (redirect URIs for common dev ports, configurable) and a test
  user; prints issuer, discovery URL, client id/secret, user credentials and mailbox URL. Accepts a
  seed like normal startup. Generated secrets are random per run unless provided.

#### Dev mailbox (DX-04)
- Explicit opt-in (`email.dev_mailbox = true` / env). Startup is **refused** when enabled and the public
  URL is not a development URL. When enabled it replaces SMTP delivery (one mail transport abstraction,
  not a second sending path). Bounded in-memory store (ring buffer), lost on restart.
- Exposes an HTML page and a JSON endpoint (list, filter by recipient, latest message, extracted links
  and codes). Tenant-scoped. Not exposed at all when disabled (404). Tests prove refusal outside dev
  URLs and absence when disabled.

#### CI integration (DX-05)
- Official GitHub Action at repository root (`action.yml`, composite): runs the published image with a
  seed, waits for readiness, outputs issuer/client details. Usable as `specianic/anvil-id@v1.1.0`.
  Marketplace listing is an owner action.
- Recipes in docs: GitHub service container, GitLab CI service, docker compose (with healthcheck).
- AnvilID's own CI exercises the Action and the compose recipe against the freshly built image (not only
  the released one), and the GitLab recipe at least by linting/running its compose-equivalent script.

#### Guides and quickstarts (DX-06)
- `docs/guides/testing-your-app.md` ("Test your app against AnvilID"): local dev, CI, seeding, browser
  sign-in, headless sign-in, reading emails, admin API.
- Quickstarts + runnable examples under `examples/` for Next.js/Auth.js, Express, Spring Boot, FastAPI,
  Go, Rust (examples/node-rp may become the Express one). Each example has an automated sign-in test run
  in a new CI workflow (matrix) against a seeded AnvilID. Pin dependency versions; no secrets in CI.
- Claims about third-party frameworks stay factual and verified by the examples themselves.

#### Should-haves (DX-07)
- Testcontainers: documented, tested generic-container recipes (at least Node and Rust tested in CI;
  Java/Go/Python documented). Publishing packages to npm/Maven/PyPI/crates.io is **deferred** (owner
  accounts needed).
- Headless sign-in helper for browser tests: a documented Playwright example/fixture using the existing
  headless API; no new auth surface.
- Simulated social providers: **deferred**; document using a second AnvilID tenant as an upstream OIDC
  provider instead, if that works with existing features.
- Startup time, image size and idle memory measured by a CI job and published in the docs (numbers
  only from measurements).

#### Community (DX-08)
- CONTRIBUTING.md, issue/PR templates, a curated list of good-first-issue candidates (in the repo;
  creating GitHub issues/labels and enabling Discussions are owner actions), public roadmap page in the
  docs derived from ROADMAP (no internal details), release-notes template / CHANGELOG for 1.1.0.

#### Release
- Version bump to 1.1.0 and UPGRADING notes at the end; tag/release only with explicit owner go-ahead.

### Claude's Discretion
- Plan decomposition and waves (foundations first: mailbox transport, seed/apply reuse, admin client;
  then `anvilid dev`; then Action/recipes; then examples and docs).
- Exact config key and env names (consistent with existing naming), JSON shape of the mailbox API.
- Which framework libraries the examples use (mainstream, maintained, pinned).

### Deferred Ideas (OUT OF SCOPE)
- Publishing Testcontainers modules as packages (owner accounts).
- Simulated social providers in dev mode.
- Terraform provider and admin MCP server (owner deferral 2026-11-28).
- Small UX items from docs/UPGRADING.md (resend verification, U-L9, C-L4, C-L6, C-L7) — 1.2.
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|-----------------|
| DX-01 | Seed on start: tenant config + test users from files at startup, idempotent, through existing apply/import pipelines | §Architecture Pattern 1 (seed module reusing `tenant_config::read_document` + `ConfigService` builder + import streaming); Pattern 2 (plaintext import path with verify-before-hash idempotency); Pitfalls 1, 2, 7, 8 |
| DX-02 | Admin API access for automation without setup link: system-admin client, secret from env/file | Pattern 3 (`BootstrapService::ensure_automation_client` modeled on `ensure_console_client`; reuse `validate_client_id`, `validate_client_secret` (min 32), `build_mgmt_client` shape, `secret_hash` + `ct_eq`); Pitfall 6 |
| DX-03 | `anvilid dev` ephemeral instance with app + test user, prints details | Pattern 4 (new `Command::Dev` in `crates/anvilid/src/main.rs`, temp dir without `tempfile` crate, in-memory seed fed to the same seed function); Pitfall 4 |
| DX-04 | Dev mailbox: opt-in, refused outside dev URLs, page + JSON | Pattern 5 (`DevMailbox: MailTransport` + `TransportFactory` in `anvil-mail`, `OutgoingMail` gains tenant/template, routes merged conditionally into the tenant router, CSP-compatible HTML); Pitfalls 3, 5, 10 |
| DX-05 | GitHub Action + GitHub service / GitLab / compose recipes, exercised in CI | Pattern 6 (composite `action.yml`, `uses: ./` with `image: anvilid:ci`), networking matrix, service containers start before checkout; Pitfalls 9, 11, 12 |
| DX-06 | Guide + quickstarts for 6 frameworks, each signed into by CI | Standard Stack (pinned versions verified from registries), per-framework http-issuer/PKCE behavior, shared Playwright sign-in spec; Pitfalls 13-16 |
| DX-07 | Testcontainers recipes, headless sign-in helper, published startup/size/memory | Testcontainers Node 12.2.2 / Rust 0.27.3 (workspace re-export) API; Playwright `context.request` + browser-mode headless flow; measurement reuses `scripts/measure-idle.sh` / `tests/load/run-perf.sh` techniques |
| DX-08 | CONTRIBUTING, issue templates, roadmap page, release notes | `.github/` has only `workflows/` today; docs site rules (`scripts/check-docs-site.sh`: no links outside `docs/` except absolute URLs; no `research/` references) |
</phase_requirements>

## Codebase Facts the Planner Needs

### Startup, config, CLI
| Fact | Location |
|---|---|
| clap `Cli` / `Command` enum; subcommands dispatch to `#[tokio::main]` fns | `crates/anvilid/src/main.rs` |
| Config precedence: CLI > `ANVILID_*` env > `anvilid.toml` > defaults; figment. **Env is filtered by `KEYS`** (`Env::prefixed(ENV_PREFIX).only(KEYS)`), so a new key not added to `KEYS` is silently ignored | `crates/anvilid/src/config.rs` (`KEYS` at ~L80, `SECRET_KEYS`, `CliOverrides`, `Config`, `Config::resolve` at ~L893, `Layers::from_process` ~L717) |
| Keys are **flat** (`smtp_url`, `kek_file`, `saml_experimental`), not nested. Use `dev_mailbox` / `ANVILID_DEV_MAILBOX`, `seed` / `ANVILID_SEED`, `admin_client_id`, `admin_client_secret` (secret: env/file only, add to `SECRET_KEYS`, never a CLI flag), `admin_client_secret_file` (precedent: `kek` + `kek_file`) | config.rs header comment and `CliOverrides` doc ("Secrets ... accepted from the environment and the config file only") |
| Dev URL rule: `PublicUrl::is_dev_mode()` = `scheme == "http"` and host in {`localhost`,`127.0.0.1`,`[::1]`} | `crates/anvil-core/src/model/tenant.rs:454` |
| `AppConfig::dev_mode()` = `public_url.is_dev_mode() \|\| insecure_http` (wider; used for cookies, banner, outbound http, headless origins) | `crates/anvil-web/src/config.rs:100` |
| http public URL on a non-loopback host is refused unless `insecure_http` | `Config::resolve`, config.rs ~L902 |
| Startup order: data dir/lock/KEK → limiter → storage → `BootstrapService::ensure_installed` (prints setup URL) → `ensure_console_client` → `ensure_signing_keys` → AppConfig/outbound → AppState → router | `crates/anvilid/src/startup.rs::start` |
| The listener binds **after** `startup::start` returns, so anything done in `start` completes before `/health/ready` can answer | `crates/anvilid/src/main.rs::serve` |
| `startup::outbound_client(cfg, &mut app_config)` is the one outbound-client builder (used by `serve` and the tenant CLI) | startup.rs |
| `open_for_cli` opens storage **without migrations and without the serve lock** (for CLI next to a running server). Seed-on-start must instead reuse the storage `start` already opened | startup.rs |
| Readiness: `/health/ready` and `/readyz` (outside tenant resolution and rate limiting); `anvilid healthcheck` probes it on the loopback | `crates/anvil-web/src/health.rs`, `crates/anvilid/src/healthcheck.rs` |

### Tenant YAML plan/apply (reusable for DX-01)
- `crates/anvilid/src/tenant_config.rs`: `service(cfg)` builds a full `ConfigService` (tenants, clients, connections, branding, roles, attributes, webhooks, orgs, domains, mail settings, `installation_smtp`, `dev_mode`) from `open_for_cli`. `read_document(path)` reads the YAML, resolves `{env}` / `{file}` secret references relative to the document directory, inlines logo files, and deserializes to `TenantConfigDocument`. `run(service, doc, prune, dry_run)` calls `ConfigService::apply` with `AuditActor::system()`, scope `admin:write`, `RequestContext::system()`.
- **Refactor needed (one implementation):** split `service(cfg)` into `config_service(cfg, storage, kek, clock, outbound) -> ConfigService` and keep the CLI wrapper calling it after `open_for_cli`. Seed-on-start calls the same builder with the storage `start` opened. `read_document` and `report(ConfigError)` are reused as is.
- `ConfigService::apply` (config.rs ~L2489): validates the whole document, **creates a missing tenant**, plans, applies through the owning services (each audited), records `tenant_config_applied`. Identical documents plan empty (idempotent). Deletes only with `prune`. **Not one transaction**: a mid-apply failure leaves partial writes, and a re-run converges.
- Secret positions: `clients[].secret`, `connections[].secret`, `webhooks[].secret`, `organizations[].connections[].secret`, `smtp.password`. An omitted secret keeps the stored one. A new confidential client without a secret gets a **generated** secret, returned once in `ApplyOutcome.generated`.
- The doc comment in config.rs says "The server never reads environment variables or files for a document: secret references are resolved by the CLI". Seed-on-start is an operator-side read at startup. Update that comment and `docs/CONFIG-YAML.md` so they state that startup seeding also resolves references (still never over the admin API).
- `serde-saphyr` is noted in Cargo.toml as "YAML for the declarative tenant config (CLI only)". It is already a dependency of the `anvilid` binary, so using it at startup adds nothing to the graph. Update the comment.
- Client rules: `MIN_CLIENT_SECRET_LEN = 32`, `MAX_CLIENT_SECRET_LEN = 512`, `validate_client_secret`, `validate_client_id` (1-128 of `A-Za-z0-9._~-`), `MAX_REDIRECT_URIS = 50` (`crates/anvil-core/src/service/client.rs` ~L55, ~L640).

### User import (NDJSON, DX-01)
- Record keys: `email` (required), `email_verified`, `claims`, `attributes`, `id` (UUID), `password` (object tagged by `scheme`). Unknown keys are refused (`invalid_record`). Format doc: `docs/IMPORT-EXPORT.md`. Schemes: `bcrypt`, `argon2`, `scrypt`, `firebase_scrypt`, `pbkdf2`, `django_pbkdf2`, `passlib_pbkdf2`, `salted_sha2`. **No plaintext today.**
- `parse_import_value` → `ImportPassword` enum → `convert_import` (sync, no hasher): `crates/anvil-core/src/policy/password_import.rs` ~L809-L950.
- `UserImportService { storage, clock, check }` has **no hasher and no dev flag**: `crates/anvil-core/src/service/user_import.rs` ~L420. Constructed in three places: `crates/anvilid/src/users_import.rs:149`, `crates/anvil-web/src/admin/user_import.rs:45`, `crates/anvil-web/tests/import_login.rs:279`.
- Idempotency: key (tenant, normalized email). Content hash = canonical record without password + SHA-256 of the converted stored hash. Outcomes `created` / `unchanged` / `conflict` / `updated` (with `update`) / `rejected`. After first sign-in an imported non-Argon2id hash is re-hashed, so the next run reports `conflict` for that record. Batches max 1,000 (`IMPORT_BATCH_MAX`), record max 64 KiB (`MAX_RECORD_BYTES`).
- The CLI streams the file in batches: `crates/anvilid/src/users_import.rs` (`next_line`, `Summary`, `run`). Refactor `run` into `import_reader(storage, clock, tenant_slug, reader, opts) -> Summary` so the CLI and the seed share it.
- The NDJSON record has **no tenant field**, so the seed needs a file-to-tenant convention (see Pattern 1).
- `RejectReason` and its string codes appear in `docs/openapi/admin-v1.json` (`unknown_scheme` is there). A new reason code is an additive enum value, allowed by `docs/COMPATIBILITY.md`. Regenerate with `just openapi-update` (drift test).

### Bootstrap / admin API auth (DX-02)
- `BootstrapService` (`crates/anvil-core/src/service/bootstrap.rs`): `ensure_installed`, `new_setup_url`, `ensure_console_client` (an idempotent create-or-reconcile with audit, the **model to copy**), `complete_setup` (creates the first admin plus `mgmt-…` client via `build_mgmt_client`: confidential, `client_secret_basic`, grants `[client_credentials]`, scopes `admin:read admin:write`).
- Admin API auth: bearer access token issued by the **system** tenant (`iss` = system issuer, `typ=at+jwt`), checked by `AccessTokenVerifier`; route scopes via `scope_satisfies` (`crates/anvil-web/src/admin/auth.rs`, `crates/anvil-core/src/service/admin_scope.rs`). `admin:write` covers everything including `admin:users:export`.
- Token request used by e2e: `POST {public_url}/t/system/token` with Basic auth, `grant_type=client_credentials`, `scope=admin:read admin:write` (`tests/e2e/lib/anvil.ts::adminToken`).
- Client secrets are stored as `SecretHash(sha256(secret))` (`anvil_jose::encoding::secret_hash`). Compare with `ct_eq`. Rotation: `ClientRepo::set_secret_hash`. Audit actions available: `ClientCreated`, `ClientUpdated`, `ClientSecretRotated` (`crates/anvil-core/src/model/audit.rs`). Audit action strings have no DB CHECK constraint, but webhook event mapping (`crates/anvil-core/src/policy/webhook_event.rs`) lists actions, so reusing existing actions with a `reason`/fields detail avoids touching webhooks.

### Mail (DX-04)
- `MailTransport` trait (`send(OutgoingMail)`), `SmtpTransport`: `crates/anvil-mail/src/transport.rs`. `OutgoingMail { to, from, subject, text, html }` with redacting `Debug`.
- `OutboxWorker { source, transport: Option<Arc<dyn MailTransport>> (installation), transports: Arc<dyn TransportFactory> (tenant SMTP), renderer, clock, from, kek }`. `resolve_transport` picks tenant SMTP settings, else the installation transport, else `NO_SMTP_ERROR`. Polls every `IDLE_POLL = 2s`: `crates/anvil-mail/src/worker.rs`.
- Built in `crates/anvilid/src/jobs.rs::spawn` (~L436): `transport` from `cfg.smtp_url`, `transports: SmtpTransportFactory::new(kek)`.
- Email kinds: `verification`, `recovery`, `invitation`, `password_changed`, `recovery_code_used`, `login_code` (code and/or `link`), `email_change`, `email_changed`, `org_invitation` (`crates/anvil-core/src/model/mail_settings.rs`). Templates: `themes/default/emails/*.txt|.html`. Payload variables include `code`, `link`, `tenant_name`, `email`, `expires_minutes`.
- `AppConfig.installation_smtp` (and `ConfigService.installation_smtp`) gate email sign-in for tenants without their own SMTP. With the dev mailbox on, both must be true (`cfg.smtp_url.is_some() || cfg.dev_mailbox`), or seeded tenants cannot enable email codes or magic links.
- **Release-graph gate:** `scripts/check-release-graph.sh` fails on the marker strings `CapturingTransport`, `TestClock`, `ANVILID_TEST`, `allow_insecure_test` in `crates/*/src`, and on `tempfile`/`testcontainers`/`wiremock`/... in the anvilid normal dependency graph. Name the type `DevMailbox` (a real feature). **Do not** add `tempfile` as a normal dependency for `anvilid dev`.

### Web routing, CSP
- `anvil_web::router(state)`: inner tenant router (merged `protocol`, `ui`, `api_flows`, `theme`, `root`, `admin` routes) wrapped by `tenant::resolve` (rewrites `/t/{slug}/…`), then rate limiting. Installation-wide routes (`console`, `health`, optional `/metrics`) are merged outside: `crates/anvil-web/src/lib.rs`. The optional `/metrics` merge (`if let Some(metrics) = state.config().metrics`) is the precedent for a **conditionally merged route** (404 through the fallback when absent).
- CSP for every response: `default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'` (`crates/anvil-web/src/layers/security_headers.rs`). **No scripts, no inline styles, no frames.** The mailbox page must be server-rendered (minijinja templates in `themes/default/templates/`, rendered via `crates/anvil-web/src/render.rs`) and must not render email HTML.
- Headless browser-mode origin rule (`crates/anvil-web/src/layers/csrf.rs::headless_verdict`): an `Origin` header must be the tenant's own origin or listed. Without `Origin`, `Sec-Fetch-Site` must be `same-origin` or `none`. **With neither header the request is allowed** (non-browser clients), and the flow cookie plus `X-CSRF-Token` are still required. This is what lets a Playwright `APIRequestContext` drive browser mode.

### Image, CI, scripts
- `Dockerfile`: distroless `static-debian13:nonroot` (UID nonroot, **no shell**), binary at `/usr/local/bin/anvilid`, `WORKDIR /data`, `ENV ANVILID_LISTEN=0.0.0.0:8080`, `EXPOSE 8080`, exec-form `HEALTHCHECK` (`anvilid healthcheck`, interval 10s, start-period 30s), `ENTRYPOINT ["/usr/local/bin/anvilid"] CMD ["serve"]`.
- `scripts/docker-image.sh [TAG]` (= `just docker-image`): builds the musl binary (`scripts/build-musl.sh`), builds `anvilid:ci`, **size gate < 50 MB**, nonroot check, zero-config smoke test.
- Workflows: `ci.yml`, `e2e.yml` (jobs `image`, `qual04` matrix, `e2e` matrix; **each job runs `just docker-image` itself**), `load.yml` (perf: `tests/load/run-perf.sh` reads idle VmRSS of the container process from host `/proc/<pid>/status`), `release.yml` (image `ghcr.io/specianic/anvil-id:<version>` + `latest`, tarballs `anvilid-<version>-<target>.tar.gz` for x86_64/aarch64 musl and macOS), `docs.yml`, `deploy.yml`, others.
- `scripts/measure-idle.sh BIN TARGET`: binary size + VmRSS/VmHWM/Pss after 5 s idle, JSON output, gate < 100 MiB.
- `scripts/qual04.sh` (QUAL-04, 120 s timed check) uses `examples/node-rp` (Express 5.3.0 + openid-client 6.9.1, callback `/callback`, port 3000, `allowInsecureRequests` for loopback issuers) and `tests/e2e`. **Renaming `examples/node-rp` breaks qual04.sh, e2e.yml (`npm ci --prefix examples/node-rp`), README and docs links.** Keep the directory as the Express quickstart.
- e2e harness (`tests/e2e/run.sh`) runs the server with `ANVILID_RATE_LIMIT_AUTH_PER_MINUTE=1200`, `--breach-check off`, and Mailpit (`axllent/mailpit:v1.29.7`) as the SMTP sink. Playwright `@playwright/test 1.65.1`. A headless-SPA fixture exists at `tests/e2e/fixtures/headless-spa/`.
- Security test map: `scripts/check-security-tests.sh` (QUAL-01) ties every security control to `file::test_fn` and checks registration. **New controls in this phase must be added to the map.**
- Docs site (`book.toml`, `docs/SUMMARY.md`, `scripts/check-docs-site.sh`): relative links must resolve inside the built site, so links to `examples/` must be absolute GitHub URLs (precedent: `docs/guides/oidc-app.md` links `https://github.com/specianic/anvil-id/blob/main/examples/node-rp/README.md`). New pages must be added to `SUMMARY.md` (`create-missing = false`).
- Version locations for the 1.1.0 bump: `crates/anvilid/Cargo.toml` `version`, `deploy/compose/postgres/compose.yml` + `.env.example` default image, `deploy/README.md`, `README.md`, Helm `appVersion` (`deploy/helm/*/Chart.yaml`, also bump chart `version`), `docs/RELEASING.md` procedure. The new `action.yml` default image tag is one more.
- Disk: `target/` is already about 69 GB. Each new file in `crates/*/tests/` is a separate test binary that links the whole graph (see the Cargo.toml `[profile.dev]` comment). Prefer **one** new anvilid test binary (for example `crates/anvilid/tests/dx.rs`) plus additions to existing binaries.

## Standard Stack

### Core (in-repo, no new workspace crates)
| Component | Version | Purpose | Why |
|---|---|---|---|
| `anvilid` binary crate, new modules `seed.rs`, `dev.rs` | 1.1.0 | Seed on start, `anvilid dev`, admin-client env reading | Binary already depends on serde-saphyr, figment, all services. No new crate (disk + one implementation) |
| `anvil-core` `UserImportService` + `password_import` | — | Plaintext scheme (dev only), verify-before-hash | The one import pipeline |
| `anvil-core` `BootstrapService::ensure_automation_client` | — | DX-02 reconcile | Same pattern as `ensure_console_client` |
| `anvil-mail` `DevMailbox` | — | `MailTransport` + `TransportFactory` impl, ring buffer | The one transport abstraction |
| `anvil-web` dev mailbox routes | — | HTML + JSON, tenant-scoped, conditionally merged | Existing router/render/CSP |

### Examples (pinned; verified against registries 2026-12-10)
| Example | Libraries (exact pins) | Runtime | http issuer on localhost | PKCE |
|---|---|---|---|---|
| Next.js / Auth.js | `next@16.5.1`, `next-auth@5.0.0-beta.32` (depends on `@auth/core@0.41.3`), `react@19.3.1`, `react-dom@19.3.1` | Node ≥ 20.9 | Works: `@auth/core` passes `allowInsecureRequests: true` to oauth4webapi for discovery and code exchange (read in `@auth/core` source, `lib/actions/callback/oauth/callback.js`) | Default `checks: ["pkce"]` for OIDC providers (`lib/utils/providers.js`) |
| Express | keep `examples/node-rp`: `express@5.3.0`, `openid-client@6.9.1` | Node ≥ 20 | openid-client refuses http unless `client.allowInsecureRequests` (already done for loopback in `server.js`) | Already S256 |
| Spring Boot | `spring-boot-starter-parent:4.2.0` + **`spring-boot-starter-security-oauth2-client`** (the old `spring-boot-starter-oauth2-client` 4.2.0 POM says "deprecated in favor of spring-boot-starter-security-oauth2-client") + `spring-boot-starter-web` | Java 17+ (CI: Temurin 21) | `issuer-uri` discovery has no https enforcement (MEDIUM) | Spring Security 7.x docs: `requireProofKey` "Defaults to `true` for `authorization_code` grant type" |
| FastAPI | `fastapi==0.162.5`, `authlib==1.9.11`, `httpx==0.29.0`, `itsdangerous==2.2.0` (SessionMiddleware), `uvicorn==0.54.0`, `starlette==1.7.0` (transitive, pin via lock) | Python ≥ 3.10 (all of these declare `Requires-Python >=3.10`; local 3.10.2 OK) | `authlib.common.security.is_secure_transport` accepts `http://localhost` and loopback IPs (read in 1.9.11 source); no env var needed | `client_kwargs={"code_challenge_method": "S256"}` |
| Go | `github.com/coreos/go-oidc/v3 v3.22.0`, `golang.org/x/oauth2 v0.36.0` (what go-oidc requires; v0.38.0 needs `go 1.26`) | go-oidc v3.22.0 declares `go 1.25.0`; local Go is 1.23.10 → `GOTOOLCHAIN=auto` downloads it; CI uses `actions/setup-go` with `go-version-file` | No https enforcement in `oidc.NewProvider` (source read) | `oauth2.GenerateVerifier()`, `oauth2.S256ChallengeOption(v)`, `oauth2.VerifierOption(v)` (verified in `pkce.go`) |
| Rust | `openidconnect = "4.1.0"` (pulls `oauth2 5.0.0` → `reqwest ^0.12`), `axum = "0.8.9"`, `tokio` | rust-version 1.88 for openidconnect | `IssuerUrl::new("http://localhost:8080")` accepted (MEDIUM) | `PkceCodeChallenge::new_random_sha256()` |

### Test helpers
| Library | Version | Purpose | Notes |
|---|---|---|---|
| `testcontainers` (npm) | 12.2.2 | Node generic-container recipe | `engines.node >= 22.22`. CI `setup-node` must use 22.22+ or 24 |
| `testcontainers` (Rust, via `testcontainers_modules::testcontainers` re-export) | 0.27.3 (locked) | Rust recipe test inside the workspace | Workspace rule: "do not add `testcontainers` directly". `GenericImage::new`, `with_exposed_port`, `ImageExt::{with_env_var, with_mapped_port, with_copy_to}` exist in 0.27.3. **Do not enable `http_wait`** (pulls reqwest features). Poll `/health/ready` with the existing reqwest dev-dependency |
| `testcontainers-go` | v0.45.0 (`go 1.26.0`) | Go recipe (docs only) | Documented, not CI-tested |
| `org.testcontainers:testcontainers` | 2.0.5 | Java recipe (docs only) | |
| `@playwright/test` | 1.65.1 (already in `tests/e2e`) | Example sign-in spec + headless fixture | Reuse `tests/e2e` install |
| Maven Wrapper | `maven-wrapper-distribution-3.3.4-only-script.zip` (exists on Maven Central), Maven 3.9.16 | Spring example builds without a local `mvn` | Commit `mvnw`, `mvnw.cmd`, `.mvn/wrapper/maven-wrapper.properties` (the only-script variant needs no jar in the repo) |

### Alternatives Considered
| Instead of | Could Use | Tradeoff |
|---|---|---|
| next-auth 5 beta (Auth.js) | `next-auth@4.24.15` (npm `latest`) | v4 is the stable tag. CONTEXT names "Auth.js", which is the v5 line, and v5 has been beta since 2023 (beta.32, 2026-07-20). Pin exact. State "Auth.js v5 (beta)" in the quickstart |
| Seed via admin API for service containers | New inline seed env var (`ANVILID_SEED_INLINE`) | An inline var is a second input format. The admin API apply/import endpoints already exist and use the same services |
| `DevMailbox` parsing links from rendered text | Capturing structured payload (`code`, `link`) | Parsing the text survives tenant template overrides poorly. Recommend adding `template` plus extracted `code`/`links` metadata on `OutgoingMail` filled by the worker from the payload map |

**Installation (examples, each in its own directory):**
```bash
npm ci --prefix examples/nextjs-authjs     # lockfile generated with the CI Node/npm major
npm ci --prefix examples/node-rp
./examples/spring-boot/mvnw -q -f examples/spring-boot/pom.xml package
python3 -m venv .venv && .venv/bin/pip install -r examples/fastapi/requirements.txt   # pinned with hashes or ==
(cd examples/go && go build ./...)
cargo build --manifest-path examples/rust/Cargo.toml   # has its own [workspace]; own target dir
```

## Architecture Patterns

### Recommended layout
```
crates/anvilid/src/
├── seed.rs           # NEW: resolve ANVILID_SEED (file|dir), lease, apply docs, import users
├── dev.rs            # NEW: `anvilid dev` (temp dir, config synthesis, in-memory seed, print block)
├── tenant_config.rs  # REFACTOR: config_service(cfg, storage, kek, clock, outbound) shared
├── users_import.rs   # REFACTOR: import_reader(...) shared by CLI and seed
├── startup.rs        # CALLS: ensure_automation_client, seed::apply_on_start, mailbox wiring
├── jobs.rs           # mailbox replaces installation transport + factory when enabled
└── config.rs         # NEW KEYS: seed, dev_mailbox, admin_client_id, admin_client_secret(_file)
crates/anvil-core/src/service/{user_import.rs,bootstrap.rs}, policy/password_import.rs
crates/anvil-mail/src/mailbox.rs     # NEW: DevMailbox (MailTransport + TransportFactory)
crates/anvil-web/src/dev_mailbox.rs  # NEW: routes /dev/mailbox (HTML) + /dev/mailbox/api/... (JSON)
themes/default/templates/dev_mailbox.html
action.yml                           # NEW: composite GitHub Action
examples/{nextjs-authjs,node-rp,spring-boot,fastapi,go,rust}/  + examples/seed/ (shared seed)
examples/testcontainers/node/        # Node recipe test (CI)
crates/anvilid/tests/dx.rs           # one new test binary for DX-01..04 (disk)
docs/guides/testing-your-app.md, docs/ci/*.md (or sections), docs/roadmap.md, CONTRIBUTING.md,
.github/ISSUE_TEMPLATE/*, .github/pull_request_template.md, CHANGELOG.md
.github/workflows/dx.yml             # NEW: image artifact → Action, compose, gitlab-equivalent, examples matrix, testcontainers, measurements
```

### Pattern 1: Seed on start (DX-01)
**What:** `seed::apply_on_start(cfg, &storage, &kek, &clock, &outbound)` runs inside `startup::start` after `ensure_console_client` (and after `ensure_automation_client`) and **before** `ensure_signing_keys`, so tenants created by the seed get keys for every enabled algorithm. Build `AppConfig`/outbound earlier in `start` so the seed can use the same outbound client.
**Input convention (recommend):** `ANVILID_SEED` is a file or a directory.
- A `*.yaml`/`*.yml` file is a `TenantConfigDocument`, applied with `read_document` → `ConfigService::apply(prune=false, dry_run=false)`.
- A `*.ndjson` file is users. The tenant comes from the file name: `<slug>.ndjson` or `<slug>.users.ndjson`. A directory is processed in sorted order: all YAML first (creates tenants), then NDJSON.
- Refuse anything else in the directory with an error naming the file, so typos fail loudly.
**Failure policy:** any `ConfigError` or I/O error → `Err` → `serve` exits non-zero with the issue list (reuse `report`). Import: any `rejected` → startup error listing line numbers and reason codes (never contents). `conflict` → warning (the user changed since seeding: password changed, or a bcrypt hash re-hashed on first sign-in). Run imports with `update = false`. Never prune.
**Multi-node (Postgres):** serialize with the existing `JobRepo::try_lease("seed", node_id, until, now)` (string job names, no migration; `crates/anvil-core/src/model/job.rs`, `ports.rs` ~L1068). Waiting nodes retry until the lease frees, then apply (plans empty).
**Generated secrets:** a seeded confidential client without `secret` gets a generated secret that only the outcome holds. Recommend that the seed **refuse** confidential clients without a provided secret (`{env}`, `{file}` or `{value}`), with an actionable error. A generated value would otherwise have to be logged, and tests need a known secret anyway.
**Example:**
```rust
// Source: crates/anvilid/src/tenant_config.rs (existing `run`), reused
let doc = tenant_config::read_document(&path)?;                 // {env}/{file} resolved here
let outcome = service.apply(ApplyRequest {
    actor: &AuditActor::system(), caller: &Scope::parse(ADMIN_WRITE)?,
    document: &doc, prune: false, dry_run: false, ctx: &RequestContext::system(),
}).await.map_err(tenant_config::report)?;
```

### Pattern 2: Plaintext password in the import pipeline (dev only)
**What:** add `ImportPassword::Plaintext { password: SecretString }` (scheme `"plaintext"`, so the record shape stays `{"password": {"scheme": "plaintext", "password": "…"}}` and "unknown keys refused" still holds). Add `IMPORT_SCHEMES` membership. `convert_import` returns a distinct error for it (it cannot hash synchronously). `UserImportService` gains `hasher: Arc<dyn PasswordHasher>` and `plaintext_allowed: bool` (set from `PublicUrl::is_dev_mode()` by all three constructors).
- `!plaintext_allowed` → `rejected` with a new reason `plaintext_not_allowed` (actionable message in docs and the CLI summary). Additive OpenAPI enum value.
- Allowed: apply `check_password(&PasswordPolicy::default(), …)` (same min-length rule as everywhere else). If the user exists and has a stored hash and `hasher.verify(Some(stored), pw, profile)` is valid, use the **stored** PHC as the record's converted hash, so the content hash matches → `unchanged`. Otherwise `hasher.hash(pw)` (Argon2 pool) → created/conflict/updated as today.
- `Debug` redaction already covers `password`. Never put the plaintext in audit details or reports.
**Why:** without verify-before-hash, every restart reports `conflict` (random salt). Without the dev gate, the admin API would accept plaintext passwords in production.
**Cost:** one Argon2 verify per existing seeded user per start. Fine for test seeds; document "seeds are for small fixtures".

### Pattern 3: Automation admin client (DX-02)
**What:** `BootstrapService::ensure_automation_client(client_id, secret: &SecretString) -> Result<AutomationOutcome>`, called from `startup::start` right after `ensure_console_client` when `admin_client_id` is set.
- Config resolution in `config.rs`: id and secret must be set together. `admin_client_secret` and `admin_client_secret_file` together is an error (precedent: `use either env or file`). Strip one trailing newline from the file (move `tenant_config::strip_newline` to a shared helper). Run `validate_client_id` and `validate_client_secret` (32-512 chars, no whitespace) at config time, so a weak secret is a **startup error** that names the key and never echoes the value.
- Refuse `anvil-console` and any id that exists in the system tenant with a different shape (public, other grants, redirect URIs). Do not silently convert an operator's client.
- Create: `NewClient` with the `build_mgmt_client` shape (confidential, `client_secret_basic`, `grant_types = [ClientCredentials]`, scopes `admin:read admin:write`, empty redirect URIs), the given `client_id`, and `SecretHash(secret_hash(secret))`. Audit `ClientCreated` (actor system, details reason `environment`).
- Exists: compare hashes with `ct_eq`. Different → `set_secret_hash` + audit `ClientSecretRotated`. Shape drift → reconcile + `ClientUpdated`, like `console_client_drift`.
- Never log the secret. `config show` redacts it (`SECRET_KEYS`). Already-issued access tokens stay valid until they expire after rotation (JWT): document.
- The setup URL is still created by `ensure_installed`, and the interactive path stays the default.
**Negative tests (add to QUAL-01 map):** short secret → startup error; wrong secret → `401 invalid_client` at `/t/system/token`; `authorization_code` at `/token` and `/authorize` with this client → refused; `anvil-console` as id → startup error.

### Pattern 4: `anvilid dev` (DX-03)
**What:** `Command::Dev(DevArgs)` where `DevArgs` flattens `CliOverrides` plus `--port` (default 8080), `--data <DIR>`, `--seed <PATH>`, `--redirect-uri <URI>...`, `--client-id`, `--client-secret`, `--user-email`, `--user-password`.
- Temp dir: `std::env::temp_dir().join(format!("anvilid-dev-{}", uuid::Uuid::new_v4()))`, removed after `serve` returns (Ctrl-C/SIGTERM already lead to a graceful return). **Not** the `tempfile` crate (release-graph gate). With `--data`, keep it. Release builds use `panic = "abort"`, so a panic leaves the dir. Acceptable; print its path.
- Config synthesis: `public_url = http://localhost:{port}` (must stay a dev URL; refuse a `--public-url` that is not), `listen = 127.0.0.1:{port}` unless overridden (`--listen 0.0.0.0:8080` for `docker run … dev`), `dev_mailbox = true`. Consider `rate_limit_auth_per_minute` raised (the e2e harness uses 1200) and say so in the printed block.
- Seed: build an in-memory `TenantConfigDocument` for tenant `default` with client `dev-app` (confidential, `client_secret_basic`, `authorization_code` + `refresh_token`, `require_pkce: true`, redirect URIs = defaults or `--redirect-uri`), plus one NDJSON record with a plaintext password (dev URL, so allowed). Run both through the **same** seed functions as `ANVILID_SEED` (they must accept in-memory documents and readers, not only paths). Then apply `--seed` if given. Also provision an admin client (DX-02) with a random secret and print it.
- Random secrets: `anvil_jose::encoding::random_token()` (≥ 32 chars). User password: random unless `--user-password`.
- Redirect URIs match **exactly** (no port flexibility for `localhost`; only loopback IP literals for *native* clients get any-port matching). Defaults must therefore list full URIs. Suggested: `http://localhost:3000/callback`, `http://localhost:3000/api/auth/callback/anvilid`, `http://localhost:5173/callback`, `http://localhost:8000/callback`, `http://localhost:8081/login/oauth2/code/anvilid`, `http://localhost:8082/callback`, `http://localhost:8083/callback` (max 50).
- Print (stdout, after readiness): issuer, discovery URL, client id/secret, user email/password, mailbox URL (`{issuer}/dev/mailbox`), admin client id/secret, data dir and whether it is deleted on exit.

### Pattern 5: Dev mailbox (DX-04)
**What:** `anvil_mail::mailbox::DevMailbox` holds `Mutex<VecDeque<CapturedMail>>` with capacity N (for example 500 total, oldest dropped). It implements `MailTransport` and `TransportFactory` (returns itself for every tenant, `evict` no-op). In `jobs.rs`, when `cfg.dev_mailbox`: `transport = Some(mailbox)`, `transports = mailbox`. Log a warning if `smtp_url` is also set ("dev mailbox replaces SMTP delivery"). The same `Arc<DevMailbox>` goes into `AppState` (new optional field) for the routes.
- `OutgoingMail` gains `tenant: TenantId` and `template: String`, filled in `OutboxWorker::deliver`. SMTP ignores them. Also add `code: Option<String>` / `links: Vec<String>` taken from the opened payload (keys `code`, `link`) or extracted from the text part. Keep the `Debug` redaction (bodies and codes never in logs).
- Startup refusal: in `Config::resolve`, `dev_mailbox && !public_url.is_dev_mode()` → `field_error("dev_mailbox", "requires a development public URL (http on localhost, 127.0.0.1 or [::1])")`. `insecure_http` does **not** qualify.
- Routes (tenant-relative, merged into the inner router **only when enabled**): `GET /dev/mailbox` (HTML, server-rendered, `<meta http-equiv="refresh">` allowed by the CSP, text part only, links as anchors), `GET /dev/mailbox/api/messages?to=<email>` → `{"messages":[{"id","received_at","to","subject","template","text","links":[…],"codes":[…]}]}` newest first, `GET /dev/mailbox/api/messages/latest?to=<email>` → one message or 404 JSON problem, optional `DELETE /dev/mailbox/api/messages` (clear this tenant). Each tenant sees only its own messages (`/t/{slug}/dev/mailbox`).
- Disabled → no route → the existing tenant 404 fallback (test asserts 404 for page and JSON).
- Delivery latency: the worker polls every 2 s (`IDLE_POLL`). Clients must poll the latest endpoint with a timeout (document 10 s).

### Pattern 6: GitHub Action (DX-05)
```yaml
# action.yml (repo root). Source: GitHub metadata syntax docs (composite: runs.using + steps; `shell` required; outputs need `value`)
name: "AnvilID"
description: "Start an AnvilID identity provider for tests, seeded from files"
branding: { icon: "key", color: "blue" }
inputs:
  image:       { description: "Image", default: "ghcr.io/specianic/anvil-id:1.1.0" }
  seed:        { description: "Seed file or directory, relative to the workspace", required: false }
  port:        { description: "Host port (bound to 127.0.0.1)", default: "8080" }
  dev-mailbox: { description: "Enable the dev mailbox", default: "true" }
  admin-client-id: { default: "ci-admin" }
outputs:
  issuer:              { value: "${{ steps.run.outputs.issuer }}" }
  discovery-url:       { value: "${{ steps.run.outputs.discovery-url }}" }
  admin-client-id:     { value: "${{ steps.run.outputs.admin-client-id }}" }
  admin-client-secret: { value: "${{ steps.run.outputs.admin-client-secret }}" }
  mailbox-url:         { value: "${{ steps.run.outputs.mailbox-url }}" }
  container-id:        { value: "${{ steps.run.outputs.container-id }}" }
runs:
  using: composite
  steps:
    - id: run
      shell: bash
      run: |
        set -euo pipefail
        secret=$(openssl rand -hex 32); echo "::add-mask::$secret"
        args=(-d -p "127.0.0.1:${{ inputs.port }}:8080"
              -e ANVILID_PUBLIC_URL="http://localhost:${{ inputs.port }}"
              -e ANVILID_ADMIN_CLIENT_ID="${{ inputs.admin-client-id }}" -e ANVILID_ADMIN_CLIENT_SECRET="$secret")
        # seed: -v "$GITHUB_WORKSPACE/<seed>:/seed:ro" -e ANVILID_SEED=/seed ; pass through ANVILID_* env the caller set
        cid=$(docker run "${args[@]}" "${{ inputs.image }}")
        # wait for /health/ready (fail fast if the container exits; print logs on failure)
        ...
        echo "issuer=http://localhost:${{ inputs.port }}" >> "$GITHUB_OUTPUT"
```
- Test in the same repo: `- uses: actions/checkout@v…` then `- uses: ./` with `image: anvilid:ci` after `just docker-image` (or `docker load` of the artifact).
- Composite actions have **no `post:` step** (pre/post are JavaScript-action features), so the container is not removed automatically. GitHub-hosted runners are discarded after the job. Document `docker rm -f ${{ steps.anvilid.outputs.container-id }}` for self-hosted runners.
- Pass extra configuration through: forward every `ANVILID_*` variable from the step's `env:` into the container (`env | grep '^ANVILID_'`), so users can set seed secrets (`{env: NAME}` references) without new inputs. Seed references to non-`ANVILID_` names need an input such as `env-file`. Planner's choice.
- Marketplace (owner action): GitHub docs require a public repo, exactly one root `action.yml`, a unique `name`, and say the repository "should" contain only the action's files. Listing a monorepo may be refused. `uses: specianic/anvil-id@v1.1.0` works without a listing.
- The `uses:` ref downloads the repository at that tag. Fine, but large committed directories (e.g. `conformance-results/`, `e2e-results/` if tracked) add download time.

### Pattern 7: Headless sign-in fixture for Playwright (DX-07)
- **Browser mode through `context.request`** (shares cookies with the page): (1) navigate or `request.get` the app's login route without following redirects to capture `request=` from AnvilID's `/ui/login?request=…` redirect. (2) `POST {issuer}/api/flows/v1/login` with `{"request": "<id>"}` (JSON; no `Origin` header → allowed), keep `csrf_token`. (3) `POST /api/flows/v1/login/{flow_id}` with header `X-CSRF-Token` and `{"method":"password","values":{"identifier","password"}}`. (4) On `step: "completed"`, `page.goto(result.continue_to)`, which issues the code and lands on the app callback. This exercises the real flow (no new auth surface).
- **Native mode for API tests without a browser:** client with `headless_native: true`, `consent_mode: skip_first_party`, `require_pkce: true`, `client_kind: application`, `authorization_code` grant → `POST {issuer}/par` (client auth + S256) → `POST /api/flows/v1/login {"client_id","request_uri"}` (returns `flow_token` once) → submit with `Authorization: AnvilFlow <flow_token>` → `result.code` → `/token` with `code_verifier` (`docs/HEADLESS.md` "Native apps").
- Email-code tests: request the code through the flow, read `GET /dev/mailbox/api/messages/latest?to=…`, submit `method: email_code`.

### Networking matrix (decides every recipe)
| Setup | Browser + app see AnvilID at | Dev URL? (mailbox, plaintext) | http redirect URI OK? | Recommendation |
|---|---|---|---|---|
| GitHub Action (`docker run -p 127.0.0.1:8080:8080`) | `localhost:8080` | yes | yes (`localhost`) | Primary CI path |
| GitHub service container `ports: ["8080:8080"]`, job on the runner (no `container:`) | `localhost:8080` | yes | yes | OK, but **no repo files at service start** → seed via admin API |
| Job running in `container:` + services | service hostname | no | **no** (`http://anvilid:…` redirect refused) | Document as unsupported |
| Testcontainers, pre-chosen free host port P, `ANVILID_PUBLIC_URL=http://localhost:P`, fixed mapping P→8080 | `localhost:P` | yes | yes | Recommended recipe |
| Testcontainers random mapped port | port unknown until start, but `public_url` is needed before start | — | — | Do not use |
| Compose: AnvilID published on `127.0.0.1:8080`, app + tests on the host | `localhost:8080` | yes | yes | Recommended compose recipe |
| Compose: app in a container | app's `localhost` is itself | — | — | Use `network_mode: "service:anvilid"` for the app (shares AnvilID's network namespace; publish the app port on the anvilid service) |
| GitLab Docker executor service | alias hostname (GitLab docs: connect to the host named after the service, "instead of … `localhost`") | no (needs `insecure_http`) | **no** | Primary GitLab recipe: run the static release binary inside the job (`anvilid-<v>-x86_64-unknown-linux-musl.tar.gz`) on localhost. Alternative: service + `insecure_http` + hashed passwords, no mailbox, app callback on `localhost` only if the app runs in the job |

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---|---|---|---|
| Applying tenant config at startup | A startup-specific config writer | `ConfigService::apply` via the refactored `tenant_config` builder + `read_document` | One implementation. Validation, audit, idempotency already proven by `crates/anvilid/tests/tenant_config.rs` |
| Importing seed users | A seed-user format or direct `UserRepo` writes | `UserImportService::import` (+ plaintext extension) and the CLI's streaming reader | Locked decision. Storage only through services |
| Admin client creation | A raw `ClientRepo::create` in startup glue | `BootstrapService::ensure_automation_client` mirroring `ensure_console_client`; `validate_client_id` / `validate_client_secret` | Validation and audit live in core |
| Secret comparison | `==` on strings | `secret_hash` + `ct_eq` (`anvil_jose::encoding`) | Constant time; one hashing scheme |
| Temp directories in the binary | `tempfile` crate | `std::env::temp_dir()` + `uuid` | Release-graph gate forbids `tempfile` |
| Random secrets | `rand` | `anvil_jose::encoding::random_token()` | Existing RNG path (aws-lc-rs) |
| Second mail path | An SMTP-sink child process or a separate "capture" branch | `DevMailbox` behind `MailTransport` + `TransportFactory` | One transport abstraction (locked) |
| Waiting for readiness in scripts | Custom TCP probes | `GET /health/ready` (curl loop) or the image's exec-form `HEALTHCHECK` | Readiness already means seeded (seed runs before bind) |
| Multi-node seed coordination | A new lock table | `JobRepo::try_lease("seed", …)` | Existing lease primitive, no migration |
| OIDC client logic in examples | Hand-written token exchange | The pinned libraries above | Examples prove library compatibility; claims stay factual |
| Idle memory measurement | New tooling | Host `/proc/<pid>/status` of the container process (`docker inspect -f '{{.State.Pid}}'`), as in `tests/load/run-perf.sh` | Already accepted technique |

**Key insight:** every DX feature is a new *entry point* into code paths that already exist and are tested. The risk is not missing functionality. It is accidentally creating a second path (second import format, second config writer, second dev-mode check, second mail path), which CLAUDE.md forbids.

## Common Pitfalls

### Pitfall 1: Plaintext seed users report `conflict` on every restart
**What goes wrong:** hashing plaintext with Argon2 (random salt) makes the content hash differ each start.
**How to avoid:** verify-before-hash (Pattern 2). Test: seed twice → second run `unchanged`.
**Warning signs:** startup warnings listing every seeded user as conflicting.

### Pitfall 2: Using `AppConfig::dev_mode()` for the gates
**What goes wrong:** `insecure_http` setups (non-loopback http) would get the mailbox and plaintext passwords, which violates the locked "one definition".
**How to avoid:** gate on `cfg.public_url.is_dev_mode()` / `PublicUrl::is_dev_mode()`. Test with `public_url=http://op.test` + `insecure_http=true` → refused.

### Pitfall 3: Dev mailbox reachable from the network
**What goes wrong:** in containers `listen` is `0.0.0.0`, and `docker run -p 8080:8080` publishes on all host interfaces. Anyone on the LAN could read sign-in codes.
**How to avoid:** all recipes and the Action bind `127.0.0.1:<port>:8080`. The mailbox page shows a warning banner. Docs state it.

### Pitfall 4: `anvilid dev` pulling `tempfile` or test-only names into the release graph
**How to avoid:** std temp dir + uuid; type names avoid the markers. Run `scripts/check-release-graph.sh` in the plan's verification.

### Pitfall 5: Email sign-in silently unavailable with the dev mailbox
**What goes wrong:** `installation_smtp` stays false (it is derived from `smtp_url`), so tenants without SMTP cannot enable email codes, and `ConfigService` rejects documents enabling them.
**How to avoid:** derive both `AppConfig.installation_smtp` and `ConfigService.installation_smtp` from `smtp_url.is_some() || dev_mailbox`. Consider renaming the concept internally to "installation mail transport".

### Pitfall 6: Env admin client hijacking or colliding with an existing client
**How to avoid:** refuse `anvil-console`. Refuse an existing system-tenant client whose shape is not CC-only confidential. Never change grant types of an operator client.

### Pitfall 7: Seed tenant keys missing for non-RS256 algorithms
**What goes wrong:** running the seed after `ensure_signing_keys` leaves ES256/EdDSA keys for new tenants until the hourly rotation job runs.
**How to avoid:** seed before `ensure_signing_keys` in `startup::start`.

### Pitfall 8: Concurrent seeding on several Postgres nodes
**What goes wrong:** apply is not transactional. Two nodes racing create the same client → one gets `Conflict` → startup failure.
**How to avoid:** `JobRepo` lease `"seed"`. Document seeds as dev/test-oriented.

### Pitfall 9: Service containers cannot see seed files
**What goes wrong:** GitHub `services:` and GitLab `services:` start before checkout (GitHub creates them in "Initialize containers"; GitLab starts services before `before_script`, and whether the build dir is visible to services is inconsistent across runners).
**How to avoid:** service recipes use the DX-02 env admin client, then the job applies JSON config (`POST /api/admin/v1/tenants/{slug}/config/apply`) and imports NDJSON (`POST …/users/import`, `Content-Type: application/x-ndjson`, ≤ 1,000 records / 1 MiB). The Action and compose mount files and use `ANVILID_SEED`.

### Pitfall 10: Rendering captured HTML email in the mailbox page
**What goes wrong:** XSS on the AnvilID origin, and the CSP blocks inline styles and frames anyway.
**How to avoid:** show the text part only. Links are extracted, escaped values.

### Pitfall 11: `--health-cmd` with the distroless image
**What goes wrong:** Docker runs `--health-cmd` (and compose's string or `CMD-SHELL` form) through `/bin/sh`, which distroless lacks, so the container never becomes healthy.
**How to avoid:** rely on the image's exec-form `HEALTHCHECK`. In GitHub `services.options` only tune `--health-interval 2s --health-retries 30` (no `--health-cmd`). In compose use `test: ["CMD", "/usr/local/bin/anvilid", "healthcheck"]` (existing precedent in `deploy/compose/postgres/compose.yml`).

### Pitfall 12: Issuer mismatch through `127.0.0.1` vs `localhost`
**What goes wrong:** issuers derive from `public_url`. An app configured with `http://127.0.0.1:8080` fetches discovery that says `issuer: http://localhost:8080`, and every OIDC library rejects the mismatch.
**How to avoid:** docs and examples use exactly the public URL string.

### Pitfall 13: Rate limits and breach checks in CI
**What goes wrong:** the default `rate_limit_auth_per_minute = 10` per IP breaks test suites that sign in repeatedly (all from 127.0.0.1). `breach_check = hibp` (default) needs internet for registration and password changes.
**How to avoid:** recipes set `ANVILID_RATE_LIMIT_AUTH_PER_MINUTE` (e2e uses 1200) and document `ANVILID_BREACH_CHECK=off` for offline CI, with the startup warning it logs.

### Pitfall 14: Rust example inside the workspace directory
**What goes wrong:** Cargo errors when a package below the workspace root is not a member ("believes it's in a workspace when it's not"). It would also build into the shared `target/` (disk).
**How to avoid:** put `[workspace]` (empty) in `examples/rust/Cargo.toml` (or add `exclude = ["examples/rust"]` to the root). Use its own lockfile and target dir, and `cargo clean` it after local runs. The workspace `deny.toml` "no ring" rule does not apply to the example, but say so in its README.

### Pitfall 15: Spring Boot 4 starter name
**What goes wrong:** `spring-boot-starter-oauth2-client` still resolves in 4.2.0 but is deprecated.
**How to avoid:** use `spring-boot-starter-security-oauth2-client`. Redirect `{baseUrl}/login/oauth2/code/{registrationId}`.

### Pitfall 16: Node and Go toolchain floors
**What goes wrong:** `testcontainers@12.2.2` needs Node ≥ 22.22. go-oidc v3.22.0 needs `go 1.25`, x/oauth2 v0.38.0 needs `go 1.26`. Lockfiles generated with a different npm major than CI's churn (project memory: generate `admin-ui` lockfiles with node:22 npm 10).
**How to avoid:** CI `setup-node` 24 for the testcontainers job, `setup-go` with `go-version-file`, generate lockfiles with the CI npm major.

### Pitfall 17: Docs links to examples break the docs site check
**How to avoid:** absolute `https://github.com/specianic/anvil-id/blob/main/examples/...` links. Add every new page to `docs/SUMMARY.md`.

### Pitfall 18: Too many new test binaries
**How to avoid:** one `crates/anvilid/tests/dx.rs` and one `crates/anvil-web/tests/dev_mailbox.rs` at most; unit tests in `src` modules. Watch `du -sh target` (already about 69 GB).

## Code Examples

### Admin token in CI (existing endpoint)
```bash
# Source: tests/e2e/lib/anvil.ts::adminToken
TOKEN=$(curl -fsS -u "$ADMIN_CLIENT_ID:$ADMIN_CLIENT_SECRET" \
  -d grant_type=client_credentials -d 'scope=admin:read admin:write' \
  http://localhost:8080/t/system/token | jq -r .access_token)
curl -fsS -X POST http://localhost:8080/api/admin/v1/tenants/default/config/apply \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary @seed/default.json
curl -fsS -X POST "http://localhost:8080/api/admin/v1/tenants/default/users/import?source=ci" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/x-ndjson' --data-binary @seed/default.ndjson
```
(Check the exact apply request body shape against `docs/openapi/admin-v1.json` when writing the recipe.)

### Auth.js v5 generic OIDC provider
```ts
// Source: @auth/core 0.41.x provider defaults (type "oidc" → checks ["pkce"], discovery from issuer)
import NextAuth from "next-auth";
export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [{
    id: "anvilid", name: "AnvilID", type: "oidc",
    issuer: process.env.AUTH_ANVILID_ISSUER,          // exactly the AnvilID public URL
    clientId: process.env.AUTH_ANVILID_ID, clientSecret: process.env.AUTH_ANVILID_SECRET,
  }],
});
// callback: http://localhost:3000/api/auth/callback/anvilid ; needs AUTH_SECRET (+ AUTH_TRUST_HOST or AUTH_URL)
```

### Spring Boot 4 properties
```properties
# Source: Spring Security reference (ClientRegistration; requireProofKey defaults true for authorization_code)
spring.security.oauth2.client.registration.anvilid.client-id=${ANVILID_CLIENT_ID}
spring.security.oauth2.client.registration.anvilid.client-secret=${ANVILID_CLIENT_SECRET}
spring.security.oauth2.client.registration.anvilid.scope=openid,profile,email
spring.security.oauth2.client.provider.anvilid.issuer-uri=${ANVILID_ISSUER}
server.port=8081
```

### FastAPI + Authlib
```python
# Source: authlib 1.9.11 (starlette client; is_secure_transport allows http://localhost)
oauth.register("anvilid", server_metadata_url=f"{ISSUER}/.well-known/openid-configuration",
               client_id=CLIENT_ID, client_secret=CLIENT_SECRET,
               client_kwargs={"scope": "openid email profile", "code_challenge_method": "S256"})
```

### Go
```go
// Source: go-oidc v3.22.0, x/oauth2 v0.36.0 pkce.go
provider, _ := oidc.NewProvider(ctx, issuer)                     // http://localhost:8080 accepted
conf := oauth2.Config{ClientID: id, ClientSecret: secret, Endpoint: provider.Endpoint(),
    RedirectURL: "http://localhost:8082/callback", Scopes: []string{oidc.ScopeOpenID, "email", "profile"}}
verifier := oauth2.GenerateVerifier()
url := conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))
tok, _ := conf.Exchange(ctx, code, oauth2.VerifierOption(verifier))
```

### Testcontainers (Node) recipe
```ts
// Source: node.testcontainers.org (GenericContainer, withExposedPorts fixed host, withEnvironment, withCopyDirectoriesToContainer)
const port = await freePort();                                    // node:net listen(0)
const c = await new GenericContainer(process.env.ANVILID_IMAGE ?? "ghcr.io/specianic/anvil-id:1.1.0")
  .withExposedPorts({ container: 8080, host: port })
  .withEnvironment({ ANVILID_PUBLIC_URL: `http://localhost:${port}`, ANVILID_SEED: "/seed", ANVILID_DEV_MAILBOX: "true" })
  .withCopyDirectoriesToContainer([{ source: "./seed", target: "/seed" }])   // files must be world-readable (nonroot)
  .withWaitStrategy(Wait.forHttp("/health/ready", 8080))
  .start();
```

### Testcontainers (Rust, in-workspace test)
```rust
// Source: testcontainers 0.27.3 (crates registry source), via the workspace re-export
use testcontainers_modules::testcontainers::{GenericImage, ImageExt, core::IntoContainerPort, runners::AsyncRunner};
let container = GenericImage::new("anvilid", "ci")
    .with_exposed_port(8080.tcp())
    .with_mapped_port(port, 8080.tcp())
    .with_env_var("ANVILID_PUBLIC_URL", format!("http://localhost:{port}"))
    .with_copy_to("/seed/default.yaml", seed_bytes)
    .start().await?;
// then poll http://localhost:{port}/health/ready with reqwest (no http_wait feature)
```

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|---|---|---|---|
| `spring-boot-starter-oauth2-client` | `spring-boot-starter-security-oauth2-client` | Spring Boot 4.x | Use the new artifact |
| PKCE opt-in for confidential Spring clients (`withPkce()`) | `requireProofKey` default true for `authorization_code` | Spring Security 7.x reference | No customizer needed (sign-in test proves it, because AnvilID clients `require_pkce`) |
| next-auth v4 | Auth.js v5 (`next-auth@5` beta) | ongoing; v5 still beta.32 | Pin exactly; label beta |
| openid-client v5 `Issuer.discover` | openid-client v6 `client.discovery` + `allowInsecureRequests` | v6 | node-rp already on v6 |
| x/oauth2 manual PKCE | `GenerateVerifier` / `S256ChallengeOption` / `VerifierOption` | x/oauth2 v0.13+ | Use the helpers |

## Open Questions

1. **Seed directory convention for users** (NDJSON has no tenant field)
   - Known: the format must stay NDJSON.
   - Recommendation: `<slug>.ndjson` / `<slug>.users.ndjson`; YAML files first, sorted. Document in `docs/OPERATIONS.md` and `docs/IMPORT-EXPORT.md`.
2. **Plaintext via the admin API import endpoint in dev mode**
   - Known: the API and CLI share one pipeline, so allowing it in the service allows it everywhere under the same gate.
   - Recommendation: allow under `PublicUrl::is_dev_mode()` (needed for service-container recipes that seed through the API). Reason `plaintext_not_allowed` otherwise.
3. **Seeded confidential clients without a secret**
   - Recommendation: refuse in seed mode (actionable error), so no generated secret has to be logged.
4. **GitLab recipe primary form**
   - Known: the Docker executor reaches services by hostname, so they are not a dev URL and http redirect URIs to the app hostname are refused.
   - Recommendation: binary-in-job (release tarball) as primary, the service form as documented alternative with its limits. CI: a script that reproduces the job (docker network + container with alias + job container) for the service form, and runs the binary form directly.
5. **Mailbox code extraction source**
   - Recommendation: structured metadata from the outbox payload (`code`, `link`) carried on `OutgoingMail`, plus URL extraction from the text part for other templates.
6. **Example secrets in CI** (no secrets in CI; public repo)
   - Recommendation: seed client secrets as `{env: EXAMPLE_CLIENT_SECRET}`, generated per run (`openssl rand -hex 32`) and passed to both AnvilID and the app. Generate NDJSON test users at runtime, or use obviously fake throwaway values that do not trip secret scanners.
7. **Second tenant as upstream OIDC provider (deferred social simulation)**
   - Known: in dev mode the outbound client allows loopback http, and generic OIDC connections check the issuer on enable.
   - Unclear: whether issuer/redirect checks pass for `http://localhost:8080/t/upstream` end to end. Recommendation: one CI test before documenting it; drop it from the guide if it fails.

## Validation Architecture

### Test Framework
| Property | Value |
|---|---|
| Framework | Rust `cargo test` (tokio tests, integration tests spawning `CARGO_BIN_EXE_anvilid`), Playwright 1.65.1 (`tests/e2e`), shell scripts with self-tests, GitHub Actions workflows |
| Config file | `Cargo.toml` workspace; `tests/e2e/playwright.config.ts`; `justfile` |
| Quick run command | `cargo test -p anvilid --test dx` / `cargo test -p anvil-core user_import` / `cargo test -p anvil-mail` / `cargo test -p anvil-web --test dev_mailbox` |
| Full suite command | `just ci` (fmt, clippy, doc, deny, deps, migrations, tests, release-graph, security-tests …), `just e2e sqlite`, `just docker-image`, new `.github/workflows/dx.yml` |

### Phase Requirements → Test Map
| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|---|---|---|---|---|
| DX-01 | Seed dir (YAML + NDJSON) applied on start; second start → no writes (`unchanged`, no new audit `tenant_config_applied`) | integration | `cargo test -p anvilid --test dx seed_` | ❌ Wave 0 (`crates/anvilid/tests/dx.rs`) |
| DX-01 | Invalid seed doc / rejected user → non-zero exit, error names file and line, no listener | integration | `cargo test -p anvilid --test dx seed_failure` | ❌ Wave 0 |
| DX-01 | Plaintext refused outside dev URL (`plaintext_not_allowed`), including `insecure_http` | unit + integration | `cargo test -p anvil-core user_import::tests::plaintext` | ❌ (add to `user_import.rs` tests) |
| DX-01 | Plaintext re-import → `unchanged` (verify-before-hash); imported user signs in | unit + web integration | `cargo test -p anvil-web --test import_login plaintext` | ❌ (extend existing `import_login.rs`) |
| DX-02 | Env client created; token via client_credentials works against admin API; secret change → rotation + audit | integration | `cargo test -p anvilid --test dx admin_client_` | ❌ Wave 0 |
| DX-02 | Short secret refused at startup; wrong secret 401; authorization_code/authorize refused; `anvil-console` id refused; secret not in logs or `config show` | integration (security map) | `cargo test -p anvilid --test dx admin_client_rejects` | ❌ Wave 0 |
| DX-03 | `anvilid dev` prints issuer/client/user/mailbox; discovery reachable; sign-in via native headless API with printed creds; temp dir removed after SIGTERM | integration (spawn binary) | `cargo test -p anvilid --test dx dev_` | ❌ Wave 0 |
| DX-04 | `dev_mailbox` + non-dev URL → startup refused (config unit test + binary test) | unit | `cargo test -p anvilid config::tests::dev_mailbox` | ❌ |
| DX-04 | Disabled → `/dev/mailbox` and JSON 404; enabled → login_code captured, `latest?to=` returns code + link; tenant isolation | web integration | `cargo test -p anvil-web --test dev_mailbox` | ❌ Wave 0 |
| DX-04 | `DevMailbox` ring buffer bound; worker routes tenant-SMTP tenants to the mailbox | unit | `cargo test -p anvil-mail mailbox` | ❌ |
| DX-05 | Action starts `anvilid:ci` with seed, outputs usable; compose recipe healthy; GitLab-equivalent script | CI workflow | `.github/workflows/dx.yml` jobs `action`, `compose`, `gitlab-recipe` | ❌ Wave 0 |
| DX-06 | Each example signs in through Playwright against seeded AnvilID | CI matrix | `dx.yml` job `examples` (matrix 6) running `npx --prefix tests/e2e playwright test examples` | ❌ |
| DX-07 | Node Testcontainers recipe test; Rust Testcontainers test (ignored unless env set, like `test-redis`) | CI | `npm test --prefix examples/testcontainers/node`; `ANVILID_IMAGE=anvilid:ci cargo test -p anvilid --test dx -- --include-ignored testcontainers` | ❌ |
| DX-07 | Headless Playwright fixture used by at least one example spec | e2e | part of examples spec | ❌ |
| DX-07 | Startup/size/memory measured, artifact JSON + step summary | CI | `dx.yml` job `measure` (`scripts/measure-dx.sh`) | ❌ |
| DX-08 | Docs build + site check; roadmap page in SUMMARY | CI | `docs.yml` (`mdbook build` + `scripts/check-docs-site.sh book`) | ✅ existing |
| all | No test-only markers or crates in release graph; security map covers new controls | gate | `scripts/check-release-graph.sh`, `scripts/check-security-tests.sh` | ✅ existing (map needs new rows) |

### Sampling Rate
- **Per task commit:** the quick command of the touched crate (`cargo test -p <crate> [--test <bin>]`) plus `cargo clippy -p <crate> -- -D warnings`
- **Per wave merge:** `just ci` (or at minimum `just test lint release-graph security-tests`); `just docker-image` once the image is involved
- **Phase gate:** `just ci`, `just e2e sqlite`, `just qual04 sqlite` (node-rp unchanged), and the new `dx.yml` green on the branch before `/gsd:verify-work`

### Wave 0 Gaps
- [ ] `crates/anvilid/tests/dx.rs`: shared spawn helper (copy the `Server` pattern from `crates/anvilid/tests/zero_config.rs`), seed fixtures in a temp dir; covers DX-01..DX-03
- [ ] `crates/anvil-web/tests/dev_mailbox.rs`: uses `crates/anvil-web/tests/support/mod.rs`; covers DX-04
- [ ] `examples/seed/`: shared seed (YAML with `{env: …}` client secrets, NDJSON generated at runtime or fake)
- [ ] `tests/e2e/specs/examples.spec.ts` (+ `tests/e2e/lib/headless-signin.ts` fixture), parameterized by `EXAMPLE_URL`, `EXAMPLE_SIGNED_IN_TEXT`
- [ ] `.github/workflows/dx.yml`: one job builds `anvilid:ci` and uploads `docker save | gzip` as an artifact, and the other jobs `docker load` it (avoids 6+ musl builds)
- [ ] `scripts/check-security-tests.sh` map rows for: mailbox refusal outside dev URL, mailbox 404 when disabled, plaintext refusal, admin-client secret length, wrong secret, other grants refused, console id refused
- [ ] `scripts/measure-dx.sh`: time `docker run` → `/health/ready` (zero-config and seeded), `docker image inspect -f '{{.Size}}'`, host VmRSS of the container PID after N s idle

## Sources

### Primary (HIGH confidence)
- Repository source (read 2026-12-10): `crates/anvilid/src/{main,config,startup,tenant_config,users_import,jobs}.rs`, `crates/anvil-core/src/service/{config,user_import,bootstrap,client,admin_scope}.rs`, `crates/anvil-core/src/policy/password_import.rs`, `crates/anvil-core/src/model/tenant.rs`, `crates/anvil-core/src/oauth/redirect.rs`, `crates/anvil-mail/src/{transport,worker}.rs`, `crates/anvil-web/src/{lib,config,health,tenant}.rs`, `crates/anvil-web/src/layers/{csrf,security_headers}.rs`, `Dockerfile`, `scripts/{docker-image,measure-idle,qual04,check-release-graph,check-security-tests,check-docs-site}.sh`, `.github/workflows/{e2e,load,release}.yml`, `docs/{IMPORT-EXPORT,HEADLESS,CONFIG-YAML,COMPATIBILITY}.md`, `tests/e2e/{run.sh,lib/anvil.ts}`, `examples/node-rp/server.js`
- npm registry metadata (`npm view`): next 16.5.1, next-auth 4.24.15 / 5.0.0-beta.32 (+ dates, peers), @auth/core 0.41.3, openid-client 6.9.1, express 5.3.0, @playwright/test 1.65.2, testcontainers 12.2.2 (engines), react 19.3.1
- `@auth/core` package source (`lib/actions/callback/oauth/callback.js`, `lib/utils/providers.js`): allowInsecureRequests, default PKCE check
- PyPI wheels (pip download): authlib 1.9.11 (`authlib/common/security.py`), fastapi 0.162.5, starlette 1.7.0, httpx 0.29.0, uvicorn 0.54.0, itsdangerous 2.2.0, Requires-Python
- Go module proxy: go-oidc v3.22.0 (`go.mod`, `oidc.go`), x/oauth2 v0.36.0 / v0.38.0 (`go.mod`, `pkce.go`), testcontainers-go v0.45.0
- crates.io API: openidconnect 4.1.0 (deps, rust_version), oauth2 5.0.0 deps, axum 0.8.9; local registry source of testcontainers 0.27.3 (`image_ext.rs`, `generic.rs`, features)
- Maven Central metadata: spring-boot-starter-parent 4.2.0, spring-boot-starter-oauth2-client 4.2.0 POM (deprecation note), spring-boot-starter-security-oauth2-client 4.2.0, Maven 3.9.16, maven-wrapper-distribution 3.3.4 only-script, testcontainers-java 2.0.5
- [GitHub metadata syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax): composite `runs`, required `shell`, `outputs.<id>.value`; pre/post documented only for JavaScript actions

### Secondary (MEDIUM confidence)
- [Spring Security OAuth2 Client core](https://docs.spring.io/spring-security/reference/servlet/oauth2/client/core.html): `requireProofKey` default
- [Spring Security 7.0 what's new](https://docs.spring.io/spring-security/reference/7.0-SNAPSHOT/whats-new.html), [Baeldung PKCE secret clients](https://www.baeldung.com/spring-security-pkce-secret-clients): context on PKCE defaults
- [GitHub Marketplace publishing](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace): single root action.yml, "should" contain only action files
- [GitLab CI services](https://docs.gitlab.com/ci/services/): hostname access, port wait, `FF_NETWORK_PER_BUILD`
- [Testcontainers for Node: containers](https://node.testcontainers.org/features/containers/): API snippets

### Tertiary (LOW confidence, validate during implementation)
- Whether GitLab service containers can read the build directory ([runner issue 25982](https://gitlab.com/gitlab-org/gitlab-runner/-/issues/25982), [runner issue 28121](https://gitlab.com/gitlab-org/gitlab-runner/-/issues/28121), [services doc copy](https://sources.debian.org/src/gitlab/17.6.5-19/doc/ci/services/index.md)): conflicting; design avoids depending on it
- Docker `--health-cmd` uses a shell (well-known Docker behavior, not re-verified in this session)
- openidconnect 4.x accepting an http `IssuerUrl` and the "disable redirects on reqwest" guidance (from training; confirm when writing the example)
- `Wait.forHttp` in testcontainers-node 12 (from training; the containers page does not show it)

## Metadata

**Confidence breakdown:**
- Codebase facts and integration points: HIGH (read directly from source)
- Standard stack versions: HIGH (registries queried today); library http/PKCE behavior: HIGH for Auth.js, Authlib, go-oidc, x/oauth2 (source read), MEDIUM for Spring and openidconnect
- CI platform behavior: MEDIUM (GitHub docs fetched; GitLab partially; Docker health-cmd from knowledge)
- Pitfalls: HIGH for codebase-derived ones (1-8, 10, 12-18), MEDIUM for CI-derived ones (9, 11)

**Research date:** 2026-12-10
**Valid until:** 2027-01-10 for library versions (fast-moving JS ecosystem); codebase facts until the files change
