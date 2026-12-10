# Phase 9: Release 1.1 "Developer experience" - Context

**Gathered:** 2026-12-10
**Status:** Ready for research
**Source:** owner request 2026-12-10 ("build docs and feature focused on the devex aspect to win hearts
and build a audience ... put in the post v1 roadmap as priority"); owner go-ahead to plan and execute
("push and loop until we are done with all phases"); DevEx gap evaluation of 1.0.0.

<domain>
## Phase Boundary

Make AnvilID the identity provider developers reach for when they need an IdP in local development and
CI for *their own* applications. A developer can add AnvilID to a compose file or CI job, seed apps
and users from files, sign in from their tests (browser or headless), read verification emails, and
call the admin API, with no manual steps. Ships as **1.1.0** (tag is an owner action). Success
criteria: ROADMAP.md Phase 9; requirements DX-01..DX-08.

Gaps found in 1.0.0 (inputs):
1. First admin needs the interactive setup link.
2. Tenant YAML is only applied by the CLI against a running server; users are not part of YAML.
3. Email needs SMTP, so tests cannot read codes or links.
4. No GitHub Action, Testcontainers recipe or CI guide; only examples/node-rp.
5. Programmatic sign-in through the headless API is not documented as a testing path.
</domain>

<decisions>
## Implementation Decisions (locked)

- All CLAUDE.md rules apply: no test hooks or mock fallbacks in production paths, no stubs that return
  success, one implementation per concern, a negative test for every security control, persistence
  only through storage traits, public-repo hygiene, no unverified claims about other products.
- **No backdoors.** No endpoint that mints tokens or sessions for arbitrary users, no "skip password"
  switch. Every dev/test feature is a real, explicitly enabled feature built on existing flows, and is
  refused (startup error) or inert where unsafe.
- **"Development URL" has one definition**, the existing dev-mode rule (public URL is http on a
  loopback host). Reuse it; do not add a second check.

### Seed on start (DX-01)
- Startup option (config + env, e.g. `ANVILID_SEED=<file or dir>`) applies tenant config documents
  through the **same plan/apply code** the CLI uses (one implementation), and imports users through the
  **existing user import pipeline and NDJSON format** (answer to the open design question: reuse
  NDJSON, no second user format). Idempotent: re-running on every start converges and never duplicates.
- Test users need a known password. Allowed: the import format's existing password-hash support. A
  plaintext `password` field is accepted **only in development mode** (refused otherwise with a clear
  error); the planner confirms what the import format supports today and extends it minimally.
- Seed failures stop startup with an actionable error (no partial silent success).

### Automation admin client (DX-02)
- A system-admin client created/updated at startup from environment or file
  (`ANVILID_ADMIN_CLIENT_ID` + `ANVILID_ADMIN_CLIENT_SECRET` or `_SECRET_FILE`), client-credentials
  only, same admin RBAC as today. Works in production too (like other bootstrap mechanisms); secret
  never logged, minimum length enforced, rotated when the env value changes; audit event recorded.
  Negative tests: weak/short secret refused, wrong secret rejected, client cannot use other grants.
- The interactive setup link stays the default when the variables are absent.

### `anvilid dev` (DX-03)
- One subcommand: ephemeral data (temp SQLite, removed on exit unless `--data` given), loopback public
  URL, dev mailbox on, a localhost app (redirect URIs for common dev ports, configurable) and a test
  user; prints issuer, discovery URL, client id/secret, user credentials and mailbox URL. Accepts a
  seed like normal startup. Generated secrets are random per run unless provided.

### Dev mailbox (DX-04)
- Explicit opt-in (`email.dev_mailbox = true` / env). Startup is **refused** when enabled and the public
  URL is not a development URL. When enabled it replaces SMTP delivery (one mail transport abstraction,
  not a second sending path). Bounded in-memory store (ring buffer), lost on restart.
- Exposes an HTML page and a JSON endpoint (list, filter by recipient, latest message, extracted links
  and codes). Tenant-scoped. Not exposed at all when disabled (404). Tests prove refusal outside dev
  URLs and absence when disabled.

### CI integration (DX-05)
- Official GitHub Action at repository root (`action.yml`, composite): runs the published image with a
  seed, waits for readiness, outputs issuer/client details. Usable as `specianic/anvil-id@v1.1.0`.
  Marketplace listing is an owner action.
- Recipes in docs: GitHub service container, GitLab CI service, docker compose (with healthcheck).
- AnvilID's own CI exercises the Action and the compose recipe against the freshly built image (not only
  the released one), and the GitLab recipe at least by linting/running its compose-equivalent script.

### Guides and quickstarts (DX-06)
- `docs/guides/testing-your-app.md` ("Test your app against AnvilID"): local dev, CI, seeding, browser
  sign-in, headless sign-in, reading emails, admin API.
- Quickstarts + runnable examples under `examples/` for Next.js/Auth.js, Express, Spring Boot, FastAPI,
  Go, Rust (examples/node-rp may become the Express one). Each example has an automated sign-in test run
  in a new CI workflow (matrix) against a seeded AnvilID. Pin dependency versions; no secrets in CI.
- Claims about third-party frameworks stay factual and verified by the examples themselves.

### Should-haves (DX-07)
- Testcontainers: documented, tested generic-container recipes (at least Node and Rust tested in CI;
  Java/Go/Python documented). Publishing packages to npm/Maven/PyPI/crates.io is **deferred** (owner
  accounts needed).
- Headless sign-in helper for browser tests: a documented Playwright example/fixture using the existing
  headless API; no new auth surface.
- Simulated social providers: **deferred**; document using a second AnvilID tenant as an upstream OIDC
  provider instead, if that works with existing features.
- Startup time, image size and idle memory measured by a CI job and published in the docs (numbers
  only from measurements).

### Community (DX-08)
- CONTRIBUTING.md, issue/PR templates, a curated list of good-first-issue candidates (in the repo;
  creating GitHub issues/labels and enabling Discussions are owner actions), public roadmap page in the
  docs derived from ROADMAP (no internal details), release-notes template / CHANGELOG for 1.1.0.

### Release
- Version bump to 1.1.0 and UPGRADING notes at the end; tag/release only with explicit owner go-ahead.

### Claude's Discretion
- Plan decomposition and waves (foundations first: mailbox transport, seed/apply reuse, admin client;
  then `anvilid dev`; then Action/recipes; then examples and docs).
- Exact config key and env names (consistent with existing naming), JSON shape of the mailbox API.
- Which framework libraries the examples use (mainstream, maintained, pinned).
</decisions>

<deferred>
## Deferred Ideas
- Publishing Testcontainers modules as packages (owner accounts).
- Simulated social providers in dev mode.
- Terraform provider and admin MCP server (owner deferral 2026-11-28).
- Small UX items from docs/UPGRADING.md (resend verification, U-L9, C-L4, C-L6, C-L7) — 1.2.
</deferred>

---
*Phase: 09-release-1-1-developer-experience*

## Decisions after research (orchestrator defaults, 2026-12-10 — owner may override)
1. **Seed layout:** a seed directory holds tenant YAML files (applied first) and user files named
   `<tenant-slug>.ndjson` (imported after). A single file path is also accepted.
2. **Plaintext passwords:** new `plaintext` scheme in the import format, hashed on import; idempotent by
   verifying the plaintext against the stored hash first; refused outside dev mode with reason
   `plaintext_not_allowed`. Same rule for the admin API import (service-container recipes seed via API).
3. **Dev gates use `PublicUrl::is_dev_mode()`** (strict loopback http), never `AppConfig::dev_mode()`.
4. **Seeded confidential clients must carry a secret** (env reference in the seed); no generated secret is
   ever logged.
5. **GitLab:** primary recipe runs the release binary inside the job; the service form is documented with
   its networking limits. **Compose:** app shares AnvilID's network namespace (`network_mode`).
6. **Mailbox codes:** carry the outbox payload's `code`/`link` on the outgoing mail plus URL extraction
   from the text part; HTML page renders text parts only (CSP unchanged).
7. **Example secrets** are generated per CI run and passed to AnvilID and the app via env references.
8. **Second tenant as upstream OIDC** is documented only if one CI test proves it works.
9. Multi-node Postgres: seeding runs under the existing `JobRepo` lease.
10. Express quickstart reuses `examples/node-rp` (renaming would break qual04 and e2e).
