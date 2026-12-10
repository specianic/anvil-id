# Contributing to AnvilID

Thank you for helping. AnvilID is an identity provider, so the bar for correctness and security is
high, but the workflow is simple: one command checks everything CI checks.

- Questions and ideas: GitHub Discussions (once enabled) or a feature request issue.
- Bugs: open an issue with the bug report form.
- **Security problems: never in a public issue, discussion or pull request.** Follow
  [SECURITY.md](SECURITY.md) (GitHub private vulnerability reporting).

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE).

## Prerequisites

| Tool | Version | Used for |
| --- | --- | --- |
| Rust | pinned in [rust-toolchain.toml](rust-toolchain.toml) (rustup installs it on first use) | the workspace |
| [just](https://github.com/casey/just) | recent | the task runner (`justfile`) |
| cargo-deny | 0.22 or later | `just deny` (advisories, licences, bans) |
| Docker | any recent | Postgres and Redis tests (testcontainers), the e2e suite (Mailpit, Postgres) |
| Node.js | 22.12 or later | the admin console (`admin-ui/`), the e2e suite and the sample app |

You do not need a running database for the default tests: SQLite runs in-process and the Postgres
and Redis tests start throwaway containers and remove them afterwards.

## Build and test

```sh
just ci           # the full local gate: the same recipes CI runs
just test         # cargo test --workspace (both storage backends where Docker is available)
just e2e sqlite   # Playwright end-to-end suite against a release build (also: just e2e postgres)
```

`just ci` runs, in order: `fmt-check`, `lint` (clippy, warnings are errors), `doc`, `deny`, `deps`
(crate dependency rules), `migrations-check` (released migrations are immutable), `test`, `test-pg`,
`test-redis`, `release-graph`, `security-tests`, `fonts-check`, `console-check` and `fuzz-check`.
Run a single recipe while you iterate (`just lint`, `just test`), and the whole gate before you
open a pull request.

The e2e suite (`tests/e2e/run.sh`) builds the console and a release binary, starts Mailpit and runs
Playwright in two projects (with and without JavaScript). Install its dependencies once with
`npm ci` in `tests/e2e` and `examples/node-rp`, then `npx playwright install chromium` in
`tests/e2e`. You can pass spec files: `tests/e2e/run.sh sqlite specs/consent.spec.ts`.

If you change the management API, regenerate the OpenAPI documents with `just openapi-update` and
the console types with `npm run gen:api` in `admin-ui/`; CI fails when either drifts.

## Repository layout

```
crates/
  anvil-core/              Domain model, protocol state machines and the storage port traits
                           (anvil_core::ports). No I/O, no axum, no sqlx.
  anvil-jose/              JWK/JWS/JWT, key generation, signing-key lifecycle helpers.
  anvil-storage/           Shared storage contract test suite and backend-agnostic helpers.
  anvil-storage-sqlite/    SQLite implementation and its migrations.
  anvil-storage-postgres/  Postgres implementation and its migrations.
  anvil-cache/             Cache trait, in-memory and Redis implementations, the keyed rate limiter.
  anvil-web/               axum routers, extractors, middleware, templates, embedded assets.
  anvil-mail/              Email rendering, SMTP transport and the outbox worker.
  anvilid/                 The binary: configuration, CLI, wiring, background jobs.
admin-ui/                  React admin console (built with Vite, embedded in release binaries).
themes/default/            Default sign-in templates, CSS and translations (locales/{lang}/*.ftl).
examples/                  Sample applications (examples/node-rp is used by the e2e suite).
tests/                     Conformance harness, Playwright e2e, load, SAML interop.
docs/                      The documentation site (mdBook) and the design documents.
```

The design lives in [docs/PRD.md](docs/PRD.md) (what and why) and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (how). When code and these documents disagree, say so
in your issue or pull request rather than silently diverging.

The crate dependency rules (ARCHITECTURE.md section 4) are enforced by `scripts/check-deps.sh`:
`anvil-core` does no I/O, storage crates never depend on `anvil-web`, `anvil-web` never imports a
concrete storage crate, and only the `anvilid` binary knows the concrete storage and cache
implementations.

## Engineering rules

These rules apply to every change. Reviews check them, and several are enforced by CI.

- **No test hooks in production code.** No mock fallbacks, test-only switches, hardcoded users or
  tenants in production code paths. Test doubles live in test code only.
- **No stubs that return success.** An unimplemented feature returns an explicit error or does not
  exist.
- **One implementation per concern.** Do not add a second token endpoint, rate limiter, base64
  implementation or auth middleware; extend the existing one.
- **Every security control has a negative test.** A check such as redirect URI matching, PKCE,
  client authentication or single-use codes needs a test proving that it rejects bad input, and that
  test must be registered in the control map in `scripts/check-security-tests.sh` (`just
  security-tests` fails when a mapped test is missing or no longer a registered test).
- **Persistence only through the storage traits.** Handlers and services never touch the database
  directly. A new storage capability is a port method in `anvil_core::ports`, implemented by both
  backends and covered by the shared contract suite in `anvil-storage`.
- **Migrations are forward-only and released ones never change.** Add a new migration for each
  backend; `just migrations-check` rejects edits to released files.
- **The repository is public.** Never commit secrets, keys, internal hostnames or personal data,
  and keep unverified claims about other products out of the docs.

## Commits and pull requests

- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/):
  `feat(scope): ...`, `fix(scope): ...`, `docs: ...`, `test: ...`, `chore: ...`, `refactor: ...`,
  `ci: ...`. Look at `git log` for the style.
- Keep a pull request focused on one change. Add or update tests and documentation with the code.
- User-visible changes get a line in the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md).
- `just ci` must be green. Changes to the sign-in pages or the console should also pass the
  relevant e2e specs.

## Good first issues

These are small, self-contained tasks that are a good way to learn the code base. Comment on the
matching issue (or open one) before you start, so two people do not do the same work.

1. **Add a translation of the sign-in pages.** Pick a language that is not yet in
   `themes/default/locales/` (English and German ship today). Copy `locales/en/` to
   `locales/{lang}/` and translate every message, keeping the message ids, variables and plural
   selectors. A shipped locale must be complete.
   Start from: `themes/default/locales/en/`, `crates/anvil-web/src/i18n.rs`.
   Test: `cargo test -p anvil-web --test i18n_catalogs`, then open the sign-in page with
   `?ui_locales={lang}`.

2. **Review the German translation.** The German texts may be improved freely (the English
   sentences are the stable contract for tests). Fix wording, consistency of terms and formal
   address across files.
   Start from: `themes/default/locales/de/`.
   Test: `cargo test -p anvil-web --test i18n_catalogs`.

3. **Guided empty states on more console list pages.** The Users page shows an explanation and a
   create button when the tenant has no users. The webhook, attribute and role lists show only a
   short text line. Give them the same guided empty state.
   Start from: `admin-ui/src/routes/t/$tenant/users/index.tsx` (the pattern),
   `admin-ui/src/routes/t/$tenant/webhooks/index.tsx`, `.../attributes/index.tsx`,
   `.../roles/index.tsx`.
   Test: `just console-check`, then `tests/e2e/run.sh sqlite` with the matching console spec.

4. **Reverse proxy recipes.** The docs do not yet show AnvilID behind common reverse proxies.
   Write short, tested recipes for Caddy, nginx and Traefik, including `trusted_proxies` so rate
   limits see the real client address.
   Start from: `docs/OPERATIONS.md`, `deploy/compose/`.
   Test: run each recipe locally and sign in through it; build the docs site (see below).

5. **Troubleshooting page.** Collect the errors new integrators hit most (redirect URI mismatch,
   missing PKCE, wrong client authentication method, issuer mismatch behind a proxy) with the exact
   error response and the fix.
   Start from: `docs/guides/oidc-app.md`, `docs/SUMMARY.md`.
   Test: build the docs site and run `scripts/check-docs-site.sh` on it.

6. **CLI reference page.** Add a docs page that lists every `anvilid` subcommand and option, taken
   from `anvilid --help` and `anvilid <command> --help`, with one example each.
   Start from: `crates/anvilid/src/main.rs`, `docs/OPERATIONS.md`.
   Test: compare with the `--help` output; build the docs site.

7. **Shell completions for `anvilid`.** Add a `completions <shell>` subcommand that prints bash,
   zsh and fish completions generated from the existing clap definitions. It adds a dependency, so
   check it with `just deny` and `just deps`.
   Start from: `crates/anvilid/src/main.rs`, `crates/anvilid/Cargo.toml`.
   Test: a unit test that each shell's output is non-empty and names a known subcommand.

8. **Example application for another framework.** The 1.1 quickstarts cover Next.js, Express,
   Spring Boot, FastAPI, Go and Rust. Add a minimal sign-in example for another ecosystem (for
   example Django, Ruby on Rails, ASP.NET Core, Laravel or SvelteKit) using a maintained OpenID
   Connect client library, with authorization code and PKCE.
   Start from: `examples/node-rp/` (the pattern), `docs/guides/oidc-app.md`.
   Test: an automated sign-in test against a local AnvilID, like the existing examples.

9. **Docs: copyable configuration snippets.** Several docs pages describe configuration keys in
   prose. Add a minimal, copyable environment-variable example where a page explains a key but
   shows no example.
   Start from: `docs/OPERATIONS.md`, `docs/INSTALL.md`, `anvilid config show` output.
   Test: start `anvilid serve` with the snippet; build the docs site.

10. **Docs: link checker for anchors.** `scripts/check-docs-site.sh` checks links between pages.
    Extend it (or add a self-test case) so a link to a missing `#anchor` on an existing page fails.
    Start from: `scripts/check-docs-site.sh`.
    Test: break an anchor on purpose and confirm the check fails; restore it and confirm it passes.

The four Low items deferred from the 1.0 review (listed in
[docs/UPGRADING.md](docs/UPGRADING.md#deferred-to-after-rc4)) are **not** good first issues: each
needs new server-side contract work (a new email kind, a preview renderer, a log format change or
dual client secrets).

## Building the documentation site

The docs site is built with mdBook 0.5.4 (pinned in CI):

```sh
cargo install mdbook --version 0.5.4 --locked
mdbook build
scripts/check-docs-site.sh book
```

Every page must be listed in `docs/SUMMARY.md` (a missing entry fails the build). Links between
docs pages are relative; links to repository files outside `docs/` use absolute
`https://github.com/specianic/anvil-id/blob/main/...` URLs.

## Reporting security issues

Do not open public issues for vulnerabilities. Use GitHub private vulnerability reporting as
described in [SECURITY.md](SECURITY.md).
