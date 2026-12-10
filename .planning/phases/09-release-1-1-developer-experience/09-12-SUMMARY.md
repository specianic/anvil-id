---
phase: 09-release-1-1-developer-experience
plan: 12
subsystem: examples harness (sign-in harness, Playwright headless helper, examples workflow)
tags: [dx, examples, playwright, headless, ci]
requires:
  - "09-08 (examples/seed: example-* clients, alice@example.com)"
  - "09-10 (scripts/anvilid-ci-start.sh, anvilid:ci image, just example recipe)"
provides:
  - "scripts/example-signin.sh <name>: the harness every examples/<name> plugs into"
  - "tests/e2e/lib/headless-signin.ts: signInHeadless(page, {appLoginUrl, issuer, email, password})"
  - "tests/e2e/specs/examples.spec.ts + playwright.examples.config.ts"
  - ".github/workflows/examples.yml: image, example matrix (6), testcontainers-node, testcontainers-rust"
  - "examples/node-rp as the Express quickstart (example.env, run.sh, README section)"
affects: [09-13, 09-14, 09-15, 09-16, 09-17, 09-18, 09-19, 09-20]
tech-stack:
  added: []
  patterns:
    - "Example contract: example.env (sourced) + executable run.sh reading ANVILID_ISSUER/CLIENT_ID/CLIENT_SECRET"
    - "Harness starts AnvilID only through scripts/anvilid-ci-start.sh; app runs in its own process group"
    - "Headless helper uses page.context().request (shared cookie jar) and the public flow API only"
key-files:
  created:
    - scripts/example-signin.sh
    - tests/e2e/lib/headless-signin.ts
    - tests/e2e/specs/examples.spec.ts
    - tests/e2e/playwright.examples.config.ts
    - .github/workflows/examples.yml
    - examples/node-rp/example.env
    - examples/node-rp/run.sh
  modified:
    - examples/node-rp/README.md
    - tests/e2e/tsconfig.json
key-decisions:
  - "examples.spec.ts is skipped (test.skip) when EXAMPLE_URL is unset, so the main e2e config that matches all specs is unaffected; playwright.examples.config.ts throws without EXAMPLE_URL"
  - "The harness drops GITHUB_OUTPUT when calling the start script so issuer/container-id come back on stdout under Actions too"
  - "ANVILID_ISSUER/CLIENT_* are exported only after the container started (the start script forwards every ANVILID_* name)"
  - "Harness sets ANVILID_BREACH_CHECK=off (overridable) besides the 1200/min auth rate limit: CI must not depend on HIBP for the public test password"
  - "ANVILID_CI_PORT is honoured (issuer follows), so the harness also runs when 8080 is taken locally; CI keeps 8080"
  - "Headless helper walks the app's redirects with maxRedirects: 0 to read request= from /ui/login, never rendering the login page"
metrics:
  duration: 30min
  completed: 2026-12-10
---

# Phase 9 Plan 12: Example harness, headless helper and examples workflow Summary

`scripts/example-signin.sh <name>` starts a seeded AnvilID, starts the example app, and signs in
through AnvilID's login page and through a reusable Playwright headless helper. node-rp passes it
as the Express quickstart, and `examples.yml` runs it for all six framework examples plus both
Testcontainers recipes.

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | Shared Playwright spec, headless helper and config | dbc27fc |
| 2 | example-signin.sh harness and node-rp as the Express quickstart | af68b03 |
| 3 | examples.yml workflow | 7613e93 |

## Example contract (for 09-13..09-18)

Each `examples/<name>/` provides:

- `example.env`, sourced by bash:

  | Var | Required | Default | Meaning |
  |---|---|---|---|
  | `APP_URL` | yes | | base URL, port from the seed's redirect URI (e.g. `http://localhost:8081`) |
  | `CLIENT_ID` | yes | | `example-nextjs`, `example-spring`, `example-fastapi`, `example-go` or `example-rust` |
  | `APP_LOGIN_PATH` | no | `/login` | GET path that redirects to AnvilID (Next.js/Auth.js: a GET page that triggers signIn, e.g. a server route) |
  | `APP_READY_PATH` | no | `/` | GET path answering 2xx once the app is up |
  | `APP_SIGNED_IN_TEXT` | no | the user's email | text visible on the page the app lands on after the callback |

- `run.sh` (executable): installs/builds with pinned dependencies and `exec`s the app in the
  foreground. It reads `ANVILID_ISSUER`, `ANVILID_CLIENT_ID` and `ANVILID_CLIENT_SECRET`, and maps
  them to framework names itself. Its working directory is the example directory.
- `.gitignore` for node_modules, target, .venv and build output (node-rp relies on the root
  `.gitignore`).

The app must land on a page that shows the signed-in text after the callback. Both tests check
that the final URL starts with `APP_URL` and that the body contains the text.

## Harness behaviour (scripts/example-signin.sh)

- Validates the name and the files. Reads `alice@example.com` and its password from
  `examples/seed/default.ndjson` and exports them as `EXAMPLE_USER_EMAIL` and
  `EXAMPLE_USER_PASSWORD`.
- `EXAMPLE_CLIENT_SECRET` is generated with `openssl rand -hex 32` unless already set, and masked
  under Actions.
- Unless `ANVILID_ISSUER` is already set, it runs `scripts/anvilid-ci-start.sh` with:
  - `ANVILID_CI_IMAGE=${ANVILID_IMAGE:-anvilid:ci}`
  - `ANVILID_CI_SEED=examples/seed`
  - `ANVILID_CI_PASS_ENV=EXAMPLE_CLIENT_SECRET`
  - `ANVILID_RATE_LIMIT_AUTH_PER_MINUTE=1200`
  - `ANVILID_BREACH_CHECK=off`
  - `ANVILID_CI_PORT` passes through.
- Before starting the app, it refuses to run if something already answers on `APP_URL`.
- `run.sh` starts in its own process group (`set -m`), with its output in
  `e2e-results/examples/<name>-app.log` (`EXAMPLE_LOG_DIR`). The wait is `EXAMPLE_READY_TIMEOUT`,
  default 900 s, and fails early if `run.sh` exits.
- Runs `npm ci` in tests/e2e if needed, then `npx playwright test --config playwright.examples.config.ts`
  (CI report in `tests/e2e/playwright-report`).
- An EXIT trap sends TERM, then KILL, to the app's process group. On failure it prints the tails of
  the app and container logs. It removes the container it started.

## Headless helper

`signInHeadless(page, { appLoginUrl, issuer, email, password, maxRedirects? })`:

1. Follows the app's redirects through `page.context().request` until it reaches `…/ui/login?request=`.
2. `POST {issuer}/api/flows/v1/login {"request"}`.
3. `POST …/login/{flow_id}` with `X-CSRF-Token`, sending `{"method":"password","values":{…}}`.
4. `page.goto(result.continue_to)`.

Errors include the status and the problem `code` or form message keys. URLs in errors lose their
query string, and the password never appears. If AnvilID already has a session, the helper follows
the app's redirect chain and goes to the final app page. The JSDoc has a copy-paste example.

## Verification

- `cd tests/e2e && npm run typecheck`: clean. `playwright.examples.config.ts` was added to the
  tsconfig include list.
- `ANVILID_CI_PORT=18080 scripts/example-signin.sh node-rp`: both tests passed (2 passed, 1.5 s).
  Port 8080 is held locally by another process. Afterwards no container or `node server.js` was
  left behind.
- The failure path (`ANVILID_ISSUER=http://localhost:1`) exits 1, prints the app log and leaves no
  process behind.
- Under the main config, `examples.spec.ts` is skipped (2 skipped).
- The plan's python assertion and actionlint (rhysd/actionlint container) pass on examples.yml.
- `server.js`, `package.json` and `package-lock.json` of node-rp are unchanged. `scripts/qual04.sh sqlite`
  passes (both qual04 tests). The plan's `tests/e2e/run.sh sqlite specs/qual04.spec.ts` cannot
  run qual04 on its own: the spec needs `QUAL04_CLIENT_FILE`, which only `scripts/qual04.sh` sets.

## Deviations from Plan

1. **[Rule 3 - Blocking] tests/e2e/tsconfig.json includes playwright.examples.config.ts.** Without
   it, typecheck would not cover the new config.
2. **[Rule 2] `examples.spec.ts` is skipped without `EXAMPLE_URL`.** The main
   `playwright.config.ts` matches every spec, and without the skip e2e.yml would fail on it.
3. **[Rule 2] The harness also sets `ANVILID_BREACH_CHECK=off`, as dx.yml does.** The seeded
   password would otherwise be checked against HIBP over the network.
4. setup-java v6.3.0 and setup-go v7.1.0 are pinned by full SHA, resolved with `gh api`, since
   the repo had no earlier pin. setup-node reuses the repo's v6.5.0 pin.

## Self-Check: PASSED
