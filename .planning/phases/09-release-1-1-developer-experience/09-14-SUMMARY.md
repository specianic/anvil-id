---
phase: 09-release-1-1-developer-experience
plan: 14
subsystem: examples (Next.js + Auth.js quickstart)
tags: [dx, examples, nextjs, authjs, oidc, pkce]
requires:
  - "09-12 (scripts/example-signin.sh harness, example contract)"
  - "09-08 (examples/seed: example-nextjs client, alice@example.com)"
provides:
  - "examples/nextjs-authjs: Next.js 16 + Auth.js v5 (beta) quickstart that CI signs into"
affects: [09-19, 09-20]
tech-stack:
  added:
    - "next 16.5.1, next-auth 5.0.0-beta.32 (@auth/core 0.41.3), react/react-dom 19.3.1 (example only)"
    - "dev: typescript 5.9.3, @types/node 22.20.8, @types/react 19.3.3"
  patterns:
    - "Auth.js generic OIDC provider with idToken: false so claims come from UserInfo"
    - "GET /login route handler calling signIn() server-side to satisfy the harness's GET login contract"
key-files:
  created:
    - examples/nextjs-authjs/package.json
    - examples/nextjs-authjs/package-lock.json
    - examples/nextjs-authjs/next.config.mjs
    - examples/nextjs-authjs/tsconfig.json
    - examples/nextjs-authjs/auth.ts
    - examples/nextjs-authjs/app/api/auth/[...nextauth]/route.ts
    - examples/nextjs-authjs/app/layout.tsx
    - examples/nextjs-authjs/app/page.tsx
    - examples/nextjs-authjs/app/login/route.ts
    - examples/nextjs-authjs/run.sh
    - examples/nextjs-authjs/example.env
    - examples/nextjs-authjs/.gitignore
    - examples/nextjs-authjs/README.md
  modified: []
key-decisions:
  - "idToken: false on the Auth.js provider: AnvilID's ID token has no email/profile claims when an access token is issued, so Auth.js must read UserInfo (it still validates the ID token and checks sub)"
  - "turbopack.root set to the example directory so a stray lockfile in a parent directory never changes the build root"
  - "Production mode in run.sh (npm ci, next build, next start -p 3000); AUTH_SECRET generated per run unless set; AUTH_URL=http://localhost:3000"
  - "tsconfig.json committed in the form next build normalises it to, so builds leave the tree clean"
metrics:
  duration: 20min
  completed: 2026-12-10
---

# Phase 9 Plan 14: Next.js + Auth.js example Summary

`examples/nextjs-authjs` is a minimal Next.js 16 App Router app that signs in with AnvilID
through Auth.js v5 (beta) as a generic OIDC provider (authorization code + PKCE S256), and
`scripts/example-signin.sh nextjs-authjs` passes in both modes (login page and headless helper).

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | Next.js + Auth.js app with pinned dependencies and harness files | d883869 |
| 2 | Quickstart README | c06d62a |

## Exact pins

| Package | Version |
|---|---|
| next | 16.5.1 |
| next-auth | 5.0.0-beta.32 (lock: @auth/core 0.41.3, oauth4webapi 3.8.9) |
| react, react-dom | 19.3.1 |
| typescript (dev) | 5.9.3 |
| @types/node (dev) | 22.20.8 |
| @types/react (dev) | 19.3.3 |

Lockfile generated with `node:22` (npm 10.9.9) in Docker. Node engine `>=20.9`.

## Framework caveats found

- **No email without UserInfo.** With the plain provider config from the research, the sign-in
  succeeded but the session had no email or name ("Signed in as " with nothing after it). Auth.js
  v5 takes the profile from the ID token claims for `type: "oidc"`, and AnvilID's ID token carries
  only identity claims when an access token is issued. `idToken: false` makes `@auth/core` call
  UserInfo through `oauth4webapi.processUserInfoResponse`, which checks that `sub` matches the ID token.
- **PKCE S256 and http** confirmed in the `@auth/core` 0.41.3 source: the default `checks` is
  `["pkce"]` (state is only added with `redirectProxyUrl`); `code_challenge_method=S256`;
  `allowInsecureRequests: true` for discovery, the token request and UserInfo. AnvilID's discovery
  advertises only `S256`.
- **Turbopack root warning.** Next.js 16 warned that it ignored a `package-lock.json` in a parent
  directory outside the git repo. `turbopack.root` in `next.config.mjs` removes the warning.
- Auth.js v5's `/api/auth/signin/<provider>` needs a POST with a CSRF token, so `GET /login` is
  a route handler that calls `signIn("anvilid", { redirectTo: "/" })`.

## Verification

- `ANVILID_CI_PORT=18081 scripts/example-signin.sh nextjs-authjs`: 2 passed (login page 341 ms,
  headless helper 217 ms) on the last run; no container or app process left behind.
- Task 2's automated grep check passes (no secrets matched).
- `node_modules`, `.next` and `next-env.d.ts` removed afterwards.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] Session had no email: added `idToken: false`**
- **Found during:** Task 1 (first harness run failed on `toContainText("alice@example.com")`)
- **Fix:** Auth.js reads the claims from UserInfo. The README explains why.
- **Files modified:** examples/nextjs-authjs/auth.ts
- **Commit:** d883869

**2. [Rule 3 - Blocking] `turbopack.root` in next.config.mjs**
- Without it, the build root depends on lockfiles in parent directories.
- **Commit:** d883869

## Harness notes (not fixed here, outside this plan's files)

- The first harness run's app log and Playwright trace artifacts under `e2e-results/examples/`
  went missing during the run (ENOENT on `.playwright-artifacts-*`). The likely cause is another
  example executor's harness run clearing the shared `e2e-results/examples` directory at the same
  time. Using `EXAMPLE_LOG_DIR` avoided it for the app log. This only matters when harness runs
  happen in parallel locally; the CI matrix uses separate runners.
- `examples/node-rp` also uses port 3000, so it cannot run locally at the same time as this
  example (the harness refuses because something already answers on `APP_URL`).

## Self-Check: PASSED
