---
phase: 09-release-1-1-developer-experience
plan: 13
subsystem: test helpers (Testcontainers recipes, upstream-tenant e2e check)
tags: [dx, testcontainers, node, rust, e2e, upstream-oidc]
requires:
  - "09-08 (ANVILID_SEED, examples/seed, dev mailbox)"
  - "09-07 (env admin client, dx.rs helpers free_port/secret/examples_seed)"
provides:
  - "examples/testcontainers/node: Node recipe test (testcontainers 12.2.2, node --test)"
  - "examples/testcontainers/README.md: Node/Rust (tested), Java/Go/Python (documented) recipes"
  - "dx.rs testcontainers_rust_recipe (#[ignore], ANVILID_IMAGE)"
  - "tests/e2e/specs/upstream-tenant.spec.ts: second tenant as upstream OIDC for tenant default (passes, kept)"
affects: [09-19 docs, 09-20, dx.yml testcontainers job]
tech-stack:
  added: ["testcontainers 12.2.2 (npm, example devDependency only)"]
  patterns:
    - "Pre-chosen free host port mapped fixed to 8080; issuer http://localhost:<port> set before start"
key-files:
  created:
    - examples/testcontainers/README.md
    - examples/testcontainers/node/package.json
    - examples/testcontainers/node/package-lock.json
    - examples/testcontainers/node/anvilid.test.mjs
    - examples/testcontainers/node/README.md
    - examples/testcontainers/node/.gitignore
    - tests/e2e/specs/upstream-tenant.spec.ts
  modified:
    - crates/anvilid/tests/dx.rs
key-decisions:
  - "Upstream-tenant verdict: DOCUMENTABLE. The spec passes with existing features (generic OIDC connection with fetch_userinfo: true, issuer http://localhost:<port>/t/<upstream>)"
  - "The upstream spec uses a random upstream slug and deletes the connection on default in afterEach, so other specs keep a plain default login page"
  - "Node recipe uses Wait.forHttp (confirmed present in testcontainers 12.2.2) and withCopyDirectoriesToContainer; Rust copies the seed files as bytes (default mode readable by nonroot)"
  - "Python pinned to testcontainers 4.15.0 (latest on PyPI at execution); Java uses a create-command port binding (FixedHostPortGenericContainer is deprecated in 2.0.5); Go v0.45.0 uses WithHostConfigModifier (WithExposedPorts does not take host:container there)"
metrics:
  duration: 15min
  completed: 2026-12-10
---

# Phase 9 Plan 13: Testcontainers recipes and upstream-tenant check Summary

There are now tested Testcontainers recipes for Node (testcontainers 12.2.2) and Rust (0.27.3 through the workspace re-export), and documented recipes for Java, Go and Python with pinned versions. An e2e spec answers the open question: a second AnvilID tenant **does** work as the upstream OIDC provider of tenant `default`.

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | Node Testcontainers recipe and recipes README | 1a0a0f6 |
| 2 | Rust Testcontainers recipe test in dx.rs | ad6bb9b |
| 3 | Upstream-tenant e2e spec (passes, kept) | d893e0a |

## Upstream-tenant verdict (for 09-19)

**Documentable.** `tests/e2e/run.sh sqlite specs/upstream-tenant.spec.ts` passed (1 passed, chromium). The working setup, all done through the admin API:

- **Upstream tenant `upstream-*`:** one verified user, plus one confidential `client_secret_basic` client with `skip_first_party`. Its only redirect URI is `http://localhost:<port>/ui/login/upstream/<slug>/callback`, which is tenant default's upstream callback.
- **Tenant `default`:** a generic OIDC connection (`type: oidc`) with `issuer: http://localhost:<port>/t/<upstream>`, the upstream client id and secret, scopes `openid profile email`, and **`fetch_userinfo: true`**. Without that flag, sign-in fails with `email_missing`, because AnvilID returns the email claims from UserInfo when it also issues an access token.
- **Result:** the sample RP on default shows the `#upstream-<slug>` button. The browser signs in on the upstream tenant's own login page and lands back at the RP signed in. One JIT user is created on default, with an email that is not verified, which is the default for an untrusted generic connection.
- `social.spec.ts` test (a) already covered the same mechanism with a fresh downstream tenant. The new spec proves it for tenant `default`, which is what the guide will show.

## Testcontainers notes (for 09-19 / dx.yml)

- **Node:**
  - Run it with `cd examples/testcontainers/node && npm ci && ANVILID_IMAGE=anvilid:ci npm test`. It passed with 3 tests: discovery issuer, admin token listing the seeded clients, and the dev mailbox.
  - It needs Node 22.22 or later. The lockfile was generated with the node:22 image's npm 10.9.9.
- **Rust:**
  - Run it with `ANVILID_IMAGE=anvilid:ci cargo test -p anvilid --test dx testcontainers -- --include-ignored`, which passed.
  - Default `cargo test -p anvilid --test dx`: 23 passed, 1 ignored.
  - The test uses the async `reqwest::Client`, because the blocking client cannot run inside a tokio test.
- **Docs:** the README quotes the dx.rs snippet in a standalone form (`testcontainers::` paths, image `ghcr.io/specianic/anvil-id:1.1.0`).
- **API checks:** the Java, Go and Python APIs were checked against the published artifacts (jar class signatures, Go module source, PyPI wheel). They are not CI-tested.

## Verification

- Node recipe passed against anvilid:ci.
- Rust ignored test passed with the image; dx default run is green.
- `cargo clippy -p anvilid --test dx -- -D warnings` is clean, and rustfmt is clean on dx.rs.
- `npx tsc --noEmit` in tests/e2e shows no errors for the new spec.
- The upstream-tenant e2e spec passed.
- No leftover containers (Ryuk removes itself). `anvil-dev-pg` was not touched. `examples/testcontainers/node/node_modules` was removed after the run (gitignored).

## Deviations from Plan

- **Downstream RP setup:** the spec uses the existing `startSampleRp` helper (examples/node-rp) on tenant default, and the upstream slug is randomized. A fixed slug `upstream` would collide on a re-run against the same instance. The connection on default is deleted in `afterEach`, because run.sh says specs keep connection buttons off the shared default tenant.
- **No `mode` on the Node directory copy:** the option would also apply to directories. The README documents the world-readable rule (`chmod -R o+rX`) instead.

## Self-Check: PASSED
