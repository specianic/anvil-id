---
phase: 09-release-1-1-developer-experience
plan: 18
subsystem: examples (Rust quickstart)
tags: [dx, examples, rust, openidconnect, axum, pkce]
requires:
  - "09-08 (examples/seed: client example-rust, alice@example.com)"
  - "09-12 (scripts/example-signin.sh harness contract, examples.yml rust matrix entry)"
provides:
  - "examples/rust: openidconnect 4.1.0 + axum 0.8.9 sign-in example (code + PKCE S256, state, nonce)"
  - "examples/rust/README.md quickstart"
affects: [09-19, 09-20]
tech-stack:
  added:
    - "openidconnect =4.1.0 (oauth2 5.0.0, reqwest 0.12.28) — example only, own Cargo.lock"
    - "axum =0.8.9 (default features off: http1, tokio, query), tokio 1.54.1, serde 1.0.230"
  patterns:
    - "Standalone example crate: empty [workspace], own Cargo.lock, CARGO_TARGET_DIR=examples/rust/target"
    - "In-memory sessions keyed by a random HttpOnly cookie (CsrfToken::new_random), no extra cookie crate"
key-files:
  created:
    - examples/rust/Cargo.toml
    - examples/rust/Cargo.lock
    - examples/rust/src/main.rs
    - examples/rust/run.sh
    - examples/rust/example.env
    - examples/rust/.gitignore
    - examples/rust/README.md
  modified: []
key-decisions:
  - "Email comes from the ID token if present, else UserInfo (sub checked by openidconnect): AnvilID puts email-scope claims only in UserInfo"
  - "APP_READY_PATH=/healthz; logout is local only (CoreProviderMetadata has no end_session_endpoint without extra metadata types)"
  - "run.sh honours an existing CARGO_TARGET_DIR (CI sets it to examples/rust/target), default ./target"
  - "No rust-toolchain.toml in the example: rustup walks up to the repo's 1.100.0 pin, which satisfies openidconnect's rust-version 1.88"
metrics:
  duration: 12min
  completed: 2026-12-10
---

# Phase 9 Plan 18: Rust (openidconnect + axum) example Summary

`examples/rust` is a single-file axum app that discovers AnvilID, runs the authorization code flow
with PKCE S256, `state` and `nonce` through openidconnect 4.1.0, verifies the ID token and shows
`Signed in as <email>`. `scripts/example-signin.sh rust` passes in both modes.

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | Rust app with pinned dependencies and harness files | cf3ef15 |
| 2 | Quickstart README | 6b46177 |

## Exact pins (Cargo.lock)

openidconnect 4.1.0, oauth2 5.0.0, reqwest 0.12.28 (rustls, pulls `ring`), axum 0.8.9,
tokio 1.54.1, serde 1.0.230. Cargo.toml pins openidconnect and axum with `=`; `run.sh` builds with
`--locked`. Toolchain: the repo's 1.100.0 (`rust-version = "1.88"` declared).

## Framework caveats found

- `IssuerUrl::new("http://localhost:<port>")` works with openidconnect 4.1.0 (confirmed; the
  research marked it MEDIUM).
- The reqwest client is built with `redirect::Policy::none()` as openidconnect's docs recommend.
- AnvilID's ID token does not carry `email` for scope `email`; the first run failed with "no email
  claim in the ID token". The app now falls back to UserInfo. Other examples that read the ID
  token only would hit the same thing.
- Token-endpoint auth is openidconnect's default (`client_secret_basic`), matching the seed client.

## Verification

- `ANVILID_CI_PORT=18085 scripts/example-signin.sh rust`: 2 passed (login page + headless helper).
  No app process or container left behind.
- `cargo fmt --check` and `cargo clippy --release` clean in the example.
- Task 2's grep check passes (README contents, no secret-looking literals).
- `cargo clean --manifest-path examples/rust/Cargo.toml` run afterwards (538.8 MiB freed).

## Harness issue (reported, not fixed: outside this plan's files)

- Playwright's `outputDir` in `playwright.examples.config.ts` is `e2e-results/examples`, the same
  directory as the harness's default `EXAMPLE_LOG_DIR`. Playwright empties `outputDir` when it
  starts, so `<name>-app.log` is deleted before the failure handler prints it ("tail: cannot open
  …rust-app.log"). Concurrent example runs on one machine also clear each other's results. Fix:
  give the app logs or the Playwright output their own directory.

## Deviations from Plan

1. **[Rule 1 - Bug] UserInfo fallback for the email claim.** The plan's design read the email from
   the ID token only, but AnvilID returns it from UserInfo. Fixed in Task 1 (cf3ef15).

## Self-Check: PASSED
