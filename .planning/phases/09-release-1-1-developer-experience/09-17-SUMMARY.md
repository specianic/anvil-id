---
phase: 09-release-1-1-developer-experience
plan: 17
subsystem: examples (Go quickstart)
tags: [dx, examples, go, go-oidc, oauth2, pkce]
requires:
  - "09-12 (example contract, scripts/example-signin.sh)"
  - "09-08 (examples/seed client example-go)"
provides:
  - "examples/go: Go (go-oidc + x/oauth2) quickstart that the examples harness signs into"
affects: [09-19, 09-20]
tech-stack:
  added:
    - "github.com/coreos/go-oidc/v3 v3.22.0"
    - "golang.org/x/oauth2 v0.36.0"
    - "github.com/go-jose/go-jose/v4 v4.1.8 (indirect, via go-oidc)"
  patterns:
    - "state/nonce/PKCE verifier in short-lived HttpOnly SameSite=Lax cookies; random-id in-memory session"
    - "run.sh builds to bin/ with -mod=readonly and execs (signals reach the app directly)"
key-files:
  created:
    - examples/go/go.mod
    - examples/go/go.sum
    - examples/go/main.go
    - examples/go/run.sh
    - examples/go/example.env
    - examples/go/.gitignore
    - examples/go/README.md
  modified: []
key-decisions:
  - "run.sh builds to examples/go/bin/ (gitignored) and execs the binary rather than `go run`, so the harness's TERM hits the app process itself"
  - "APP_READY_PATH=/healthz so readiness doesn't depend on the home page template"
  - "Logout is POST and goes on to end_session_endpoint with id_token_hint and post_logout_redirect_uri http://localhost:8082/ (the seed's registered value)"
metrics:
  duration: 10min
  completed: 2026-12-10
---

# Phase 9 Plan 17: Go example (go-oidc + x/oauth2) Summary

`examples/go` is a standard-library `net/http` app that uses go-oidc v3.22.0 and x/oauth2 v0.36.0
to sign a user in with authorization code + PKCE S256, nonce and state. `scripts/example-signin.sh go`
passes in both modes against the seeded `anvilid:ci`.

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | Go app with pinned dependencies and harness files | 87adc5d |
| 2 | Quickstart README | 37f1a73 |

## Exact pins

- `go.mod`: `go 1.25.0`, no `toolchain` line. `github.com/coreos/go-oidc/v3 v3.22.0`,
  `golang.org/x/oauth2 v0.36.0`, indirect `github.com/go-jose/go-jose/v4 v4.1.8`.
- Local Go is 1.23.10 (goenv). `GOTOOLCHAIN=auto`, which run.sh sets unless it is already set,
  downloaded go1.25.0 without any issue. CI's setup-go with `go-version-file` reads `go 1.25.0`.

## Verification

- `gofmt -l .` clean, `go vet ./...` clean.
- `ANVILID_CI_PORT=18084 scripts/example-signin.sh go`: 2 passed, through the login page and
  the headless helper. Afterwards no container on 18084 and no example process were left.
- Task 2's grep and secret-scan checks pass. `examples/go/bin` has been removed.

## Framework caveats found

- go-oidc enforces an exact issuer match in `NewProvider`. The error is "issuer URL provided to
  client ... did not match", confirmed in the v3.22.0 source. The README says this as a fact
  about `ANVILID_ISSUER`.
- go-oidc does not reject http issuers. The README only says that the http issuer is used here
  because it is a loopback development URL.
- `anvilid dev`'s default redirect URIs already include `http://localhost:8082/callback`, so
  `--redirect-uri` is optional. The README says so.

## Deviations from Plan

None. The plan was executed as written. The harness, the workflow and the root files were not
touched, and no harness issues came up.

## Self-Check: PASSED
