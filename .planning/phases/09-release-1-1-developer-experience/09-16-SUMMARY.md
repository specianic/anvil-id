---
phase: 09-release-1-1-developer-experience
plan: 16
subsystem: examples (FastAPI + Authlib quickstart)
tags: [dx, examples, fastapi, authlib, python, pkce]
requires:
  - "09-08 (examples/seed: example-fastapi, alice@example.com)"
  - "09-12 (scripts/example-signin.sh harness and example contract)"
provides:
  - "examples/fastapi: FastAPI + Authlib sign-in example passing scripts/example-signin.sh fastapi"
affects: [09-19, 09-20]
tech-stack:
  added: ["fastapi 0.162.5", "authlib 1.9.11", "uvicorn 0.54.0", "starlette 1.7.0", "httpx 0.29.0", "itsdangerous 2.2.0"]
  patterns:
    - "Python example: requirements.txt with the full transitive set pinned with ==, run.sh installs into a local .venv"
key-files:
  created:
    - examples/fastapi/app.py
    - examples/fastapi/requirements.txt
    - examples/fastapi/run.sh
    - examples/fastapi/example.env
    - examples/fastapi/.gitignore
    - examples/fastapi/README.md
  modified: []
key-decisions:
  - "FastAPI example pins the full transitive set with == (no hashes: cryptography/pydantic-core ship many platform wheels, so a hash list resolved on one machine is not portable)"
  - "FastAPI example reads the email from UserInfo after Authlib validates the ID token; /logout clears only the app session"
metrics:
  duration: 12min
  completed: 2026-12-10
---

# Phase 9 Plan 16: FastAPI example Summary

`examples/fastapi` is a one-file FastAPI app that uses Authlib's Starlette client to sign in
with AnvilID. It uses the authorization code flow with PKCE S256, and Authlib validates the ID
token. The app shows the user's email from UserInfo. `scripts/example-signin.sh fastapi` passes
in both modes.

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | FastAPI + Authlib app with pinned dependencies and harness files | 353bd98 |
| 2 | Quickstart README | fb740e9 |

## Exact pins (requirements.txt)

Direct: fastapi==0.162.5, authlib==1.9.11, httpx==0.29.0, itsdangerous==2.2.0,
uvicorn==0.54.0, starlette==1.7.0.

Transitive: annotated-doc==0.0.6, annotated-types==0.8.0, anyio==4.16.0,
certifi==2026.11.20, cffi==2.1.1 (not PyPy), click==8.5.1, cryptography==51.0.1,
exceptiongroup==1.3.2 (Python < 3.11), h11==0.16.0, httpcore==1.0.9, idna==3.21,
joserfc==1.7.7, opentelemetry-api==1.46.1, pycparser==3.11 (not PyPy), pydantic==2.14.4,
pydantic-core==2.50.5, typing-extensions==4.16.0, typing-inspection==0.4.5.

## Framework caveats found

- fastapi 0.162.5 depends on `opentelemetry-api`. Only the API package is installed, with no
  SDK or exporter, so nothing is recorded or sent. The README says so.
- authlib 1.9.11 now pulls in `joserfc`, which handles JOSE.
- `http://localhost` works with no env var, because Authlib's `is_secure_transport` accepts
  loopback.
- Authlib's default client auth is `client_secret_basic`, which matches the seed.
- The seeded client requires PKCE. The green CI sign-in therefore also shows that
  `code_challenge_method: S256` is sent.

## Verification

- `ANVILID_CI_PORT=18083 scripts/example-signin.sh fastapi`: 2 passed (login page and headless
  helper). It passed on the first run with Python 3.10.2.
- No uvicorn process or container was left behind afterwards. The container on 18085 belongs to
  another executor.
- The Task 2 grep checks pass: the harness command, the redirect URI, and no secret-like
  literals.
- `.venv` and `__pycache__` were deleted after verifying. Both are covered by the example's
  `.gitignore`.

## Deviations from Plan

None. The plan was executed as written. Extras within scope:

- `APP_BASE_URL` is an optional env var for the redirect base.
- `SESSION_SECRET` is an optional env var for the session key. When it is not set, a random
  key is generated per process.
- `run.sh` honours `PYTHON`.

## Harness issues

None found.

## Self-Check: PASSED
