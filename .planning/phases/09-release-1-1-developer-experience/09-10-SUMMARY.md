---
phase: 09-release-1-1-developer-experience
plan: 10
subsystem: CI integration (GitHub Action, CI recipes, dx workflow)
tags: [dx, github-action, ci, compose, gitlab, service-container]
requires:
  - "09-07 (env admin client ANVILID_ADMIN_CLIENT_ID/SECRET)"
  - "09-08 (ANVILID_SEED, dev mailbox wiring, examples/seed)"
provides:
  - "action.yml: composite Action `specianic/anvil-id@v1.1.0`"
  - "scripts/anvilid-ci-start.sh: the one container start + readiness wait (env contract below)"
  - "examples/ci/{compose,github,gitlab}: recipes; examples/ci/github/seed-via-api.sh (seed through the admin API)"
  - "scripts/check-ci-recipes.sh <compose|service|gitlab|all>; just dx-recipes / just example"
  - ".github/workflows/dx.yml: image built once, jobs action/compose/service-container/gitlab-recipe (+ service-container-published on schedule/dispatch)"
affects: [09-11, 09-12, 09-19, 09-20]
tech-stack:
  added: []
  patterns:
    - "Action and local checks share scripts/anvilid-ci-start.sh; no second docker run copy"
    - "Outputs as key=value lines to $GITHUB_OUTPUT, else stdout; logs on stderr"
    - "dx.yml pins actions by full SHA (same SHAs as release.yml)"
key-files:
  created:
    - action.yml
    - scripts/anvilid-ci-start.sh
    - scripts/check-ci-recipes.sh
    - examples/ci/README.md
    - examples/ci/compose/compose.yml
    - examples/ci/compose/check.sh
    - examples/ci/github/service-container.yml
    - examples/ci/github/seed-via-api.sh
    - examples/ci/gitlab/.gitlab-ci.yml
    - examples/ci/gitlab/anvilid-in-job.sh
    - .github/workflows/dx.yml
  modified:
    - justfile
key-decisions:
  - "Service-container admin secret comes from an earlier job's output (services start before steps; GitHub drops masked job outputs), unmasked but loopback-only and job-lived; a repository secret is documented as the alternative"
  - "seed-via-api.sh converts YAML to JSON with python3+PyYAML and resolves {env}/{file} locally (the admin API takes inline secrets only); refuses generated secrets and rejected user records"
  - "Compose listens and publishes on the same port (ANVILID_LISTEN=0.0.0.0:$ANVILID_PORT) so the issuer is identical inside the shared namespace and on the host"
  - "Start script disables the dev mailbox automatically for non-development public URLs (GitLab service form) instead of failing startup"
  - "dx.yml job `admin-secret` has the same name as the example so the literal services block is byte-identical; check-ci-recipes.sh service asserts the two blocks are equal"
metrics:
  duration: 25min
  completed: 2026-12-10
---

# Phase 9 Plan 10: GitHub Action and CI recipes Summary

A composite GitHub Action, docker compose / GitHub service-container / GitLab recipes and a `dx.yml`
workflow, all sharing one start script and all exercised against the freshly built `anvilid:ci`
image (DX-05).

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | Shared start script and the composite Action | 2c96c0b |
| 2 | Compose, service-container and GitLab recipes, check script, justfile | 2047675 |
| 3 | dx.yml workflow | 459050f |
| - | fix: remove a container left in Created state when docker run fails | c625ded |

## Start-script env contract (scripts/anvilid-ci-start.sh, for 09-11/09-12)

| Variable | Default | Meaning |
|---|---|---|
| `ANVILID_CI_IMAGE` | required | image |
| `ANVILID_CI_PORT` | 8080 | host port, published on `127.0.0.1` only |
| `ANVILID_CI_SEED` | empty | seed file/dir, mounted read-only (dir -> `/seed`, file -> `/seed/<name>`); fails with a `chmod -R o+rX` hint when not readable by nonroot |
| `ANVILID_CI_DEV_MAILBOX` | true | `ANVILID_DEV_MAILBOX=true` (auto-off for non-dev public URLs) |
| `ANVILID_CI_ADMIN_CLIENT_ID` | ci-admin | env admin client |
| `ANVILID_CI_ADMIN_CLIENT_SECRET` | `openssl rand -hex 32` | masked with `::add-mask::` under GitHub Actions |
| `ANVILID_CI_PASS_ENV` | empty | extra names forwarded (space/comma separated); must be set |
| `ANVILID_CI_ARGS` | empty (image CMD `serve`) | args after the image |
| `ANVILID_CI_TIMEOUT` | 60 | readiness wait (s) on `http://127.0.0.1:<port>/health/ready` |
| `ANVILID_CI_PUBLIC_URL` | `http://localhost:<port>` | issuer |
| `ANVILID_CI_NETWORK` / `_NETWORK_ALIAS` / `_NAME` | empty | docker network, alias, container name |

All other `ANVILID_*` variables are forwarded by name (never on the command line), except the keys
the script owns (`PUBLIC_URL`, `LISTEN`, `SEED`, `DEV_MAILBOX`, `DATA_DIR`, `ADMIN_CLIENT_*`).
Output lines: `issuer`, `discovery-url`, `admin-client-id`, `admin-client-secret`, `mailbox-url`
(empty without mailbox), `container-id`, to `$GITHUB_OUTPUT` or stdout. On early exit or
timeout, the script prints the container logs, removes the container and exits 1.

## Action (action.yml)

- Inputs: `image` (default `ghcr.io/specianic/anvil-id:1.1.0`; 09-20 checks the version), `seed`,
  `port` (8080), `dev-mailbox` (true), `admin-client-id` (ci-admin), `pass-env`, `args`.
- Outputs: the six above.
- One composite step runs `${{ github.action_path }}/scripts/anvilid-ci-start.sh` with
  `working-directory: ${{ github.workspace }}`.
- There is no post step. Self-hosted runners should run `docker rm -f` on the `container-id`
  output (documented).

## Recipes

- `examples/ci/compose`:
  - The `anvilid` service mounts the seed read-only and uses the exec-form healthcheck with a 1 s
    interval.
  - The `app` stand-in (curl, pinned by digest) uses `network_mode: service:anvilid` and becomes
    healthy only after it has fetched discovery and an admin token over localhost.
  - `check.sh` runs `up -d --wait`, checks issuer, mailbox, app log and the seeded clients, then
    runs `down -v`.
- `examples/ci/github/service-container.yml`:
  - Job `admin-secret`, then `integration` with `services.anvilid`: ports `127.0.0.1:8080:8080`,
    `--health-interval/--health-timeout/--health-retries` and no `--health-cmd`.
  - Steps: checkout, generate the masked `EXAMPLE_CLIENT_SECRET`, run `seed-via-api.sh
    examples/seed`.
- `examples/ci/gitlab/.gitlab-ci.yml`:
  - The `integration-tests` job downloads the pinned release tarball plus `.sha256`, runs
    `sha256sum -c`, then runs `anvilid-in-job.sh <tests>`.
  - The hidden `.anvilid-as-service` job shows the service form and lists its limits: alias issuer,
    insecure_http, no mailbox, no plaintext passwords, seeding through the API with the documents
    only, and job variables passed to services.
- `examples/ci/README.md` covers the networking rules (127.0.0.1, one issuer string, development
  URLs, shared namespace) and CI settings (breach check off, auth rate limit).

## Verification

Local runs (Docker Desktop on WSL):

- `just docker-image` rebuilt the musl binary and `anvilid:ci`: 44.2 MiB, smoke test passed.
- Task 1 verify: the start script with `examples/seed` brought up a seeded instance; discovery
  issuer is `http://localhost:18080` and the mailbox answers 200. The fail-fast path (seed secret
  missing) printed the logs and left no container.
- `ANVILID_IMAGE=anvilid:ci scripts/check-ci-recipes.sh all` passed, covering:
  - compose
  - service: seeds twice, the second run reports applied=false and the user unchanged; all six
    clients and alice are present
  - gitlab: in-job with the local musl binary, then the service form on a docker network with
    alias `anvilid`
- No leftover containers or networks remain afterwards.
- The dx.yml `action` job's assertion step was replayed locally against script outputs written to
  a fake `$GITHUB_OUTPUT`, and it passed.
- shellcheck (koalaman/shellcheck:stable) is clean on all five scripts. actionlint 1.7.12 is clean
  on dx.yml and the service-container example.

**CI only (not run locally):**
- `uses: ./` resolving the composite action itself.
- The real GitHub `services:` container (job `service-container-published`, schedule/dispatch,
  fails until `ghcr.io/specianic/anvil-id:1.1.0` exists).
- Artifact upload/download between jobs.
- The GitLab release download and checksum (needs the 1.1.0 release; only the YAML structure is
  checked locally).

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] Container left behind when docker run fails after create**
- **Found during:** Task 3 local replay (host port 8080 was taken)
- **Issue:** `docker run -d` failed with "ports are not available" after creating the container,
  which stayed in `Created` state.
- **Fix:** The start script passes `--cidfile` and removes that container on failure. Verified with
  a port-hogging container.
- **Files modified:** scripts/anvilid-ci-start.sh
- **Commit:** c625ded

### Other notes

- The start script gained `ANVILID_CI_PUBLIC_URL`, `ANVILID_CI_NETWORK`, `_NETWORK_ALIAS` and
  `_NAME`, so that the GitLab service-form check reuses it instead of a second `docker run`.
- check-ci-recipes.sh `service` also checks that dx.yml's literal services block equals the
  example's. To make the blocks identical, the dx.yml secret job is named `admin-secret`.
- The dx.yml image job calls `scripts/docker-image.sh` directly (the same entry point as
  `just docker-image`), so it needs no `just` install action. All actions are pinned by the SHAs
  already used in release.yml.
- The `just example` recipe calls `scripts/example-signin.sh`, which 09-12 creates. Until then it
  fails with "No such file".
- DX-05 is not ticked (09-20 does that).

## Self-Check: PASSED
