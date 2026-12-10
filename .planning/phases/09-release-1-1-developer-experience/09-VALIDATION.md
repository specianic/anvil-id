---
phase: 9
slug: release-1-1-developer-experience
status: approved
nyquist_compliant: true
wave_0_complete: true
created: 2026-12-10
---

# Phase 9 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution. Requirement → test map:
> 09-RESEARCH.md "Validation Architecture".

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | cargo test (one new anvilid test binary `crates/anvilid/tests/dx.rs` + crate unit tests); shell scripts for recipes; per-example sign-in tests (Playwright or language-native) in an examples CI workflow |
| **Config file** | Cargo workspace; tests/e2e/playwright.config.ts; examples/*/ |
| **Quick run command** | `cargo test -p <crate> --test <file>` / `cargo test -p anvilid --test dx` |
| **Full suite command** | `just ci` + `tests/e2e/run.sh sqlite` + examples workflow scripts |
| **Estimated runtime** | quick ~60 s; full ~45 min |

## Sampling Rate

- **After every task commit:** targeted cargo test + clippy for the crate; example tasks run their own sign-in test
- **After every plan wave:** `cargo test --workspace --locked`, `scripts/check-security-tests.sh`, release-graph check, affected example/recipe scripts
- **Before `/gsd:verify-work`:** `just ci`, e2e sqlite, all example and recipe scripts green
- **Max feedback latency:** 120 seconds for task-level checks

## Per-Task Verification Map

| Plan | Wave | Task | Requirement | Automated command |
|------|------|------|-------------|-------------------|
| 09-01 | 1 | Task 1 | DX-01, DX-02, DX-04 | `cargo test -p anvilid --bin anvilid config:: && cargo clippy -p anvilid --all-targets --locked -- -D warnings` |
| 09-01 | 1 | Task 2 | DX-01, DX-02, DX-04 | `cargo test -p anvilid --test tenant_config && cargo test -p anvilid --bin anvilid tenant_config:: && cargo clippy -p anvilid --all-target...` |
| 09-02 | 1 | Task 1 | DX-01 | `cargo test -p anvil-core --lib user_import && cargo test -p anvil-core --lib password_import && cargo clippy -p anvil-core --all-targets ...` |
| 09-02 | 1 | Task 2 | DX-01 | `cargo test -p anvil-web --test import_login plaintext && cargo test -p anvil-web --test security_import plaintext && cargo test -p anvil-...` |
| 09-03 | 1 | Task 1 | DX-04 | `cargo test -p anvil-mail --lib mailbox && cargo clippy -p anvil-mail --all-targets --locked -- -D warnings && scripts/check-release-graph.sh` |
| 09-03 | 1 | Task 2 | DX-04 | `cargo test -p anvil-mail && cargo clippy -p anvil-mail --all-targets --locked -- -D warnings` |
| 09-04 | 1 | Task 1 | DX-02 | `cargo test -p anvil-core --lib bootstrap::tests::automation_client && cargo clippy -p anvil-core --all-targets --locked -- -D warnings` |
| 09-04 | 1 | Task 2 | DX-02 | `cargo test -p anvil-core --lib bootstrap::tests::automation_client_refuses && cargo test -p anvil-core --lib bootstrap` |
| 09-05 | 1 | Task 1 | DX-08 | `python3 -c "import yaml,sys;[yaml.safe_load(open(f)) for f in sys.argv[1:]]" .github/ISSUE_TEMPLATE/bug_report.yml .github/ISSUE_TEMPLATE...` |
| 09-05 | 1 | Task 2 | DX-08 | `t=$(mktemp -d) && rsync -a --exclude research docs "$t/" && cp book.toml "$t/" && (cd "$t" && mdbook build) && scripts/check-docs-site.sh...` |
| 09-06 | 2 | Task 1 | DX-04 | `cargo test -p anvil-web --lib && cargo test -p anvil-web --test i18n_catalogs && cargo clippy -p anvil-web --all-targets --locked -- -D w...` |
| 09-06 | 2 | Task 2 | DX-04 | `cargo test -p anvil-web --test dev_mailbox` |
| 09-07 | 2 | Task 1 | DX-02 | `cargo build -p anvilid --locked && cargo clippy -p anvilid --all-targets --locked -- -D warnings` |
| 09-07 | 2 | Task 2 | DX-02 | `cargo test -p anvilid --test dx admin_client_ && scripts/check-security-tests.sh && scripts/check-security-tests.sh --self-test` |
| 09-08 | 3 | Task 1 | DX-01, DX-04 | `cargo test -p anvilid --bin anvilid seed:: && cargo clippy -p anvilid --all-targets --locked -- -D warnings` |
| 09-08 | 3 | Task 2 | DX-01, DX-04 | `cargo build -p anvilid --locked && cargo clippy -p anvilid --all-targets --locked -- -D warnings && cargo test -p anvilid --test zero_con...` |
| 09-08 | 3 | Task 3 | DX-01, DX-04 | `cargo test -p anvilid --test dx seed_ && cargo test -p anvilid --test dx dev_mailbox_ && scripts/check-security-tests.sh && scripts/check...` |
| 09-09 | 4 | Task 1 | DX-03 | `cargo build -p anvilid --locked && cargo clippy -p anvilid --all-targets --locked -- -D warnings && scripts/check-release-graph.sh && ./t...` |
| 09-09 | 4 | Task 2 | DX-03 | `cargo test -p anvilid --test dx dev_ && scripts/check-security-tests.sh` |
| 09-10 | 4 | Task 1 | DX-05 | `bash -n scripts/anvilid-ci-start.sh && (command -v shellcheck >/dev/null && shellcheck scripts/anvilid-ci-start.sh \|\| true) && python3 -c...` |
| 09-10 | 4 | Task 2 | DX-05 | `bash -n scripts/check-ci-recipes.sh examples/ci/compose/check.sh examples/ci/github/seed-via-api.sh examples/ci/gitlab/anvilid-in-job.sh ...` |
| 09-10 | 4 | Task 3 | DX-05 | `python3 -c "import yaml;d=yaml.safe_load(open('.github/workflows/dx.yml'));j=d['jobs'];assert {'image','action','compose','service-contai...` |
| 09-11 | 5 | Task 1 | DX-07 | `bash -n scripts/measure-dx.sh && scripts/measure-dx.sh anvilid:ci 5 1 \| python3 -c "import json,sys;d=json.load(sys.stdin);assert d['imag...` |
| 09-11 | 5 | Task 2 | DX-07 | `grep -q "measure-dx.sh" docs/performance.md && grep -q "performance.md" docs/SUMMARY.md && t=$(mktemp -d) && rsync -a --exclude research ...` |
| 09-12 | 5 | Task 1 | DX-06, DX-07 | `cd tests/e2e && npm run typecheck` |
| 09-12 | 5 | Task 2 | DX-06, DX-07 | `bash -n scripts/example-signin.sh && test -x examples/node-rp/run.sh && node --check examples/node-rp/server.js && scripts/example-signin...` |
| 09-12 | 5 | Task 3 | DX-06, DX-07 | `python3 -c "import yaml;d=yaml.safe_load(open('.github/workflows/examples.yml'));j=d['jobs'];assert {'image','example','testcontainers-no...` |
| 09-13 | 5 | Task 1 | DX-07 | `cd examples/testcontainers/node && npm ci && ANVILID_IMAGE=anvilid:ci npm test` |
| 09-13 | 5 | Task 2 | DX-07 | `cargo test -p anvilid --test dx && ANVILID_IMAGE=anvilid:ci cargo test -p anvilid --test dx testcontainers -- --include-ignored` |
| 09-13 | 5 | Task 3 | DX-07 | `test ! -f tests/e2e/specs/upstream-tenant.spec.ts \|\| tests/e2e/run.sh sqlite specs/upstream-tenant.spec.ts` |
| 09-14 | 6 | Task 1 | DX-06 | `scripts/example-signin.sh nextjs-authjs` |
| 09-14 | 6 | Task 2 | DX-06 | `grep -q "example-signin.sh nextjs-authjs" examples/nextjs-authjs/README.md && grep -q "http://localhost:3000/api/auth/callback/anvilid" e...` |
| 09-15 | 6 | Task 1 | DX-06 | `scripts/example-signin.sh spring-boot` |
| 09-15 | 6 | Task 2 | DX-06 | `grep -q "example-signin.sh spring-boot" examples/spring-boot/README.md && grep -q "http://localhost:8081/login/oauth2/code/anvilid" examp...` |
| 09-16 | 6 | Task 1 | DX-06 | `scripts/example-signin.sh fastapi` |
| 09-16 | 6 | Task 2 | DX-06 | `grep -q "example-signin.sh fastapi" examples/fastapi/README.md && grep -q "http://localhost:8000/callback" examples/fastapi/README.md && ...` |
| 09-17 | 6 | Task 1 | DX-06 | `scripts/example-signin.sh go` |
| 09-17 | 6 | Task 2 | DX-06 | `grep -q "example-signin.sh go" examples/go/README.md && grep -q "http://localhost:8082/callback" examples/go/README.md && ! grep -rniE "(...` |
| 09-18 | 6 | Task 1 | DX-06 | `scripts/example-signin.sh rust` |
| 09-18 | 6 | Task 2 | DX-06 | `grep -q "example-signin.sh rust" examples/rust/README.md && grep -q "http://localhost:8083/callback" examples/rust/README.md && ! grep -r...` |
| 09-19 | 7 | Task 1 | DX-06, DX-01, DX-02, DX-03, DX-04, DX-05, DX-07 | `for k in ANVILID_SEED ANVILID_DEV_MAILBOX ANVILID_ADMIN_CLIENT_ID ANVILID_ADMIN_CLIENT_SECRET ANVILID_ADMIN_CLIENT_SECRET_FILE "anvilid d...` |
| 09-19 | 7 | Task 2 | DX-06, DX-01, DX-02, DX-03, DX-04, DX-05, DX-07 | `grep -q "dev/mailbox/api/messages/latest" docs/guides/testing-your-app.md && grep -q "headless-signin" docs/guides/testing-your-app.md &&...` |
| 09-19 | 7 | Task 3 | DX-06, DX-01, DX-02, DX-03, DX-04, DX-05, DX-07 | `t=$(mktemp -d) && rsync -a --exclude research docs "$t/" && cp book.toml "$t/" && (cd "$t" && mdbook build) && scripts/check-docs-site.sh...` |
| 09-20 | 8 | Task 1 | DX-01, DX-02, DX-03, DX-04, DX-05, DX-06, DX-07, DX-08 | `scripts/check-security-tests.sh && scripts/check-security-tests.sh --self-test && scripts/check-release-graph.sh && grep -q '^version = "...` |
| 09-20 | 8 | Task 2 | DX-01, DX-02, DX-03, DX-04, DX-05, DX-06, DX-07, DX-08 | `checkpoint: owner decision recorded` |

Full commands are in each PLAN.md `<verify>` block; requirement → test mapping in RESEARCH.md Validation Architecture.

## Wave 0 Requirements

- [x] `crates/anvilid/tests/dx.rs` — created by 09-07 (admin client), extended by 09-08 (seed, mailbox), 09-09 (`anvilid dev`), 09-13 (Testcontainers)
- [x] `crates/anvil-web/tests/dev_mailbox.rs` — created by 09-06
- [x] security-test map rows for each new control (`scripts/check-security-tests.sh`): 09-02, 09-07, 09-08, 09-09 add rows; 09-20 completes

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| GitHub Discussions, Marketplace listing, good-first-issue labels | DX-08 / DX-05 | Repository settings are owner actions | Owner enables in GitHub settings |
| GitLab recipe on gitlab.com | DX-05 | No GitLab runner in this CI | Script equivalent runs in GitHub CI; owner may try on GitLab |

## Validation Sign-Off

- [x] All tasks have `<automated>` verify or Wave 0 dependencies
- [x] Sampling continuity: no 3 consecutive tasks without automated verify
- [x] Wave 0 covers all MISSING references
- [x] No watch-mode flags
- [x] Feedback latency < 120s
- [x] `nyquist_compliant: true` set in frontmatter

**Approval:** approved 2026-12-10 (09-20 gate, local). Push and the v1.1.0 tag await the owner.

## Gate Results (09-20, 2026-12-10, local: WSL2 + Docker Desktop)

| Gate | Result |
|------|--------|
| `scripts/check-security-tests.sh` / `--self-test` | OK, 1288 control/test pairs (9 rows added by 09-20) |
| `scripts/check-release-graph.sh` | OK |
| `just ci` fmt-check, lint, doc, deny, deps, migrations-check | green after fixes (rustdoc errors from phase 9; new RustSec advisories fixed by lockfile updates) |
| `cargo test --workspace --locked` (inside `just ci`) | `anvil-storage-postgres/tests/upgrade.rs` failed under container load (Postgres testcontainer connection refused, known local flake); alone 779/779; `--exclude anvil-storage-postgres --no-fail-fast` 183 binaries, 5489 passed, 0 failed; `-p anvil-storage-postgres` 1055 passed |
| `just test-pg` | first run: 4 headless_native tests connection refused (container); rerun `--no-fail-fast` 163 binaries, 2023 passed, 0 failed |
| `just test-redis` | first run: 1 Redis connection refused; rerun 36 passed |
| release-graph, security-tests, fonts-check, fuzz-check | green |
| `just console-check` | green after regenerating admin-ui/src/api/schema.d.ts |
| `just docker-image` | anvilid:ci 44.2 MiB, smoke test passed |
| `tests/e2e/run.sh sqlite` | 219 passed, 2 skipped (examples spec without EXAMPLE_URL) |
| `just qual04 sqlite` | passed, zero-config to login in 5 s |
| `scripts/check-ci-recipes.sh all` | compose, service, GitLab in-job and service form: all passed |
| `scripts/example-signin.sh` x6 | node-rp, nextjs-authjs, spring-boot, fastapi, go, rust: 2/2 each (with `ANVILID_CI_PORT=18090`; Docker Desktop refused to forward 8080 after qual04) |
| Testcontainers Node / Rust | 3/3 / 1 passed |
| `scripts/measure-dx.sh anvilid:ci 5 1` | valid JSON (startup 740/729 ms, idle RSS 64812 KiB) on retry; first try hit a Docker Desktop port-forward 500 |
| mdBook build + `scripts/check-docs-site.sh` | OK |

CI-only (first runs after push): dx.yml (Action via `uses: ./`, real services container, artifacts,
measure job), examples.yml (matrix on separate runners), the published-image job
`service-container-published` (fails until ghcr.io/specianic/anvil-id:1.1.0 exists), GitLab release
download in the recipe.
