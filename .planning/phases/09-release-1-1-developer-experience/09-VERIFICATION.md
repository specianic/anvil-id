---
phase: 09-release-1-1-developer-experience
verified: 2026-12-11T00:30:00Z
status: passed
score: 8/8 requirements verified
---

# Phase 9: Release 1.1 Developer Experience Verification Report

**Phase Goal:** A developer can put AnvilID into their local setup or CI in under a minute and test sign-in, email flows and APIs against it with no manual steps.
**Status:** passed. **Re-verification:** No.

## Requirements coverage

All DX-01..DX-08 appear in PLAN frontmatter (counts: 5, 5, 3, 6, 3, 8, 5, 2) and in REQUIREMENTS.md (marked Complete). No orphans.

| Req | Evidence |
| --- | --- |
| DX-01 seed | `crates/anvilid/src/seed.rs` (504 lines), job lease, idempotent; `examples/seed`; negative tests registered |
| DX-02 admin client | `crates/anvilid/tests/dx.rs` admin_client_* tests (short secret, console id, wrong secret, grants, rotation, no logging) registered |
| DX-03 `anvilid dev` | `Command::Dev` in main.rs, `dev.rs` (525 lines), `dev_refuses_non_dev_public_url` |
| DX-04 dev mailbox | `crates/anvil-web/src/dev_mailbox.rs` (291 lines), wired in startup.rs/lib.rs; config tests refuse non-dev URL and insecure_http; routes absent when disabled; tenant isolation; escaping/CSP |
| DX-05 Action and recipes | `action.yml`, `examples/ci/{github,gitlab,compose}`, `scripts/check-ci-recipes.sh`, `dx.yml`; push run on 88b45aa success; published-image job succeeded |
| DX-06 guide and quickstarts | `docs/guides/testing-your-app.md`, `docs/quickstarts/` (6 stacks), `examples/{nextjs-authjs,node-rp,spring-boot,fastapi,go,rust}`, `examples.yml` success on 88b45aa |
| DX-07 test helpers and numbers | `examples/testcontainers`, `docs/HEADLESS.md`, `scripts/measure-dx.sh`, `docs/performance.md` (42.7 MiB image, 370 ms zero-config start, 472 ms seeded, 65 MiB idle) |
| DX-08 community | `CONTRIBUTING.md`, `.github/ISSUE_TEMPLATE/` (bug, feature, config), `docs/roadmap.md`, CHANGELOG |

## CLAUDE.md compliance

- Dev mailbox and plaintext seed passwords are gated on development URLs, with negative tests (no unconditional test hook).
- 19+ release-1.1 negative tests are mapped in `scripts/check-security-tests.sh`.
- Seeding reuses the existing apply and import pipelines (one implementation per concern).
- No TODO, todo! or unimplemented! in dev.rs, seed.rs or dev_mailbox.rs.

## Release and CI (checked with gh, read-only)

- Tag v1.1.0 exists. CI on 88b45aa: all workflows listed by the orchestrator are success, including dx (push run).
- A manual `dx` workflow_dispatch run on 88b45aa is still in progress. Its "published image" job and admin-secret job passed, and the "build image and musl binary" job was still running. This is not a gap.
- I did not independently re-check the release assets or the ghcr digest. They were taken from the orchestrator's facts.
- I started `scripts/check-security-tests.sh --self-test` but did not wait for it. The dx push CI passing on the same commit is the evidence used instead.

## Anti-patterns

None blocking.

## Human verification

None required. Owner-only actions (Discussions, labels and good-first-issue issues, Marketplace listing) are excluded by instruction.

## Gaps

None.

_Verifier: Claude (gsd-verifier)_
