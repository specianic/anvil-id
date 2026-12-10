---
phase: 9
slug: release-1-1-developer-experience
status: draft
nyquist_compliant: false
wave_0_complete: false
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

Filled by the planner per plan (each task carries an `<automated>` verify command); see RESEARCH.md
Validation Architecture for the requirement → test mapping.

## Wave 0 Requirements

- [ ] `crates/anvilid/tests/dx.rs` — seed, admin client, mailbox gate, `anvilid dev` tests
- [ ] security-test map rows for each new control (`scripts/check-security-tests.sh`)

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| GitHub Discussions, Marketplace listing, good-first-issue labels | DX-08 / DX-05 | Repository settings are owner actions | Owner enables in GitHub settings |
| GitLab recipe on gitlab.com | DX-05 | No GitLab runner in this CI | Script equivalent runs in GitHub CI; owner may try on GitLab |

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 120s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
