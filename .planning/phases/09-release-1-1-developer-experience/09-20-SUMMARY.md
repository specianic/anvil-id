---
phase: 09-release-1-1-developer-experience
plan: 20
subsystem: release
tags: [release, gate, 1.1.0]
requirements-completed: [DX-01, DX-02, DX-03, DX-04, DX-05, DX-06, DX-07, DX-08]
key-files:
  modified: [crates/anvilid/Cargo.toml, Cargo.lock, CHANGELOG.md, docs/UPGRADING.md, docs/RELEASING.md, scripts/check-security-tests.sh]
completed: 2026-12-11
---

# Plan 09-20: 1.1.0 release gate

AnvilID 1.1.0 is released: tag `v1.1.0` on `88b45aa`, release workflow run 48673015405 succeeded,
GitHub release v1.1.0 (Latest, not prerelease, 8 assets), `ghcr.io/specianic/anvil-id:1.1.0` equals
`:latest` (sha256:d89aaca35b54…fd04) and reports `anvilid 1.1.0`.

## Task 1 (gate)
- fa10d07 rustdoc errors from Phase 9; regenerated console API types.
- 89b84cf version 1.1.0 everywhere it is pinned; lockfile updated for new RustSec advisories
  (lettre SMTP/header injection, serde_json, p521) and yanked crates.
- 5dee290 security map (1288 pairs), UPGRADING "1.0 to 1.1", CHANGELOG [1.1.0].
- 539c0ec VALIDATION signed off; ROADMAP/REQUIREMENTS updated.
- Local gate: see the checkpoint report (all suites green; Postgres/Redis connection-refused flakes
  on Docker Desktop passed on rerun).

## Task 2 (owner decision)
Owner answer, verbatim: "push-and-tag (Recommended)" (2026-12-10).

Pushed 79 commits; CI on 40941c8 found one CI-only problem, then two more on later commits. All fixed
before tagging:
- 1ccfc36 recipe checks read start-script outputs under GitHub Actions (dx run 48656881980).
- 684bcb8 console: OIDC connection slug field appended to a stale value (e2e postgres run
  48660156032), a real UI race; fixed like OrgForm/SamlConnectionForm.
- 88b45aa argon2 over-cap test: 200 ms timing backstop flaked on a loaded runner; counter is the
  proof, backstop now 2 s.

CI on 88b45aa: ci, e2e, conformance, saml-interop, dx, examples, load, deploy, release-build all
success (docs and fuzz succeeded on 40941c8; path filters skipped them later). Tagged after that.

## After the release
- 711674a docs: 1.1.0 under Released on the roadmap page, CI measure-dx numbers on the performance
  page, fuzz lockfile patched.
- dx workflow_dispatch run 48677435028 exercises the published-image service-container job.

## Owner actions (not done by Claude)
Enable GitHub Discussions; create the `good first issue` label and issues from CONTRIBUTING;
optional Marketplace listing; optional GitLab try-out.

## Follow-up approved by the owner
Optional per-client setting to also put `email`/`profile` claims in the ID token (off by default),
from the Auth.js and Rust example friction. Owner answer: "Yes, as 1.1.x follow-up (Recommended)".
