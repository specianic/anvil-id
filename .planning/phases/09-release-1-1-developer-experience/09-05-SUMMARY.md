---
phase: 09-release-1-1-developer-experience
plan: 05
subsystem: community-docs
tags: [contributing, issue-templates, roadmap, changelog, mdbook]
requires: []
provides:
  - CONTRIBUTING.md with 10 curated good first issues
  - GitHub issue forms (bug, feature) and PR template
  - Public roadmap page in the docs site
  - CHANGELOG.md with an Unreleased section for 09-20
affects:
  - 09-20 (turns CHANGELOG Unreleased into 1.1.0)
tech-stack:
  added: []
  patterns: [Keep a Changelog, GitHub issue forms]
key-files:
  created:
    - CONTRIBUTING.md
    - CHANGELOG.md
    - .github/ISSUE_TEMPLATE/bug_report.yml
    - .github/ISSUE_TEMPLATE/feature_request.yml
    - .github/ISSUE_TEMPLATE/config.yml
    - .github/pull_request_template.md
    - docs/roadmap.md
  modified:
    - docs/SUMMARY.md
decisions:
  - CHANGELOG lists only tagged releases (0.1.0, 0.2.0, 1.0.0-rc.1..rc.4, 1.0.0); 0.3/0.4/beta.1 were never published and are folded into rc.1
  - The four deferred rc.4 Low items (U-L9, C-L4, C-L6, C-L7) are explicitly marked as not good first issues (each needs server-side contract work)
  - Good-first-issue framework examples exclude the six frameworks planned for the 1.1 quickstarts
metrics:
  duration: 25min
  completed: 2026-12-10
---

# Phase 9 Plan 05: Community groundwork Summary

Contributor guide with 10 curated good first issues, GitHub issue forms and PR template routing
security reports to SECURITY.md, a public roadmap page in the mdBook site, and a Keep a Changelog
CHANGELOG.md covering 0.1.0 to 1.0.0 with an empty Unreleased section.

## Tasks

| Task | Name | Commit | Files |
| --- | --- | --- | --- |
| 1 | CONTRIBUTING, issue forms, PR template | d1a5a72 | CONTRIBUTING.md, .github/ISSUE_TEMPLATE/*.yml, .github/pull_request_template.md |
| 2 | Public roadmap page and changelog | 2fe196d | docs/roadmap.md, docs/SUMMARY.md, CHANGELOG.md |

## What was built

- **CONTRIBUTING.md:** prerequisites (pinned toolchain, just, cargo-deny >= 0.22, Docker, Node >= 22.12),
  `just ci` (recipe list), `just e2e sqlite|postgres`, repository layout from ARCHITECTURE.md section 4,
  engineering rules (CLAUDE.md rules restated, negative test registered in
  `scripts/check-security-tests.sh`, storage only through ports, immutable released migrations, public-repo
  hygiene), conventional commits, docs-site build instructions, security reporting via SECURITY.md.
- **Good first issues (10):** new UI translation, German translation review, guided empty states on the
  webhook/attribute/role console lists (verified: they show only a text row while Users has a guided
  empty state), reverse proxy recipes (verified: docs have none), troubleshooting page, CLI reference page,
  shell completions, example app for a framework outside the 1.1 set, copyable config snippets, anchor
  checking in `scripts/check-docs-site.sh` (verified: anchors are currently ignored). Each has scope,
  files to start from and how to test.
- **Issue forms:** bug (version, install method, backend, steps, expected/actual, logs with redaction
  reminder), feature (problem, proposal, alternatives); `config.yml` disables blank issues and links
  SECURITY.md, Discussions and the docs site.
- **docs/roadmap.md:** released versions with dates from the git tags, Next 1.1 (from 09-CONTEXT), the
  certification track (explicitly "not certified today"), 2.0 themes from the PRD, how to influence.
  Listed under "# Project" in docs/SUMMARY.md.

## Verification

- Issue form YAML parses; CONTRIBUTING contains "Good first issues" and "check-security-tests".
- mdBook 0.5.4 (installed with `cargo install mdbook --version 0.5.4 --locked`) built the site from a
  copy of docs/ without research/; `scripts/check-docs-site.sh` passed; `roadmap.html` present.

## Owner actions (not executed)

1. Enable GitHub Discussions (the "Ask a question" link in `.github/ISSUE_TEMPLATE/config.yml` and
   the roadmap/CONTRIBUTING references work only after that).
2. Create the `good first issue` label (and confirm `bug` / `enhancement` labels exist, used by the
   issue forms) and open issues from the CONTRIBUTING "Good first issues" list.
3. Later (after the 1.1 GitHub Action exists): GitHub Marketplace listing.

## Deviations from Plan

None - plan executed exactly as written.

## Self-Check: PASSED
