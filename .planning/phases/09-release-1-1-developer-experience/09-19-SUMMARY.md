---
phase: 09-release-1-1-developer-experience
plan: 19
subsystem: docs (developer guide, CI recipes, quickstarts, operator reference)
tags: [dx, docs, quickstarts, ci, mdbook]
requires:
  - "09-01..09-09 (keys, seed, admin client, dev mailbox, anvilid dev printed block)"
  - "09-10 (Action inputs/outputs, recipes), 09-12 (harness, headless helper), 09-13 (Testcontainers, upstream tenant)"
  - "09-14..09-18 (framework examples)"
provides:
  - "docs/guides/testing-your-app.md: Test your app against AnvilID"
  - "docs/guides/ci.md: CI recipes"
  - "docs/quickstarts/: index + six framework pages"
  - "OPERATIONS.md sections for the 1.1 keys, seeding, admin client, dev mailbox, anvilid dev"
  - "README 'Develop and test against AnvilID' section"
affects: [09-20]
tech-stack:
  added: []
  patterns:
    - "Quickstart pages share one structure (versions, 4 steps, key snippet, what CI verifies, absolute GitHub links)"
    - "Directory links (quickstarts/) for README.md pages, since mdBook renders README.md as index.html without rewriting links"
key-files:
  created:
    - docs/guides/testing-your-app.md
    - docs/guides/ci.md
    - docs/quickstarts/README.md
    - docs/quickstarts/express.md
    - docs/quickstarts/nextjs-authjs.md
    - docs/quickstarts/spring-boot.md
    - docs/quickstarts/fastapi.md
    - docs/quickstarts/go.md
    - docs/quickstarts/rust.md
  modified:
    - docs/OPERATIONS.md
    - docs/introduction.md
    - docs/SUMMARY.md
    - README.md
    - examples/fastapi/README.md
    - examples/nextjs-authjs/README.md
    - examples/spring-boot/README.md
key-decisions:
  - "Upstream-tenant section included (09-13 kept the spec), with fetch_userinfo: true called out as required"
  - "UserInfo-not-ID-token behaviour is the first troubleshooting entry and is linked from the quickstart index"
  - "Container usage of anvilid dev documented as `dev --listen 0.0.0.0:8080` with -p 127.0.0.1:8080:8080 (verified locally against anvilid:ci)"
  - "Example READMEs' user-facing container commands use ghcr.io/specianic/anvil-id:1.1.0; CI-harness descriptions keep anvilid:ci"
metrics:
  duration: 10min
  completed: 2026-12-10
---

# Phase 9 Plan 19: Developer documentation for 1.1 Summary

The 1.1 developer documentation. It adds the "Test your app against AnvilID" guide (local dev, seeding, browser and headless sign-in, mailbox polling, admin API, Testcontainers, upstream tenant, troubleshooting) and a CI recipes page (Action inputs/outputs and cleanup, service container, compose, GitLab, networking matrix, CI settings). It also adds six framework quickstart pages with an index, operator reference sections for every new key and `anvilid dev`, and a README entry point. The docs site builds and passes its check.

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | Operator reference and README entry point | 78b2ca3 |
| 2 | Testing guide and CI recipes page | c281c87 |
| 3 | Quickstart pages, SUMMARY entries and site check | 83f8608 |
| - | fix: example READMEs use the published 1.1.0 image | b8b3918 |

## What was documented

- **OPERATIONS.md:**
  - A key table for `seed`, `dev_mailbox`, `admin_client_id`, `admin_client_secret` (secret, no flag) and `admin_client_secret_file`, with the refusal rules.
  - "Seeding on start": layout, order, no-prune and no-update idempotency, failure policy, the `seed` lease (10 min, 120 s wait then error), the plaintext rule and nonroot containers.
  - "Automation admin client": shape, validation, lifecycle table with audit events, rotation (tokens stay valid until they expire), takeover of a setup `mgmt-*` client, removal, and that the setup link is unchanged.
  - "Development mailbox": development URLs only, replaces SMTP, 500 messages in memory, tenant-scoped, asynchronous, routes table, LAN warning.
  - "anvilid dev": printed block, flags, rules, `dev-credentials.json` (0600) reuse with `--data`, default-tenant re-apply, container usage.
- **Guide:** includes the troubleshooting points the orchestrator collected:
  - UserInfo vs ID token (OIDC Core 5.4), with Auth.js `idToken: false` and the Rust fallback
  - localhost vs 127.0.0.1 issuer
  - rate limit: why tests raise it and why production should not
  - breach check off
  - seed errors
  - mailbox 404
- **CI page:** says the service-container admin secret is passed unmasked between jobs and why (loopback only, lives as long as the job). A repository secret is the alternative.
- **Quickstarts:** Express = examples/node-rp. The pages note that Express and Next.js both use port 3000. Every page links its example with absolute GitHub URLs and describes what `scripts/example-signin.sh` verifies.
- Performance numbers are not restated anywhere.

## Verification

- Task 1, 2 and 3 automated verifies pass.
- mdBook 0.5.4 built the site from a copy without docs/research, and `scripts/check-docs-site.sh` is green.
- Anchors are checked by hand in the built HTML (the check script ignores anchors), and all of them resolve:
  - OPERATIONS sections
  - HEADLESS browser/native sections
  - guide and CI sections
- `anvilid dev` in a container, `docker run -p 127.0.0.1:18090:18090 anvilid:ci dev --port 18090 --listen 0.0.0.0:18090`, became ready and printed the documented block, including the all-interfaces note.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] Links to quickstarts/README.md broke in the built site**
- **Found during:** Task 3 (site check)
- **Issue:** mdBook renders `README.md` as `index.html` but does not rewrite links to `README.md`.
- **Fix:** Pages link the directory (`quickstarts/`, `../quickstarts/`), which resolves on the site and on GitHub. SUMMARY.md keeps `quickstarts/README.md`.
- **Commit:** 83f8608

**2. [Orchestrator fact 7] Example READMEs used the local `anvilid:ci` or `:latest` tag in user-facing commands**
- **Fix:** fastapi and spring-boot container commands now use `ghcr.io/specianic/anvil-id:1.1.0`, and the nextjs-authjs prerequisites name AnvilID 1.1 and the published image. "How CI tests it" paragraphs still mention `anvilid:ci`, since that is what the harness uses.
- **Files modified:** examples/fastapi/README.md, examples/nextjs-authjs/README.md, examples/spring-boot/README.md
- **Commit:** b8b3918

DX requirements not ticked (09-20 does that).

## Self-Check: PASSED
