---
phase: 09-release-1-1-developer-experience
plan: 04
subsystem: core/bootstrap
tags: [dx, admin-api, bootstrap, automation-client, audit]
requires: []
provides:
  - "BootstrapService::ensure_automation_client(client_id, secret) -> AutomationOutcome"
  - "build_automation_client, AUTOMATION_CLIENT_NAME, AUTOMATION_AUDIT_REASON"
affects:
  - "09-07 (startup wiring + security map rows use the test names below)"
tech-stack:
  added: []
  patterns:
    - "create-or-reconcile with audit, modeled on ensure_console_client"
    - "admin API client shape shared by build_mgmt_client and the automation client (private admin_api_client)"
key-files:
  created: []
  modified:
    - crates/anvil-core/src/service/bootstrap.rs
key-decisions:
  - "Automation client name is set only on create and never reconciled (cosmetic; operator renames are kept)"
  - "Foreign shape = not (confidential + client_secret_basic + web + only client_credentials + no redirect/post-logout URIs + static + application kind); refused with CoreError::Conflict, never converted"
  - "When drift and a secret change happen together both are audited (client_updated, client_secret_rotated) and Rotated is returned"
  - "An existing automation-shaped client with the same id (including a setup mgmt-* client) is adopted and reconciled; only foreign shapes are refused"
metrics:
  duration: 25min
  completed: 2026-12-10
---

# Phase 9 Plan 04: Environment automation client reconcile Summary

`BootstrapService::ensure_automation_client` creates or reconciles a system-tenant admin API client
from an operator-supplied id and secret (DX-02). It stores only `SecretHash(secret_hash(secret))`,
compares hashes with `ct_eq`, rotates through `ClientRepo::set_secret_hash`, and audits every change
with `reason: environment`.

## What was built

- `AutomationOutcome { Created, Unchanged, Rotated, Reconciled }` (Debug/Eq, holds no secret).
- `ensure_automation_client(&self, client_id: &str, secret: &SecretString) -> Result<AutomationOutcome, CoreError>`:
  - Before any storage access it runs `validate_client_id`, refuses `anvil-console`
    (`Validation{field:"client_id"}`) and runs `validate_client_secret` (32-512 chars, no whitespace).
  - If the client is absent it is created and audited `client_created`. A concurrent create conflict
    re-reads the winner's row and reconciles it.
  - A foreign shape is refused with `Conflict` ("belongs to another system-tenant client ... choose a
    different automation client id") and the client is left unmodified.
  - Drift in updatable fields is reconciled and audited `client_updated` with the field names and the
    reason. The fields are scopes, require_pkce, jwks, token_format, consent_mode, id-token alg and
    can_introspect.
  - A secret mismatch rotates the hash and is audited `client_secret_rotated`.
- `build_mgmt_client` now goes through a private `admin_api_client(now, id, name, hash)`. Its output
  is unchanged and its existing test passes.
- `console_client_drift` now delegates the non-name comparison to a private `shape_drift`. Its
  behaviour and field order are unchanged and the existing drift tests pass.
- The test-only `RaceFake` gained an optional in-memory client store
  (`with_client_store`, `stored_client`, `put_client`, `materialize`). Existing race tests are
  unaffected.

## Tests (exact names, `crates/anvil-core/src/service/bootstrap.rs`, module `service::bootstrap::tests`)

Task 1:
- `automation_client_is_created`
- `automation_client_same_secret_is_unchanged`
- `automation_client_secret_rotates`
- `automation_client_shape_drift_is_reconciled`
- `automation_client_existing_identical_client_is_unchanged`

Task 2 (refusals; secret absent from `Display` and `Debug` of each error):
- `automation_client_refuses_console_id`
- `automation_client_refuses_short_secret` (31 chars, inner space, trailing tab, 513 chars)
- `automation_client_refuses_invalid_id` (empty, space, slash, URL, 129 chars; runs on a storage-less
  fake to show that validation answers first)
- `automation_client_refuses_foreign_client` (authorization_code grant, redirect URIs, public,
  private_key_jwt, post-logout URIs, agent; client unchanged, nothing audited)

Verification: `cargo test -p anvil-core --lib bootstrap` passes 20/20, and
`cargo clippy -p anvil-core --all-targets --locked -- -D warnings` is clean.

## Commits

- d449b86 test(09-04): add failing tests for the environment automation client reconcile
- 74e7853 feat(09-04): ensure_automation_client create, unchanged, rotate and reconcile
- 2b064a1 test(09-04): refusal tests for the automation client

## Deviations from Plan

1. **[Order] Task 2 validation was implemented in the Task 1 GREEN commit.** The refusals belong to
   the same function body as the reconcile (validation runs before storage access, and the foreign
   check runs before any write). The Task 2 tests were added in their own commit and passed on
   first run, so Task 2 had no separate RED step.
2. **[Rule 2] Foreign-shape check is wider than the plan's three examples.** It also refuses a
   different auth method, application type, post-logout redirect URIs, non-static registration and
   agent kind. `ClientUpdate` cannot change these fields, and refusing is the safe answer.
3. **Name is not reconciled** for the automation client (the console client still reconciles its
   name). This keeps operator renames and avoids renaming an adopted `mgmt-*` client.

Note for 09-07: an operator who sets the automation id to an existing setup `mgmt-*` client id
adopts that client and rotates its secret, because the shapes are identical. This is audited; the
docs should mention it.

## Self-Check: PASSED
