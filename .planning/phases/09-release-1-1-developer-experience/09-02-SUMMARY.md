---
phase: 09-release-1-1-developer-experience
plan: 02
subsystem: user-import
tags: [import, passwords, dev-mode, cli, seeding, DX-01]
requires: []
provides:
  - "ImportPassword::Plaintext (scheme `plaintext`), RejectReason::PlaintextNotAllowed"
  - "UserImportService { hasher, plaintext_allowed }"
  - "anvilid users_import::import_reader / import_service / ImportOptions / Summary (for 09-08 seeding)"
  - "startup::password_hasher() single hasher construction site"
affects: [09-08 startup seeding, 09-07 startup.rs]
tech-stack:
  added: []
  patterns: ["verify-before-hash for idempotent plaintext import", "dev-only gate via PublicUrl::is_dev_mode()"]
key-files:
  created: []
  modified:
    - crates/anvil-core/src/policy/password_import.rs
    - crates/anvil-core/src/service/user_import.rs
    - crates/anvil-web/src/admin/user_import.rs
    - crates/anvil-web/tests/import_login.rs
    - crates/anvil-web/tests/security_import.rs
    - crates/anvilid/src/users_import.rs
    - crates/anvilid/src/startup.rs
    - crates/anvilid/tests/users_import_cli.rs
    - docs/openapi/admin-v1.json
    - docs/IMPORT-EXPORT.md
    - scripts/check-security-tests.sh
decisions:
  - "Plaintext password wrapped in a PlaintextPassword newtype (SecretString inside, manual Deserialize/PartialEq/Debug) instead of a bare SecretString field: secrecy has no serde feature enabled and ImportPassword derives PartialEq"
  - "Plaintext below PasswordPolicy::default() is rejected weak_parameters; plaintext_not_allowed is checked before the policy"
  - "Verify errors on the stored hash (e.g. legacy hash needing a profile) count as no match, except Overloaded which propagates"
  - "Dry run never hashes a plaintext password for a new user"
metrics:
  duration: 50min
  completed: 2026-12-10
---

# Phase 9 Plan 02: Dev-only plaintext import scheme Summary

The one user import pipeline gains a `plaintext` password scheme for test fixtures: hashed with the binary's one Argon2id hasher, idempotent by verifying against the stored hash before hashing, and refused with `plaintext_not_allowed` unless the public URL is a development URL (admin API and CLI share the gate). The CLI import loop became the reusable `import_reader` for startup seeding.

## What was built

- **Core** (`password_import.rs`): `ImportPassword::Plaintext { password: PlaintextPassword }`, `"plaintext"` in `IMPORT_SCHEMES` (9), `HashPolicyError::Plaintext` returned by `convert_import` (it cannot hash). `Debug` prints `plaintext(N chars)`.
- **Service** (`user_import.rs`): fields `hasher: Arc<dyn PasswordHasher>` and `plaintext_allowed: bool`; `RejectReason::PlaintextNotAllowed` (`plaintext_not_allowed`); `validate(..., plaintext_allowed)` gates and policy-checks; `plaintext_hash(hasher, pw, current)` keeps the stored PHC when it verifies, else hashes. Never in audit, report or errors.
- **Wiring**: admin API uses `self.hasher_arc()` and `self.config().public_url.is_dev_mode()`; CLI uses `startup::password_hasher()` and `cfg.public_url.is_dev_mode()`.
- **CLI refactor** (`crates/anvilid/src/users_import.rs`):
  ```rust
  pub(crate) async fn import_reader(
      service: &UserImportService,
      tenant_slug: &str,
      reader: impl BufRead,
      opts: ImportOptions<'_>,   // { dry_run, update, source: Option<&str> }
  ) -> anyhow::Result<Summary>    // { counts, batches, rejected: Vec<(line, RejectReason)>, conflicts: Vec<line> }
  pub(crate) fn import_service(cfg: &Config, storage: Arc<dyn Storage>) -> anyhow::Result<UserImportService>
  ```
  `run` opens the file and storage, calls these, prints the summary.
- **Docs**: IMPORT-EXPORT.md "Plaintext passwords (development only)" section and reason code row; OpenAPI reason description regenerated.

## Tests

- Core: `plaintext_rejected_outside_dev_mode`, `plaintext_below_password_policy_is_weak`, `plaintext_reimport_is_unchanged`, `plaintext_record_debug_is_redacted` (user_import.rs); `plaintext_debug_is_redacted` (password_import.rs).
- Web: `plaintext_import_signs_in`, `plaintext_import_refused_on_production_url` (import_login.rs); `admin_import_refuses_plaintext_outside_dev_url` (with dev-URL positive control), `admin_import_refuses_plaintext_with_insecure_http` (security_import.rs).
- CLI: `plaintext_refused_without_development_url` (users_import_cli.rs).
- Map: 5 rows added; `check-security-tests.sh` OK (1249 pairs); `check-release-graph.sh` OK; clippy clean for anvil-core, anvil-web, anvilid.

## Commits

- 0c0631c feat(09-02): dev-only plaintext import scheme with verify-before-hash
- a87ea74 feat(09-02): gate plaintext import on dev URLs across admin API and CLI

## Deviations from Plan

- **[Rule 3 - Blocking] PlaintextPassword newtype** instead of a bare `SecretString` field (no secrecy serde feature; `ImportPassword` derives `PartialEq`). Avoided editing the shared workspace Cargo.toml while other agents work in it.
- **Core service tests use a pure helper** (`plaintext_hash`) with a test-only `FakeHasher`, since user_import.rs had no storage fakes; the full created/unchanged/conflict/updated/sign-in path is proven end to end in `plaintext_import_signs_in` on the real backend and real hasher.
- **CLI test added** (`crates/anvilid/tests/users_import_cli.rs`, not in files_modified) since extending it was cheap, as the plan allowed.
- `cargo fmt -p anvil-core` was run once during Task 1 and may have reformatted `crates/anvil-core/src/service/bootstrap.rs`, which another agent was editing; that file was not staged by this plan.

## Self-Check: PASSED
