---
phase: 09-release-1-1-developer-experience
plan: 08
subsystem: anvilid binary (startup seeding, dev mailbox wiring, example seed)
tags: [dx, seed, dev-mailbox, startup, examples, security-map]
requires:
  - "09-01 (Config.seed/dev_mailbox, installation_mail, tenant_config::config_service/apply_document/read_document)"
  - "09-02 (users_import::import_reader, plaintext scheme)"
  - "09-03 (anvil_mail::DevMailbox)"
  - "09-06 (AppConfig.dev_mailbox, /dev/mailbox routes)"
  - "09-07 (admin client at startup, dx.rs helpers)"
provides:
  - "seed::{SeedItem, load(path), SeedContext, apply(ctx, items) -> SeedReport}"
  - "startup::run_seed(cfg, storage, kek, clock, outbound, hasher, items) (for anvilid dev, 09-09)"
  - "Started.dev_mailbox / JobsConfig.dev_mailbox: one DevMailbox as outbox transport + factory"
  - "examples/seed/ (default.yaml, default.ndjson, README.md)"
affects: [09-09, 09-10..09-16 framework examples, 09-13 GitHub Action, 09-19 docs, 09-20]
tech-stack:
  added: []
  patterns:
    - "Seed reuses the CLI functions (read_document, apply_document, import_reader); no second path"
    - "Startup work under a JobRepo lease (`seed`) with bounded wait"
key-files:
  created:
    - crates/anvilid/src/seed.rs
    - examples/seed/default.yaml
    - examples/seed/default.ndjson
    - examples/seed/README.md
  modified:
    - crates/anvilid/src/startup.rs
    - crates/anvilid/src/jobs.rs
    - crates/anvilid/src/main.rs
    - crates/anvilid/src/config.rs
    - crates/anvilid/src/users_import.rs
    - crates/anvilid/tests/dx.rs
    - scripts/check-security-tests.sh
key-decisions:
  - "Seed directories skip *.md and dotfiles (examples/seed carries a README); every other unknown entry, including subdirectories, stops startup naming it"
  - "The secret pre-check needs an inline secret (after {env}/{file} resolution) for confidential client_secret_basic/post clients; {configured: true} is refused too, since a seed must be self-contained"
  - "users_import::import_service now takes the hasher and clock, so seeding uses the server's one hasher"
  - "Seed lease `seed`: 10 min TTL, waits up to 120 s (250 ms retries) for another node, released after the run (also on failure)"
  - "With dev_mailbox on, the mailbox replaces both smtp_url and tenant SMTP delivery (warning logged when smtp_url is also set)"
  - "Example clients use consent_mode skip_first_party and scopes openid profile email offline_access; example-express adds /logged-out (node-rp's post-logout URI)"
metrics:
  duration: 35min
  completed: 2026-12-10
---

# Phase 9 Plan 08: Seed on start and dev mailbox wiring Summary

`ANVILID_SEED` turns a seed file or directory into a ready instance before the listener binds, using the CLI's own document and user-import code. The development mailbox is wired as the outbox worker's only transport, and `examples/seed/` is the shared seed for examples and CI.

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | Seed module (load + apply) reusing the CLI paths | 7b8e686 |
| 2 | Startup and jobs wiring, example seed | 7055194 |
| 3 | dx.rs seed and mailbox tests, security map rows | 5a480c0 |

## Seed API (for 09-09 `anvilid dev`)

```rust
// crates/anvilid/src/seed.rs
pub(crate) enum SeedItem {
    Config { origin: String, document: Box<TenantConfigDocument> },
    Users { origin: String, tenant: String, ndjson: Vec<u8> },
}
pub(crate) fn load(path: &Path) -> anyhow::Result<Vec<SeedItem>>;
pub(crate) struct SeedContext<'a> { config_service, importer, storage: &dyn Storage, clock: &dyn Clock, node_id: &str }
pub(crate) async fn apply(ctx: &SeedContext<'_>, items: Vec<SeedItem>) -> anyhow::Result<SeedReport>;

// crates/anvilid/src/startup.rs: builds the ConfigService and the import service, then applies and logs
pub(crate) async fn run_seed(cfg, &storage, &kek, &clock, &outbound, &hasher, items) -> anyhow::Result<()>;
```

- `load`: YAML (`*.yaml`, `*.yml`) comes first, then `<slug>.ndjson` / `<slug>.users.ndjson`, each sorted by name. A single file path also works.
- `apply`, in order:
  1. Checks secrets for every item.
  2. Takes the `seed` lease.
  3. Runs `apply_document(prune=false, dry_run=false)` and then `import_reader(update=false, source "seed")`.
  4. Fails if `generated` is non-empty, and fails with `line N: reason` on rejected records. Conflicts only warn.
  5. Releases the lease.
- Log line: `seed: N documents (M changes), K users (C created, U unchanged, X conflict)`.
- In `startup::start`, `AppConfig` and `outbound` are now built before bootstrap. The seed runs after the admin client and before `ensure_signing_keys`. Errors carry the context `seed failed`.
- `app_config.installation_smtp = cfg.installation_mail()`.
- With `dev_mailbox`: one `Arc<DevMailbox>` (capacity `DEFAULT_CAPACITY`, app clock) is set in `AppConfig.dev_mailbox` and `Started.dev_mailbox`, then in `JobsConfig.dev_mailbox`. The outbox worker gets `transport = Some(Arc::new(mb.clone()))` and `transports = Arc::new(mb)`. Startup logs a warning: `dev mailbox enabled at {public_url}/dev/mailbox`.
- `#[allow(dead_code)]` was removed from `Config.seed`.

## Example seed

- Tenant `default` has six confidential web clients, all using `client_secret_basic`, `secret: {env: EXAMPLE_CLIENT_SECRET}`, `authorization_code` + `refresh_token`, `require_pkce: true` and `skip_first_party`:

  | Client | Redirect URI |
  |--------|--------------|
  | `example-express` | `http://localhost:3000/callback` |
  | `example-nextjs` | `http://localhost:3000/api/auth/callback/anvilid` |
  | `example-spring` | `http://localhost:8081/login/oauth2/code/anvilid` |
  | `example-fastapi` | `http://localhost:8000/callback` |
  | `example-go` | `http://localhost:8082/callback` |
  | `example-rust` | `http://localhost:8083/callback` |

  Each client's post-logout URI is its app root; `example-express` also has `/logged-out`.
- User `alice@example.com` ("Alice Example") is verified, with the plaintext password `alice-example-password`. That is a public test value and is accepted only on development URLs.

## Tests

`crates/anvilid/tests/dx.rs` (18 tests total, all green):
- Seed tests:
  - `seed_examples_dir_applies`
  - `seed_is_idempotent`
  - `seed_failure_invalid_document`
  - `seed_failure_rejected_user`
  - `seed_failure_unknown_file`
  - `seed_rejects_confidential_client_without_secret`
  - `seed_plaintext_refused_outside_dev_url`
  - `seed_new_tenant_has_all_signing_keys`
- Dev mailbox tests:
  - `dev_mailbox_refused_outside_dev_url`
  - `dev_mailbox_captures_mail_end_to_end`: headless `email_code_request` with no Origin or browser signal, the flow cookie forwarded by hand, then polling `/dev/mailbox/api/messages/latest?to=`.

Unit tests in `seed.rs`:
- `load_orders_documents_before_users_each_sorted`
- `load_rejects_unknown_files_by_name`
- `load_names_the_file_of_an_invalid_document`
- `confidential_clients_need_a_provided_secret`
- `report_line_lists_counts`

Security map: 10 new `release 1.1` rows (1278 pairs). They cover the seed refusals and the mailbox controls (dx.rs, anvil-web `dev_mailbox.rs`, anvil-mail `mailbox.rs`).

## Verification

- `cargo test -p anvilid --locked`: every binary passes (bin 72, dx 18, zero_config, serve, jobs, tenant_config, users_import_cli, ...).
- `cargo clippy -p anvilid --all-targets --locked -- -D warnings` is clean, and `cargo fmt -p anvilid --check` is clean.
- `scripts/check-security-tests.sh` and its `--self-test` pass, and `scripts/check-release-graph.sh` passes.
- `cargo test --workspace --locked`: during the full parallel run, the anvil-storage-postgres `upgrade.rs` testcontainers tests failed. Run on its own, `cargo test -p anvil-storage-postgres --test upgrade` passes all 779. The rest of the workspace was run with `--exclude anvil-storage-postgres` (exit 0, 183 test binaries ok, 0 failures).

## Deviations from Plan

1. **[Rule 3 - Blocking] `*.md` and dotfiles are skipped in seed directories.** The plan requires `examples/seed/` to be a valid seed and also to contain `README.md`, while "any other file is an error". Documentation and dotfiles are therefore skipped; every other unknown file or directory still stops startup.
2. **[Rule 2] `import_service` takes the hasher and clock** (`users_import.rs`, not in files_modified). Without this, seeding would have built a second Argon2 pool, and the plan requires "the one hasher".
3. `SeedItem::Config.document` is boxed (`Box<TenantConfigDocument>`) to keep the enum small.
4. Task 1's commit only adds `mod seed;` to main.rs. Clippy is clean from Task 2 on, where the module is wired. rustfmt changes to `seed.rs` landed in the Task 3 commit.

## Deferred Issues

- In the full parallel workspace run, the testcontainers Postgres tests in `crates/anvil-storage-postgres/tests/upgrade.rs` fail locally because of container contention. They pass on their own (779/779). This plan touches no storage code.

## Self-Check: PASSED
