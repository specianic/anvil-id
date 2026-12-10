---
phase: 09-release-1-1-developer-experience
plan: 01
subsystem: anvilid binary (configuration, tenant YAML)
tags: [config, dev-mailbox, seed, admin-client, tenant-config, refactor]
requires: []
provides:
  - "Config keys seed, dev_mailbox, admin_client_id, admin_client_secret (secret), admin_client_secret_file"
  - "Config::installation_mail() (smtp_url OR dev_mailbox), the one installation-mail rule"
  - "AdminClientSource { Inline { id, secret }, File { id, path } } (secret file read at startup by 09-07)"
  - "tenant_config::config_service(cfg, storage, kek, clock, outbound) -> anyhow::Result<ConfigService>"
  - "tenant_config::apply_document(service, doc, prune, dry_run), read_document, report, strip_newline (pub(crate))"
affects: [09-07, 09-08, mailbox transport plans]
tech-stack:
  added: []
  patterns: ["env-or-file secret pairing (like kek/kek_file)", "shared builder from already opened storage"]
key-files:
  created: []
  modified:
    - crates/anvilid/src/config.rs
    - crates/anvilid/src/tenant_config.rs
    - docs/CONFIG-YAML.md
    - Cargo.toml
decisions:
  - "dev_mailbox gate uses PublicUrl::is_dev_mode only; insecure_http and https://localhost do not qualify"
  - "admin_client_secret_file also gets a CLI flag (a path, like --kek-file); the secret itself has none"
  - "Unconsumed fields (seed, admin_client, AdminClientSource) carry #[allow(dead_code, reason = ...)] naming 09-07/09-08; allow (not expect) so parallel plans do not fail on an unfulfilled expectation; consumers should remove it"
  - "config_service returns anyhow::Result (HickoryTxtLookup::new is fallible)"
metrics:
  duration: 35min
  completed: 2026-12-10
---

# Phase 9 Plan 01: DX configuration keys and shared ConfigService builder Summary

New flat config keys for seed-on-start, the development mailbox and the env admin client (with refusal rules that name keys and never echo values), plus a `tenant_config.rs` refactor so the CLI and startup seeding share one `ConfigService` builder and one apply call.

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | New configuration keys with refusal rules | 70e3b4a |
| 2 | One ConfigService builder and apply call shared by CLI and startup | 5912829 |

## What was built

- `KEYS` gains `seed`, `dev_mailbox`, `admin_client_id`, `admin_client_secret`, `admin_client_secret_file`
  (env `ANVILID_SEED`, `ANVILID_DEV_MAILBOX`, `ANVILID_ADMIN_CLIENT_ID`, `ANVILID_ADMIN_CLIENT_SECRET`,
  `ANVILID_ADMIN_CLIENT_SECRET_FILE`). `admin_client_secret` is in `SECRET_KEYS` (type errors name only the key;
  `config show` prints `***`). CLI flags: `--seed`, `--dev-mailbox`, `--admin-client-id`,
  `--admin-client-secret-file`; there is no `--admin-client-secret`.
- `Config::resolve`: `dev_mailbox && !public_url.is_dev_mode()` -> `invalid configuration: dev_mailbox: requires a
  development public URL (http on localhost, 127.0.0.1 or [::1])`; a warning is logged when on. Pairing: secret
  without id / secret_file without id -> error naming `admin_client_id`; id without either -> error naming
  `admin_client_secret`; secret + secret_file -> "use either admin_client_secret or admin_client_secret_file, not both".
  Empty values count as unset.
- `Config::installation_mail()`; `config_service` uses it for `installation_smtp` (Pitfall 5).
- `config_service(...)` builds every sub-service from an opened storage; the CLI `service(cfg)` wrapper opens
  storage via `open_for_cli` and the outbound client, then calls it. `run` renamed to `apply_document` (same
  system actor, `admin:write`, `RequestContext::system()`).

## Security-map test names (for 09-07)

All in `crates/anvilid/src/config.rs` `mod tests` (`cargo test -p anvilid --bin anvilid config::tests::<name>`):

- `dev_mailbox_requires_dev_url`
- `dev_mailbox_refused_with_insecure_http`
- `admin_client_secret_requires_id`
- `admin_client_id_requires_secret`
- `admin_client_secret_env_and_file_conflict`
- `admin_client_secret_is_redacted` (also proves no `--admin-client-secret` flag and no value echo on type errors)
- `installation_mail_rule`
- additionally `seed_and_dev_mailbox_read_from_env` (keys present in KEYS, source reported as env)

## Verification

- `cargo test -p anvilid --bin anvilid` 64 passed; `--test tenant_config` 7 passed; `--test cli` 18 passed.
- `cargo clippy -p anvilid --all-targets --locked -- -D warnings` clean.
- `scripts/check-release-graph.sh` OK.

## Deviations from Plan

1. **[Rule 3 - Blocking] dead_code on not-yet-consumed fields.** `Config.seed`, `Config.admin_client` and
   `AdminClientSource` are read only by 09-07/09-08, so `-D warnings` failed. Added
   `#[allow(dead_code, reason = "... (plan 09-07|09-08)")]` on exactly those items. Consumers should remove them.
2. **serde-saphyr comment location.** The plan named `crates/anvilid/Cargo.toml`, but the comment lives in the
   workspace `Cargo.toml`; updated there ("CLI and startup seeding").
3. **`--admin-client-secret-file` CLI flag added** (a path, not a secret; same pattern as `--kek-file`).
4. `run` had no CLI output to keep; output stays in `plan`/`apply` as before.

Note: until 09-07/09-08 land, `seed` and `admin_client_*` are parsed and validated but nothing acts on them yet.
`AppConfig.installation_smtp` in startup is still derived from `smtp_url` (startup wiring belongs to the
mailbox/startup plans).

## Self-Check: PASSED
