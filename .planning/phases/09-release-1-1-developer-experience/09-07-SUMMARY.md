---
phase: 09-release-1-1-developer-experience
plan: 07
subsystem: anvilid binary (startup, admin client, DX integration tests)
tags: [dx, admin-client, startup, security-map, integration-tests]
requires:
  - "09-01 (Config.admin_client, AdminClientSource, tenant_config::strip_newline)"
  - "09-04 (BootstrapService::ensure_automation_client, AutomationOutcome)"
provides:
  - "admin_client::resolve(source) -> (id, SecretString) and admin_client::ensure(bootstrap, source)"
  - "startup::start provisions the env admin client right after ensure_console_client"
  - "crates/anvilid/tests/dx.rs: the single Phase 9 anvilid integration binary with the Launch/Server helpers"
  - "security map rows for 09-01, 09-04 and 09-07 controls"
affects: [09-08, 09-09, 09-13, 09-19, 09-20]
tech-stack:
  added: []
  patterns:
    - "Core refusal -> config error naming the key (Validation field secret -> admin_client_secret[_file]; other Validation/Conflict -> admin_client_id)"
    - "Integration tests drive reqwest::blocking without the form/query features (local encode_pairs helper)"
key-files:
  created:
    - crates/anvilid/src/admin_client.rs
    - crates/anvilid/tests/dx.rs
  modified:
    - crates/anvilid/src/startup.rs
    - crates/anvilid/src/main.rs
    - crates/anvilid/src/config.rs
    - scripts/check-security-tests.sh
key-decisions:
  - "No world-readable warning for admin_client_secret_file: datadir's helper hard-codes the KEK message, so per the plan the warning is skipped rather than touching unrelated code"
  - "A secret-file read error names admin_client_secret_file, the path and the io error kind only (never the contents)"
  - "The startup log line is `admin client <id>: created|unchanged|secret rotated|reconciled` at info (id only)"
metrics:
  duration: 10min
  completed: 2026-12-10
---

# Phase 9 Plan 07: Environment admin client at startup and the dx test binary Summary

`anvilid serve` now creates, reconciles or rotates the system-tenant admin client from
`ANVILID_ADMIN_CLIENT_ID` + `ANVILID_ADMIN_CLIENT_SECRET` (or `_SECRET_FILE`) before the listener
binds, so CI gets a client_credentials token for the admin API without the setup link (DX-02).

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | admin_client module and startup call | e47fc12 |
| 2 | dx.rs test binary with DX-02 tests; security map rows | 90e0c9c |

## What was built

- `crates/anvilid/src/admin_client.rs`:
  - `resolve` reads the secret file and strips one trailing newline with `tenant_config::strip_newline`.
  - `ensure` calls `ensure_automation_client`. A refusal becomes `invalid configuration: <key>: ...`
    with the context "failed to provision the admin client". `main` returns that error, so the process
    exits non-zero before the port opens.
  - Three unit tests.
- `startup::start` calls it right after `ensure_console_client`, only when `cfg.admin_client` is Some.
  Without the variables nothing changes, and the setup link path is untouched.
- Removed the 09-07 `#[allow(dead_code)]` on `AdminClientSource`, `AdminClientSource::id` and
  `Config.admin_client`. `Config.seed` keeps its allow for 09-08.

## dx.rs helper API (for 09-08 / 09-09 / 09-13)

- `Launch::serve(dir)` builds `anvilid serve` with a cleared environment (PATH kept). It sets
  `ANVILID_LISTEN=127.0.0.1:<free port>`, `ANVILID_PUBLIC_URL=http://127.0.0.1:<port>`,
  `ANVILID_DATA_DIR=<dir>/data` and `ANVILID_BREACH_CHECK=off`, with cwd = dir.
  Builders: `.env(k, v)` and `.arg(a)` (consuming), plus `env_mut`. For a different subcommand
  such as `anvilid dev`, build a `Launch` and change `args`; the fields are private to the file.
- `Launch::start()` waits for `/health/ready` 200 (60 s) and returns `Server`. It panics with the
  output if the process exits first.
- `Launch::start_expect_failure()` waits for exit and returns `Failed { status, port_opened, output }`.
- `Server`: `output()` (stdout+stderr so far), `base()` (`http://127.0.0.1:<port>`), `stop() -> String`
  (kill, wait, final output), killed on drop.
- `run_cli(&launch, &["config", "show"]) -> (success, stdout+stderr)` runs with the same env.
- `secret()` returns a unique 64-hex test secret. `free_port()`, `http()` (blocking reqwest, no
  redirects, 10 s), `encode_pairs(&[(k, v)])` (form/query encoding; the workspace reqwest has no
  `form`/`query` feature).
- Admin helpers: `with_admin(dir, id, secret)`, `token`, `token_form`, `access_token`,
  `admin_get(server, at, "/tenants")`.

## Tests (crates/anvilid/tests/dx.rs, all green)

`admin_client_from_env_reaches_admin_api`, `admin_client_secret_file_works`,
`admin_client_rotation_on_restart` (old secret 401 invalid_client, audit has `client_secret_rotated`),
`admin_client_rejects_short_secret` (31 chars: non-zero exit, port never opened, key named, secret
absent), `admin_client_rejects_console_id`, `admin_client_rejects_wrong_secret`,
`admin_client_rejects_other_grants` (refresh_token, password and authorization_code give
unauthorized_client or unsupported_grant_type; /authorize gives a 4xx with no redirect to the given URI),
`admin_client_secret_never_logged` (server output and `config show`).

## Security map

There are 19 new `release 1.1` rows, for 1268 pairs in total.
- 09-01 config tests: `dev_mailbox_requires_dev_url`, `dev_mailbox_refused_with_insecure_http`, the three
  pairing tests, `admin_client_secret_is_redacted`, `installation_mail_rule`.
- 09-04 core refusals and rotation in `bootstrap.rs`.
- `admin_client.rs::refusals_name_the_key_not_the_secret`.
- The six negative or rotation dx tests above.

09-02's controls are not mapped here; 09-20 fills the remaining rows.

## Verification

- `cargo test -p anvilid --test dx --test zero_config --test serve`: 8 + 10 + 1 passed.
- `cargo test -p anvilid --bin anvilid`: 67 passed.
- `cargo clippy -p anvilid --all-targets --locked -- -D warnings` is clean.
- `scripts/check-security-tests.sh` and its `--self-test` pass.
- `scripts/check-release-graph.sh` passes.

## Deviations from Plan

None. Notes:
- Clippy was blocked for a while by a lint in 09-06's in-progress `anvil-web/src/dev_mailbox.rs`. I
  re-ran it after 09-06 committed and it was clean. I did not edit that file.
- No docs were touched (the plan lists none). **Note for 09-19 (OPERATIONS.md admin client lifecycle):**
  if `admin_client_id` equals an existing setup `mgmt-*` client id, the server adopts that client and
  replaces its secret. The rotation is audited (`client_secret_rotated`, reason `environment`).
  Clients of any other shape are refused.

## Self-Check: PASSED
