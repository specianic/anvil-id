---
phase: 09-release-1-1-developer-experience
plan: 09
subsystem: anvilid binary (dev command)
tags: [dx, dev-command, seed, dev-mailbox, admin-client]
requires:
  - "09-01 (CliOverrides, Config.dev_mailbox/admin_client, AdminClientSource)"
  - "09-07 (admin_client::ensure at startup, dx.rs helpers)"
  - "09-08 (seed::SeedItem / apply, startup seed, dev mailbox wiring)"
provides:
  - "`anvilid dev` (Command::Dev(Box<dev::DevArgs>)) in crates/anvilid/src/dev.rs"
  - "startup::start(cfg, observability, extra_seed: Vec<SeedItem>): in-memory items applied before cfg.seed in one seed run"
  - "main.rs ServeExtras { seed, on_listening } passed to the one `serve`"
affects: [09-13 GitHub Action, 09-19 docs, 09-20]
tech-stack:
  added: []
  patterns:
    - "Dev synthesizes CLI overrides (highest layer) and runs the normal serve; no second server or seed path"
    - "Printed block emitted from an on_listening callback after the listener binds, as one locked stdout write"
key-files:
  created:
    - crates/anvilid/src/dev.rs
  modified:
    - crates/anvilid/src/main.rs
    - crates/anvilid/src/startup.rs
    - crates/anvilid/tests/dx.rs
    - scripts/check-security-tests.sh
key-decisions:
  - "--seed, --admin-client-id, --admin-client-secret-file and --data-dir come from the flattened CliOverrides (clap forbids duplicates); --data is an alias for --data-dir semantics (kept directory)"
  - "With --data, the generated values are remembered in <DIR>/dev-credentials.json (0600) so a re-run prints credentials that still work; a different --user-password for an existing remembered user is refused (the import never overwrites a user)"
  - "A configured database_url is refused (dev owns its SQLite database); the auth rate limit is raised to 1200/min only when it is not configured anywhere"
  - "If the admin client is configured through the environment/config file and no CLI admin flag is given, that client is used; otherwise dev-admin with a random secret"
  - "Each start re-applies the dev tenant document (tenant `default`, no prune): dev-app is reconciled and default tenant settings return to their defaults"
metrics:
  duration: 25min
  completed: 2026-12-10
---

# Phase 9 Plan 09: anvilid dev Summary

`anvilid dev` starts the normal server on `http://localhost:<port>` with a throwaway SQLite data directory. It provisions `dev-app`, a verified test user and an admin client through the same startup seed and admin-client code as `ANVILID_SEED`, turns on the dev mailbox, and prints ready-to-paste details once the listener is bound.

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | Command::Dev with config synthesis, in-memory seed and printed block | de98c71 |
| 2 | dx.rs tests for anvilid dev, security map row | 9d098ba |

## Printed block (for the docs plan, 09-19)

The block goes to stdout as a single write, after the listener is bound and before requests are served. Stdout also carries the audit JSON lines, and logs go to stderr. Each line is `Key: value`. The block starts with an empty line and the header line, and ends with an empty line:

```

AnvilID development instance is ready
Issuer: http://localhost:8080
Discovery: http://localhost:8080/.well-known/openid-configuration
Client ID: dev-app
Client secret: <43-char random token>
Redirect URIs: http://localhost:3000/callback http://localhost:3000/api/auth/callback/anvilid http://localhost:5173/callback http://localhost:8000/callback http://localhost:8081/login/oauth2/code/anvilid http://localhost:8082/callback http://localhost:8083/callback
User email: dev@example.com
User password: <43-char random token>
Admin client ID: dev-admin
Admin client secret: <43-char random token>
Admin token endpoint: http://localhost:8080/t/system/token
Mailbox: http://localhost:8080/dev/mailbox
Data directory: /tmp/anvilid-dev-<uuid> (deleted on exit)
Listening: 127.0.0.1:8080
Note: login rate limit raised to 1200 requests per minute for development
Note: passwords are checked against the HIBP range API; pass --breach-check off to work offline

```

Notes on the block:
- `Redirect URIs` are separated by spaces.
- `Data directory` ends in `(kept)` when `--data` is given.
- `Admin client secret` reads `(from <path>)` when `--admin-client-secret-file` is given.
- The `Note:` lines are conditional:
  - The rate-limit note appears only when dev raised the limit.
  - The HIBP note appears only when the breach check is on.
  - `Note: listening on all interfaces; publish the port on 127.0.0.1 only` appears for `--listen 0.0.0.0:…`.
- At start, stderr also shows `anvilid dev: data directory <path> (deleted on exit)`, and after removal `anvilid dev: removed <path>`. A panic with `panic = "abort"` leaves the directory behind; its path was already printed.

## Options

These come on top of every `serve` flag:

| Flag | Default |
|------|---------|
| `--port` | 8080 |
| `--data <DIR>` (same as `--data-dir`) | |
| `--redirect-uri <URI>` (repeatable, replaces the defaults) | |
| `--client-id` | `dev-app` |
| `--client-secret` | random |
| `--user-email` | `dev@example.com` |
| `--user-password` | random |
| `--admin-client-id` | `dev-admin` |

- `--seed <PATH>` applies an additional seed after the dev items, in the same seed run.
- `--public-url` must be a development URL, otherwise dev exits non-zero before the data directory or the port exists.
- `--listen 0.0.0.0:8080` is for containers; publish the port on `127.0.0.1` on the host.

`dev-app` is created as:
- a confidential `client_secret_basic` web client
- `authorization_code` + `refresh_token`
- PKCE required
- `consent_mode: skip_first_party`
- scopes `openid profile email offline_access`
- post-logout URIs at each redirect origin's root

The user is verified, named "Dev User", and gets a plaintext-scheme password, which is accepted only on development URLs.

## Tests

The dx.rs tests (23 in total) all pass:

- `dev_prints_working_details`:
  - Discovery at the printed URL reports the printed issuer.
  - The admin client gets a client_credentials token and can call `/tenants`.
  - The printed user signs in to the printed app. The test drives `/authorize` (PKCE S256), then the headless `/api/flows/v1/login` bound to the request, then `continue_to`, then the code at the redirect URI, then `/token` with basic auth. It receives an ID token.
  - Each secret appears exactly once in the output (the printed block).
- `dev_secrets_are_random_per_run`
- `dev_removes_temp_dir_on_exit`:
  - On SIGTERM the process exits 0 and the directory is gone.
  - With `--data` the directory stays. A second run prints the same credentials, and sign-in works again.
- `dev_refuses_non_dev_public_url`: tests `https://id.example.com` and `http://op.test`. Each gives a non-zero exit, the port never opens, and no temp directory is left behind.
- `dev_mailbox_url_answers`

Unit tests in `dev.rs`: `post_logout_uris_are_deduplicated_roots` and `seed_items_carry_the_given_secret_and_password`.

Security map: one new row, `release 1.1 anvilid dev: development URLs only`, bringing the total to 1279 pairs.

## Verification

- `cargo build -p anvilid --locked`: ok. `cargo clippy -p anvilid --all-targets --locked -- -D warnings`: clean.
- `scripts/check-release-graph.sh`: OK (no tempfile in the normal graph; the temp dir uses `std::env::temp_dir()` and a uuid).
- `cargo test -p anvilid --test dx --test serve --test zero_config --bin anvilid`: 23 + 1 + 10 + 74 passed.
- `scripts/check-security-tests.sh` and `--self-test`: OK.

## Deviations from Plan

1. **[Rule 2 - Correctness] Credentials remembered for `--data`.** The import never overwrites an existing user (`update: false`). Without this, a second run against a kept directory would print a new password that does not work. The generated values are now stored in `<DIR>/dev-credentials.json` (0600) and reused. A conflicting `--user-password` is refused with an explicit error.
2. **[Rule 3 - Blocking] No duplicate flags.** `--seed`, `--admin-client-id` and `--data-dir` already exist in the flattened `CliOverrides`, so they are reused rather than redeclared. A duplicate would make clap panic.
3. **[Rule 2] A configured `database_url` is refused.** Without this, a Postgres URL from the environment would bypass the ephemeral SQLite store.
4. TDD note: Task 2 was flagged `tdd="true"`, but Task 1 had already implemented the behaviour, so the tests passed on their first run. No separate RED commit was made.

## Self-Check: PASSED
