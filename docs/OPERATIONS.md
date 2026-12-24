# Operating AnvilID

This guide covers running AnvilID: the operator commands of the `anvilid` binary (backups and
restores, key rotation, recovering administrator access, health checks), and, added in 0.4,
running several nodes on Postgres, shared rate limiting with Redis, metrics, traces and logs, the
outbound request policy, and the tenant registration policies; and, added in 1.0, the SAML
experimental flag, the DNS lookup for domain verification and the daily domain re-check; and, added
in 1.1, seeding on start, the automation admin client, the development mailbox and `anvilid dev`.
Every
command reads the same
configuration as `anvilid serve` (config file, `ANVILID_*` environment variables, flags), so run
it with the environment of the server it operates on. `anvilid config show` prints the effective
value and source of every key.

Contents: [What to back up](#what-to-back-up) ·
[Backup and restore (SQLite)](#backup-and-restore-sqlite) · [Postgres](#postgres) ·
[Key rotation](#key-rotation) · [Admin access recovery](#admin-access-recovery) ·
[Container health checks](#container-health-checks) ·
[Configuration keys added in 0.4](#configuration-keys-added-in-04) ·
[Health, readiness and drain](#health-readiness-and-drain) ·
[High availability on Postgres](#high-availability-on-postgres) ·
[Shared rate limiting with Redis](#shared-rate-limiting-with-redis) · [Metrics](#metrics) ·
[OpenTelemetry](#opentelemetry) · [Logs](#logs) ·
[Outbound requests](#outbound-requests) · [Tenant hosts](#tenant-hosts) ·
[Client registration policies](#client-registration-policies) ·
[Deploying with Helm or Compose](#deploying-with-helm-or-compose) ·
[Declarative tenant configuration](#declarative-tenant-configuration) ·
[User import and export](#user-import-and-export) ·
[Configuration keys added in 1.0](#configuration-keys-added-in-10) ·
[SAML (experimental)](#saml-experimental) ·
[Domain verification and the daily re-check](#domain-verification-and-the-daily-re-check) ·
[Configuration keys added in 1.1](#configuration-keys-added-in-11) ·
[Seeding on start](#seeding-on-start) · [Admin API clients](#admin-api-clients) ·
[Automation admin client](#automation-admin-client) ·
[Development mailbox](#development-mailbox) · [anvilid dev](#anvilid-dev)

Running version: `anvilid --version` on the host, or the console footer (signed-in console
administrators only, from `GET /api/admin/v1/system/info`). No public endpoint, page or header
discloses it.

## What to back up

An installation has two parts, and a backup needs both:

1. **The database**: SQLite file (default `./anvilid-data/anvilid.db`) or the Postgres database.
2. **The key-encryption key (KEK)**: `ANVILID_KEK`, or the KEK file (default
   `./anvilid-data/kek`). Signing keys, upstream connection secrets, webhook secrets and queued
   email payloads are sealed with it. A database backup without its KEK cannot be used.

The KEK is never written into a backup. Store it separately (a secrets manager or an offline
copy), and keep it as long as you keep backups made while it was in use.

## Backup and restore (SQLite)

### Online backup

```sh
anvilid backup create --output /srv/backups/anvilid-$(date +%Y%m%d%H%M).db
```

- Runs next to a running server; no downtime and no lock on the server.
- The copy is made with SQLite's `VACUUM INTO` in one read transaction, so it is a consistent
  point-in-time snapshot even while the server writes.
- The copy is written to a temporary file in the destination directory, checked with
  `PRAGMA integrity_check`, synced to disk and then renamed to the final name. A failed backup
  leaves no partial file. The command never overwrites an existing file.
- The backup file is created with mode `0600`: it contains password hashes and sealed secrets.
- The command prints the migration version and tenant count of the copy, and a reminder that
  the KEK is not included.

Schedule it with cron or a systemd timer and ship the files off the host. Restore a backup on a
scratch host from time to time to prove that your backups and your KEK copy work.

### Restore

```sh
# 1. stop the server
# 2. make sure the KEK of the backed-up installation is in place (ANVILID_KEK or the KEK file)
anvilid backup restore --input /srv/backups/anvilid-202611260300.db --yes
# 3. start the server
```

The restore is offline and refuses to run when it would do damage:

- **A server is running**: restore takes `serve.lock` in the data directory, so it refuses
  while `anvilid serve` runs on that data directory, and no server can start during the restore.
- **The file is corrupt** (truncated, not a SQLite file, failing the integrity check, or not an
  AnvilID database).
- **The backup is newer than the binary**: a backup whose newest migration is unknown to this
  binary is refused. Upgrade `anvilid` first. An older backup is accepted; `anvilid serve`
  applies the newer migrations when it starts (see [UPGRADING.md](UPGRADING.md)).
- **No KEK, or the wrong KEK**: the restore checks that the configured KEK decrypts the backup's
  signing keys. If it does not, nothing is changed.
- **An existing database without `--yes`.**

When every check passes, the backup is copied to a temporary file next to the database, synced,
the old database's `-wal` and `-shm` files are removed, and the copy is renamed over the
database. The old database is not kept: take a backup of it first if you may need it.

## Postgres

`anvilid backup create` and `anvilid backup restore` support SQLite only. On Postgres they exit
with an error that points here. Use the Postgres tooling, which handles large databases, several
nodes and point-in-time recovery:

- **Logical dumps** with `pg_dump` and `pg_restore`, for example
  `pg_dump --format=custom --file=anvilid.dump "$DATABASE_URL"` and
  `pg_restore --clean --if-exists --dbname="$DATABASE_URL" anvilid.dump`. A dump is consistent
  even while AnvilID nodes write. Stop all nodes before a restore.
- **Physical base backups with WAL archiving** (`pg_basebackup` plus `archive_command`, or a
  backup tool built on them, or your provider's snapshots) for point-in-time recovery.
- **The KEK**: every node shares one KEK (`ANVILID_KEK`). Back it up with the same care as the
  database; a Postgres dump without it cannot be used.
- **Configuration**: the per-tenant YAML export (added in 0.4) is a readable copy of each
  tenant's configuration that can be re-applied to a fresh instance. It does not contain users,
  sessions or secrets, so it complements a database backup and does not replace it.

Restore into a database of the same or an older AnvilID version than the binary you start; the
binary applies newer migrations on start.

## Key rotation

Signing keys are rotated automatically every `key_rotation_days`. To rotate on demand:

```sh
# prepublish a next key; the scheduled rotation activates it once caches have seen it
anvilid keys rotate --tenant default --alg RS256
# key compromise: replace the active key now; tokens signed by the old key stop verifying
anvilid keys rotate --tenant default --alg RS256 --immediate
```

Both forms run next to a running server and are audited as `key_rotation_requested`.

**KEK rotation is not supported in 0.4.** Rotating the KEK means re-sealing every encrypted
column and invalidating codes derived from it; it is planned for a later release. Until then,
keep the KEK secret and treat a leaked KEK together with a leaked database as a full compromise.

## Admin access recovery

When nobody can sign in to the console any more (forgotten password, lost second factor, or the
last administrator lost the `administrator` role), recover access from a shell on the host. There
is no network endpoint for this; the command needs the server's database configuration (and, for
SQLite, access to the data directory). It runs next to a running server.

### Recover an existing administrator account

```sh
anvilid admin recover --email admin@example.com
# lost second factor as well:
anvilid admin recover --email admin@example.com --reset-mfa
```

- Works for accounts of the `system` tenant only. An unknown address, or an account of another
  tenant, is refused and nothing changes. A blocked account is refused too (see below).
- Prints a one-time **recovery URL**, valid for one hour, that opens the system tenant's
  password reset page. Nothing is emailed: hand the URL to the account owner over a trusted
  channel. Setting the new password signs the account out of every session.
- Assigns the `administrator` role to the account if it does not hold it.
- `--reset-mfa` also removes the account's TOTP authenticator (with its recovery codes) and its
  passkeys, each audited as `totp_removed` / `passkey_removed` with the system actor. Without
  it, second factors are left as they are.
- Audited as `admin_recovery_issued` in the system tenant, with the system actor. The URL is never
  logged or audited.

### Create a new administrator after a lockout

```sh
anvilid admin recover
```

Without `--email` the command prints a one-time **setup URL** (one hour) that creates a new
system administrator, like the URL printed at first start. It does this only when no active
system-tenant user holds `admin:write`. If an administrator exists, the command refuses and asks
for `--email`, so it cannot be used to add administrators quietly. Also audited as
`admin_recovery_issued`.

## Container health checks

`anvilid healthcheck` probes the readiness endpoint of the server on the same host, for images
that have no shell or curl (the release image is distroless):

```yaml
# docker compose
healthcheck:
  test: ["CMD", "/usr/local/bin/anvilid", "healthcheck"]
  interval: 10s
  timeout: 5s
  retries: 3
```

- Sends `GET /health/ready` over plain HTTP/1.1 to `127.0.0.1` on the port of `listen` (a
  wildcard `listen` address is probed on loopback). Exit code 0 means ready, 1 means not ready or
  unreachable (for example while the server drains after SIGTERM), 2 means a usage error.
- `--url http://127.0.0.1:8080/readyz` picks another loopback URL. Only `127.0.0.1`, `[::1]` and
  `localhost` are accepted, over plain `http`; any other target is refused before a connection is
  made.
- When the main listener uses TLS, the healthcheck cannot probe it; use an orchestrator HTTPS
  probe instead.

## Configuration keys added in 0.4

| Key | Environment | Flag | Default | Meaning |
|---|---|---|---|---|
| `redis_url` | `ANVILID_REDIS_URL` | none (secret: environment or config file only) | unset | Shared rate-limit backend, `redis://` or `rediss://` (TLS). Unset = every node limits on its own. See [Shared rate limiting with Redis](#shared-rate-limiting-with-redis) |
| `rate_limit_redis_failure` | `ANVILID_RATE_LIMIT_REDIS_FAILURE` | `--rate-limit-redis-failure` | `closed` | What happens while Redis is unreachable: `closed` or `local` |
| `metrics_listen` | `ANVILID_METRICS_LISTEN` | `--metrics-listen` | unset | Socket address of a separate plain-HTTP listener that serves only `/metrics`. Must differ from `listen` |
| `metrics_on_main_port` | `ANVILID_METRICS_ON_MAIN_PORT` | `--metrics-on-main-port` | `false` | Serve `/metrics` on the main listener instead (logs a warning: it is then reachable by anyone who reaches the server) |
| `otel_endpoint` | `ANVILID_OTEL_ENDPOINT` | `--otel-endpoint` | unset | OTLP/HTTP base URL for traces, logs and metrics. Unset = nothing is exported. See [OpenTelemetry](#opentelemetry) |
| `otel_service_name` | `ANVILID_OTEL_SERVICE_NAME` | `--otel-service-name` | `anvilid` | `service.name` of exported spans, log records and metrics (1-255 printable characters) |
| `otel_logs` | `ANVILID_OTEL_LOGS` | `--otel-logs` | `true` | With `otel_endpoint`: also export the operational log and the audit stream over OTLP. `false` keeps traces (and metrics) only. Added after 1.5.0 |
| `otel_metrics` | `ANVILID_OTEL_METRICS` | `--otel-metrics` | `true` | With `otel_endpoint`: also push the metrics over OTLP. Added after 1.5.0 |
| `otel_metrics_interval` | `ANVILID_OTEL_METRICS_INTERVAL` | `--otel-metrics-interval` | `60` | Seconds between OTLP metric pushes (1-3600). Added after 1.5.0 |
| `shutdown_drain` | `ANVILID_SHUTDOWN_DRAIN` | `--shutdown-drain` | `0s` | How long readiness reports 503 before a graceful stop: `10s`, `500ms`, `1m` or plain seconds; at most 1 h |
| `database_max_connections` | `ANVILID_DATABASE_MAX_CONNECTIONS` | `--database-max-connections` | `10` | Postgres connection pool size per node (1-1000). SQLite ignores it |

Invalid values stop startup with an error that names the key and never echoes the value.
`config show` redacts the password of `redis_url` and any credentials in `otel_endpoint`.

Metrics and OpenTelemetry export are off by default. Tenant settings added in 0.4 (registration policies,
claim mapping) are managed through the admin API, the console or the declarative configuration,
not through configuration keys.

## Health, readiness and drain

| Endpoint | Alias | Answers |
|---|---|---|
| `/health/live` | `/healthz` | `200` while the process serves requests |
| `/health/ready` | `/readyz` | `200` when the database answers; `503 unavailable` when it does not; `503 draining` during shutdown |

The probes are installation-wide: they bypass tenant resolution and rate limiting, so an unknown
`Host` header or a busy client cannot make a node look unhealthy.

**Drain.** On SIGTERM or Ctrl-C a node switches readiness to `503 draining` at once, keeps
serving every other request for `shutdown_drain`, then stops accepting connections, finishes the
requests in flight and stops its background workers. Set `shutdown_drain` to at least your load
balancer's health-check interval times its failure threshold, so the balancer stops routing new
requests to the node before it closes its listener, and give the orchestrator a grace period
longer than the drain (the Helm chart refuses `terminationGracePeriodSeconds` not greater than the
drain). After the listener stops, background jobs get up to 20 s (webhook timeout 15 s + 5 s) to
finish, so size the orchestrator grace period as drain + 20 s + margin (the Helm default of 40 s
with a 10 s drain already does). With the default `0s` the node stops right away.

## High availability on Postgres

Several `anvilid serve` nodes can share one Postgres database. SQLite is single-node: the data
directory lock (`serve.lock`) refuses a second server.

- **Nodes are stateless.** Sessions, flows, codes, tokens, consent and every queue live in the
  database. Any node can serve any request, so no sticky sessions are needed.
- **Every node needs the same KEK** (`ANVILID_KEK`) and the same `public_url`. AnvilID never
  generates a KEK for Postgres; a node without one refuses to start.
- **First start.** Nodes started together on an empty database come up together: one installs,
  the others accept its result, and exactly one setup URL is printed. Migrations run under an
  advisory lock, each applied once.
- **Load balancer.** Route to nodes whose `/health/ready` answers `200`; use `/health/live` for
  restarts. Use the drain above for rolling restarts and upgrades.
- **Do not let the load balancer or proxy retry non-idempotent requests** (any `POST`: `/token`,
  `/register`, sign-in forms, the admin API). Authorization codes and refresh tokens are single
  use. A retried code exchange looks like a replay, which is refused and revokes the token family
  the code started; a retried refresh does the same to the refresh chain. Retrying `GET` and
  `HEAD` requests on connection errors is safe.
- **Pool size.** Each node opens up to `database_max_connections` connections (default 10). Keep
  nodes × pool size, plus anything else using the database, below the server's
  `max_connections`.
- **Background work.** Expired-row cleanup, key rotation, audit retention and (1.0) the daily
  domain re-check run on one node at a time (database leases). Back-channel logout and webhook delivery run on every node and claim
  rows with `FOR UPDATE SKIP LOCKED`, so each delivery attempt is made by one node. A node that
  stops mid-delivery leaves the row to be claimed again after its lease (webhooks: 45 s), so
  deliveries are at least once.
- **Rate limits.** Without Redis each node keeps its own budgets, so the effective limit is the
  configured one times the number of nodes. Use Redis to share them (next section).
- **Tenant hosts** are cached as misses for 5 seconds per node (see [Tenant hosts](#tenant-hosts)).

The load and three-node restart harness that exercises this setup is in `tests/load/`
(`tests/load/README.md`); the Compose stack it uses is `deploy/compose/ha/`.

## Shared rate limiting with Redis

With `redis_url` set, every node uses one shared set of rate-limit and brute-force budgets in
Redis (each check is one Lua script, so the server must support `EVALSHA`/`EVAL`). Without it,
each node limits on its own.

- **Startup** fails with an error naming `redis_url` when Redis cannot be reached (500 ms
  timeouts). The URL is never printed: it may carry a password. Use `rediss://` for TLS.
- **Key names** are `anvil:rl:{class}:{64 hex}`. The hex part is an HMAC-SHA-256 under a key
  derived from the KEK, so Redis never sees client IP addresses, client ids or sign-in
  identifiers. Nodes sharing a Redis must share the KEK (they must anyway).
- **Time** comes from each node's clock (passed into the scripts); keep node clocks in sync with
  NTP.

**Failure modes.** After a Redis error a circuit breaker opens for 5 seconds; then one probe
request tries Redis again, and the breaker closes when it succeeds. While the breaker is open:

| Route class | `rate_limit_redis_failure = closed` (default) | `local` |
|---|---|---|
| `auth` (sign-in, registration, recovery and setup form posts, `/register`, the brute-force gate) | **refused**: `429` with `Retry-After` set to the rest of the 5 s cool-down | limited by the node's own in-process limiter |
| `token`, `admin`, `default`, brute-force backoff counting | limited by the node's own in-process limiter | the same |

So with the default, a Redis outage stops new sign-ins (they cannot be protected against
password guessing across nodes) while token refreshes, the admin API and page views keep working
with per-node limits. Choose `local` if availability of sign-in matters more to you than
cross-node brute-force limits during an outage.

Every fallback increments `anvil_ratelimit_backend_errors_total{operation,reason}` (`reason` is
`error` or `breaker_open`), and the node logs one warning when Redis becomes unreachable and one
line when it is reachable again. The URL is never logged.

## Metrics

Prometheus metrics are off until you choose where to serve them:

- `metrics_listen = "0.0.0.0:9464"` (recommended): a separate plain-HTTP listener that answers only
  `GET /metrics`. Expose it on an internal network only.
- `metrics_on_main_port = true`: `/metrics` on the main listener. It is not rate limited and has
  no authentication, so block it at your proxy if the main port is public.

With neither set, `/metrics` answers 404. Metrics are then collected only when they are pushed
over OTLP ([OpenTelemetry](#opentelemetry)); without either, the metric calls are no-ops.

| Metric | Type | Labels |
|---|---|---|
| `anvil_http_requests_total` | counter | `route_class`, `status_class` |
| `anvil_http_request_duration_seconds` | histogram (1 ms to 5 s buckets) | `route_class` |
| `anvil_ratelimit_rejections_total` | counter | `route_class` |
| `anvil_auth_attempts_total` | counter | `method`, `outcome` (`success`, `failure`) |
| `anvil_tokens_issued_total` | counter | `grant` |
| `anvil_refresh_reuse_total` | counter | none |
| `anvil_jobs_runs_total` | counter | `job`, `outcome` (`ran`, `lease_held`, `lease_error`) |
| `anvil_webhook_deliveries_total` | counter | `outcome` (`delivered`, `retry`, `failed`, `disabled`) |
| `anvil_ratelimit_backend_errors_total` | counter | `operation`, `reason` |
| `anvil_build_info` | gauge (always 1) | `version` |
| `anvil_emails_sent_total` | counter | `kind`, `outcome` (`sent`, `failed`) |
| `anvil_db_pool_connections` | gauge (sampled every 5 s) | `state` (`idle`, `in_use`) |
| `anvil_db_pool_max_connections` | gauge (sampled every 5 s) | none |
| `anvil_sessions_created_total` | counter | `kind` |
| `anvil_upstream_requests_total` | counter | `operation`, `outcome` |
| `anvil_webhook_delivery_duration_seconds` | histogram (latency buckets) | `outcome` (as `anvil_webhook_deliveries_total`) |

`route_class` is one of `auth`, `token`, `admin`, `default`, `health`, `metrics`, `console`,
`assets`; `status_class` is `1xx` to `5xx` (or `other`). The other labels:

- `anvil_auth_attempts_total` `method`: `password`, `passkey`, `totp`, `recovery_code` (second
  factor or the "Lost your passkey?" sign-in), `authenticator_code` (an authenticator-app code as
  the only factor of a user without a password), `email_code`. The names are those of the `method`
  in `login_succeeded` and `login_failed` audit events. Attempts are the rate-limited ones;
  sign-ins through an upstream provider, a magic link or an invitation are not attempts, but
  they appear in `anvil_sessions_created_total`. Second-factor checks are the `totp` and
  `recovery_code` attempts; there is no separate MFA metric.
- `anvil_emails_sent_total` `kind`: the template, `verification`, `recovery`, `invitation`,
  `password_changed`, `recovery_code_used`, `login_code`, `email_change`, `email_changed`,
  `org_invitation` (or `other`). A `failed` attempt is retried with backoff, so one email can
  fail several times before it is sent.
- `anvil_sessions_created_total` `kind`: how the user signed in, `password`, `second_factor`
  (password and an authenticator-app or recovery code), `passkey`, `federated` (an upstream
  OIDC, OAuth2 or SAML provider), `federated_second_factor`, `email_code` (code or magic link),
  `email_code_second_factor`, `recovery_code`, `authenticator_code` (both on their own, without
  a password or passkey).
- `anvil_db_pool_*`: summed over the backend's pools (SQLite files have one writer and a
  read-only reader pool). `in_use` near `anvil_db_pool_max_connections` for a long time means
  requests wait for a connection: raise `database_max_connections` (Postgres) or add nodes.
- `anvil_upstream_requests_total` `operation`: `discovery`, `jwks`, `token`, `api`; `outcome`:
  `ok`, `blocked` (SSRF guard), `network`, `timeout`, `status` (unexpected HTTP status),
  `too_large`, `invalid_response`. Discovery and JWKS calls can be answered from the cache.

Labels are bounded on purpose: no tenant slugs, client ids, user ids, paths with ids, email
addresses or IP addresses appear in metrics. The names and their owners are defined in one place,
`anvil_web::observability`.

## OpenTelemetry

OpenTelemetry export is compiled into every build and switched on at runtime by `otel_endpoint`.
One endpoint carries three signals, each over OTLP/HTTP with protobuf:

| Signal | Path | Switch | Delivery |
|---|---|---|---|
| Traces | `/v1/traces` | on with the endpoint | batched |
| Logs (operational and audit) | `/v1/logs` | `otel_logs` (default `true`) | batched |
| Metrics | `/v1/metrics` | `otel_metrics` (default `true`) | pushed every `otel_metrics_interval` seconds (default 60) |

Common rules:

- `otel_endpoint` is a **base URL**, like `OTEL_EXPORTER_OTLP_ENDPOINT`: the signal path is
  appended. `http://otel-collector:4318` sends to `http://otel-collector:4318/v1/traces`,
  `…/v1/logs` and `…/v1/metrics`. A base that already ends in a signal path (for example
  `…/v1/traces`, accepted since 0.4) has that path replaced for the other signals.
- Put exporter **credentials in `OTEL_EXPORTER_OTLP_HEADERS`** (or the per-signal
  `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, `…_LOGS_HEADERS`, `…_METRICS_HEADERS`), for example
  `authorization=Bearer%20…`, not in URL userinfo.
- Everything exported carries the resource attributes `service.name` (`otel_service_name`) and
  `service.version`.
- Pending spans and log records, and a final metrics push, are flushed when the node stops.
- The exporters use their own HTTP clients, not the guarded outbound client (see
  [Outbound requests](#outbound-requests)): the collector is operator infrastructure, often on a
  private address. Events of the exporter stack itself (`opentelemetry*`, `reqwest`, `hyper`,
  `hyper_util`, `h2`, `rustls` targets) are never exported as logs or spans, so an export never
  logs into the next one; they still reach stderr.

### Traces

- Each request is one `http.request` span with `method`, `route` (the route template, for
  example `/authorize`, never the query string), `tenant` (slug), `status`, `latency_ms` and
  `request_id`. Audit events are never exported as span events.
- **Incoming `traceparent`** headers are honoured only when the TCP peer is in
  `trusted_proxies` and traces are exported; from anyone else they are ignored and a new trace
  starts. Put your proxy or gateway in `trusted_proxies` if it starts traces.
- The work inside a request or a background job is a tree of child spans (see
  [Span tree](#span-tree) below).

### Logs

- The **operational log** is exported as it is written to stderr: the same events, the same
  `RUST_LOG` filter and the same fields (attributes). The instrumentation scope of a record is
  the event's target, for example `anvil_web::access` for the access lines.
- Every **audit event** is exported as one log record with instrumentation scope
  `anvilid.audit`, attribute `event.domain = "audit"`, severity `INFO`, and the audit JSON (the
  same line as on stdout) as the body. Like the stdout stream it does not depend on `RUST_LOG`.
  Audit records keep the request context they are stored with, including the client IP;
  operational records never contain client IPs.
- Records written while a span is active carry its `trace_id` and `span_id`, so a collector can
  link the access line, the audit event and the spans of one request.
- `otel_logs = false` turns log export off and keeps traces and metrics.

### Metrics

- The pushed metrics are the [Prometheus metrics](#metrics): the same names, the same labels,
  counters as monotonic cumulative sums, histograms with the same 1 ms to 5 s buckets (every
  `…_seconds` histogram). Metrics are collected for the push even when `/metrics` is not
  configured; `/metrics` still answers 404 then.
- `otel_metrics = false` turns the push off; `otel_metrics_interval` sets its period (1 to 3600
  seconds).

`deploy/compose/observability/` is a Compose overlay with an OpenTelemetry Collector (traces,
logs and metrics pipelines, printed by the debug exporter) and Prometheus wired to a node.

### Span tree

A sign-in, for example, exports:

```text
http.request  POST /ui/login                     (server; route, tenant, status, latency_ms)
├── db.tenant.get_by_slug                        (client; db.system, db.operation)
├── db.flow.get
├── db.user.get_by_email
├── password.verify
├── db.session.create
└── db.audit.append
```

| Span | Where | Attributes |
|---|---|---|
| `http.request` | every request (root, or a child of a trusted proxy's `traceparent`) | `method`, `route`, `tenant`, `status`, `latency_ms`, `request_id` |
| `db.<entity>.<operation>` | every storage call made inside a request or job span, for example `db.user.get_by_email`, `db.grant.consume_code`, `db.storage.purge_expired` | `db.system` (`sqlite` or `postgresql`), `db.operation` (the method name) |
| `password.hash`, `password.verify` | Argon2id hashing and every verification (including the dummy verification for unknown accounts and imported legacy hashes) | none |
| `token.sign` | every JWS AnvilID signs: access, ID and logout tokens, signed userinfo | `token.alg`, `token.typ` |
| `http.client` | every request of the guarded outbound client (upstream IdP discovery, JWKS, token and userinfo; webhooks; back-channel logout; client `jwks_uri` and metadata documents; CAPTCHA; breached-password checks) | `http.request.method`, `server.address` (the host only, never the path or query), `http.response.status_code` or `error.type` |
| `email.send` | rendering and sending one outbox email | `email.template` (the template kind, never the address) |
| `job.run` | **root span** of one background job run: each leased periodic job run (key rotation, purge, audit retention, domain re-check), and each webhook, back-channel logout or outbox batch that claimed work | `job`, `claimed`, `outcome` (periodic jobs: `ran`, `lease_held`, `lease_error`) |

- Spans record **no arguments**: no SQL parameters, ids, email addresses, passwords, hashes,
  claims or query strings. The tenant appears only on `http.request`.
- Storage calls made outside any span (worker polls that find nothing, startup) create no
  spans, so an idle node exports nothing between jobs. A worker batch that claimed nothing
  exports no `job.run`.
- All spans are `info` level, like `http.request`, and follow `RUST_LOG`. With trace export off
  they are not exported; their only cost is the span bookkeeping of the log subscriber.

## Logs

- Operational logs go to stderr. `log_format = json` (the default outside development mode)
  writes one JSON object per line; `pretty` is for terminals. `RUST_LOG` sets the levels.
- JSON lines written inside a request (or another span) start with `trace_id` and `span_id`, also
  without `otel_endpoint`: trace ids are always generated locally (with no endpoint nothing is
  sampled or exported; the cost is two random ids per span). With traces exported they are the ids
  of the exported spans. Lines outside a span, such as startup messages, have neither.
- Every request writes one access line (target `anvil_web::access`) with `method`, `route`
  (template), `tenant`, `status`, `latency_ms` and `request_id`. `request_id` is a generated UUID
  or a client-sent `x-request-id` of at most 64 characters from `[A-Za-z0-9._-]`.
- Client IP addresses, email addresses, query strings and secrets are not written to operational
  logs, metrics or traces.
- The audit log is separate: stored in the database and mirrored to **stdout** as one JSON object
  per line, independent of `RUST_LOG`.
- With `otel_endpoint` set (and `otel_logs` left on), both are exported over OTLP as well; see
  [OpenTelemetry](#opentelemetry).

## Outbound requests

AnvilID makes outbound HTTP requests to upstream identity providers, back-channel logout
endpoints, CAPTCHA providers and the breached-password service, and since 0.4 to **webhook
endpoints** and **client metadata documents** (CIMD). All of them go through one guarded client:
https only (plain http only in development mode), no private, loopback, link-local or other
reserved addresses (checked for every resolved address), no redirects, no proxy environment
variables, bounded timeouts and bodies. Allow internal destinations with `outbound_allow_cidrs`
and add a private CA with `outbound_ca_file`.

Operator infrastructure that you configure yourself is **not** subject to that policy and may be
on private addresses: the OTLP collector (`otel_endpoint`), Redis (`redis_url`), Postgres, SMTP,
and the loopback probe of `anvilid healthcheck`.

**Trace context.** With trace export on (`otel_endpoint`), every request of the guarded client
carries a W3C `traceparent` header naming its `http.client` span, so an upstream IdP or a
receiver that traces can join the request to the AnvilID trace. Only `traceparent` is sent:
never `tracestate` (even when a trusted proxy sent one) and never baggage, because these
destinations are third parties. **Webhook and back-channel logout receivers see a
`traceparent` and nothing else**; it reveals a random trace id and span id, not tenant or user
data. Without trace export no trace header is sent at all: only a span that is sampled for
export is propagated.

## Tenant hosts

A request whose `Host` matches no tenant's custom host is routed by path (`/t/{slug}/…`, otherwise
the `default` tenant). To keep unknown hosts from costing a database lookup each, a node
remembers a miss for **5 seconds** (at most 10,000 hosts). Consequence: after you give a tenant a
custom host, each node may keep serving that host as the default tenant for up to 5 seconds.
Found tenants are never cached, so deleting a tenant, a client or a signing key takes effect on
the next request.

## Client registration policies

Each tenant has two self-service client policies, both **disabled by default** and always
disabled for the `system` tenant. They are tenant settings (`dcr`, `cimd`) in the admin API, the
console's tenant settings and the declarative configuration. [MCP.md](MCP.md) shows
the integrator side for MCP clients.

**Dynamic client registration** (RFC 7591/7592, setting `dcr`):

| Field | Default | Meaning |
|---|---|---|
| `policy` | `disabled` | `disabled`: `/register` answers 404 and discovery has no `registration_endpoint`. `allow_listed`: registration needs an initial access token. `open`: anyone may register |
| `allowed_redirect_hosts` | empty | Redirect URI hosts accepted under `allow_listed` (host names or IP literals, no scheme, port, path or wildcard; at most 100). Empty = any host the redirect rules allow |
| `allowed_scopes` | empty | Scopes a registered client may request. Empty = `openid profile email address phone`. `admin:*` scopes are never registrable |
| `allowed_resources` | empty | RFC 8707 resource indicators registered clients (and CIMD clients) may be granted |
| `allow_client_credentials` | `false` | Whether registered confidential clients may use `client_credentials` |
| `max_clients` | `1000` | Most dynamically registered clients the tenant may hold (at most 1,000,000) |

- **Initial access tokens** are issued in the console or with
  `POST /api/admin/v1/tenants/{slug}/initial-access-tokens` (scope `admin:clients:write`); the
  value is shown once and stored as a SHA-256 hash. Lifetime: default 24 hours, 1 minute to 365
  days. Uses: 1 to 100,000, or unlimited. A registration refused for its metadata does not use up
  the token. Without a valid token the answer is `401 invalid_token`.
- Registered clients get `consent_mode = required` and PKCE required. The informational URIs
  (`logo_uri`, `client_uri`, `policy_uri`, `tos_uri`) are validated but neither stored nor
  returned. `software_statement` is refused. The RFC 7592 read, replace and delete endpoints
  (`/register/{client_id}`) need the registration access token returned at registration, and
  answer 404 once the policy is disabled again.
- `max_clients` is a soft cap: it is checked before the insert, so concurrent registrations can
  exceed it by the number of requests in flight.
- `/register` and `/register/*` (any method) are in the `auth` rate class.

**Client ID Metadata Documents** (setting `cimd`): a client id that is an `https` URL is resolved
by fetching the JSON document at that URL.

| Field | Default | Meaning |
|---|---|---|
| `policy` | `disabled` | `disabled`: URL client ids are unknown clients, and clients materialised earlier stop working at once. `allow_listed`: only document hosts in `allowed_hosts` (at least one required). `open`: any host |
| `allowed_hosts` | empty | Host names or IP literals (same syntax rules as above) |
| `min_cache_secs`, `max_cache_secs` | `300`, `86400` | Bounds for how long a fetched document is used (the document's `Cache-Control: max-age` clamped to them; 60 to 604,800 seconds, min ≤ max) |

- Documents are fetched through the guarded outbound client: at most 5 KiB, status 200, no
  redirects, at most 16 concurrent fetches per node, and a per-host budget shared by the whole
  installation (the `auth` quota, `rate_limit_auth_per_minute`, keyed by document host whichever
  tenant asks).
- Valid documents are stored as client rows with `registration_source = cimd`; there is no
  separate cache table. A failed fetch is never cached. When a refresh fails transiently (network,
  timeout, 429, 5xx) a row that expired less than `max_cache_secs` ago is served stale; otherwise
  the request fails with `503 temporarily_unavailable`.
- CIMD clients get their allowed resources from the tenant's `dcr.allowed_resources`.

Since 1.5.0 dynamic and CIMD clients may publish their `private_key_jwt` keys at a `jwks_uri`
instead of sending them inline (see [Client key set URLs](#client-key-set-urls-jwks_uri)). Before
1.5.0 a registration request with `jwks_uri` was refused with `invalid_client_metadata` and a
metadata document with `jwks_uri` was invalid.

### Client key set URLs (`jwks_uri`)

A `private_key_jwt` client has either an inline `jwks` or a `jwks_uri`, never both (RFC 7591 §2).
The URL is an absolute `https` URL without userinfo or fragment. Administrators (console, admin
API, configuration file) may also enter `http://localhost` or a loopback address, and metadata
documents may in development mode; plain http is only ever fetched in development mode. Dynamic
registration accepts https only.

- **Fetching.** The key set is fetched when the client authenticates at the token, PAR,
  introspection or revocation endpoint, never on the front channel. It goes through the same
  outbound client as every other fetch: private, loopback, link-local and metadata addresses are
  refused (open specific ranges with `outbound_allow_cidrs`), redirects are not followed, the
  body is capped at 64 KiB and the request at 5 seconds. The `Content-Type` is not checked; a
  document that is not a JWK Set or that contains private key members is refused.
- **Caching.** The set is cached per URL for its `Cache-Control: max-age`, clamped to 5 minutes to
  24 hours (1 hour without one). An assertion whose `kid` is not in the cached set refetches the
  set at most once a minute per URL, so key rotation is picked up and random `kid`s cannot turn
  into a flood of requests.
- **Failures.** When a refetch fails, the last good set is still used for up to an hour after it
  went stale. After a failed fetch the URL is not tried again for 30 seconds. A client whose set
  cannot be obtained gets `invalid_client` (401), never a server error. Fetch failures are logged
  at debug level with the URL host only.
- **Several instances.** The cache lives in each AnvilID process. Behind a load balancer every
  instance fetches and caches the set on its own, so after a rotation an instance may need its own
  refresh (one per minute at most) before it accepts the new key, and the key server sees one
  fetch per instance per cache lifetime. Keep the old key published until every instance has
  picked up the new one (the refresh happens on the first assertion with the new `kid`).

## Deploying with Helm or Compose

- [`deploy/README.md`](https://github.com/specianic/anvil-id/blob/main/deploy/README.md): overview, zero-config container, Docker Compose with
  Postgres, the observability overlay.
- [`deploy/helm/anvilid/README.md`](https://github.com/specianic/anvil-id/blob/main/deploy/helm/anvilid/README.md): the Helm chart.
  `database.type` is `sqlite` (one replica, persistent volume) or `postgres` (several replicas,
  database URL and KEK from an existing Secret). The chart refuses to render unsafe combinations:
  SQLite with more than one replica or an HPA, several replicas without `redis.url` (unless
  `redis.acknowledgePerNodeLimits=true`), and a termination grace period not longer than the
  drain.

## Declarative tenant configuration

`anvilid tenant export|plan|apply` and the matching admin API routes keep a tenant's
configuration (settings, static clients, connections, branding, roles, attributes, email
templates, SMTP, webhooks) in a versioned YAML document: [CONFIG-YAML.md](CONFIG-YAML.md).
Organizations and everything they own are not part of it (1.0).

## User import and export

Moving users in and out of AnvilID is described in [IMPORT-EXPORT.md](IMPORT-EXPORT.md). This is
the operator's summary.

**Commands.** Both read the server's configuration and can run next to a running server:

```sh
anvilid users import users.ndjson --tenant default --source legacy-app --dry-run
anvilid users import users.ndjson --tenant default --source legacy-app
anvilid users export --tenant default --out users.ndjson
anvilid users export --tenant default --user <UUID> --gdpr --out subject.json
```

**Batching.** `users import` reads the file line by line and imports 1,000 records per batch,
so files of any size use bounded memory. Each batch is one `users_imported` audit event. The
management API route (`POST /api/admin/v1/tenants/{slug}/users/import`) takes one batch per
request: at most 1,000 records and 1 MiB, with scope `admin:users:write`. Do a dry run first
(`--dry-run`, or `dry_run=true`), and run the same file again after fixing rejected lines.
Records that were already imported report `unchanged`. `users export` and the bulk API export
read the users 100 at a time and stream them out.

**Scopes.** The export routes need `admin:users:export` or `admin:write`. Neither `admin:read`
nor `admin:users:write` grants export. Give `admin:users:export` only to the clients that
really need it. Firebase hash profiles need `admin:settings:write`.

**Audit events.**

| Event | When | Details |
| --- | --- | --- |
| `users_imported` | Every import batch, dry runs included | counts per outcome, `weak`, `dry_run`, `source` |
| `user_created` / `user_updated` | Every user an import created or changed | reason `imported` |
| `password_profile_created` / `password_profile_deleted` | Firebase hash profiles | name and kind |
| `user_exported` | Every export (CLI and API) | `mode` (`single`, `gdpr`, `bulk`), `count`, `include_password_hashes` |

Watch for `user_exported` with `include_password_hashes: true`: such an export can only come from
the command line on the server's host.

**File permissions.** `users export --out` creates the file with mode 0600, and tightens an
existing file to 0600. Exports hold personal data, and with `--include-password-hashes` they
hold password hashes. Keep them on encrypted storage, out of shared directories and backups that
other people can read, and delete them when they are no longer needed. Without `--out` the export
goes to stdout. Redirect it into a file that only you can read (`umask 077` first). Import files
contain password hashes as well: delete them once the import is done.

## Configuration keys added in 1.0

| Key | Environment | Flag | Default | Meaning |
|---|---|---|---|---|
| `saml_experimental` | `ANVILID_SAML_EXPERIMENTAL` | `--saml-experimental` | `false` | Turns on SAML 2.0 organization connections. Experimental: see [SAML (experimental)](#saml-experimental) |
| `domain_verification_resolvers` | `ANVILID_DOMAIN_VERIFICATION_RESOLVERS` | `--domain-verification-resolvers` | empty | DNS servers for domain verification TXT lookups: a list of `ip`, `ip:port` or `[ipv6]:port` (port 53 by default). Empty = the system resolver configuration |

`config show` prints `saml_experimental` as `true`/`false` and the resolvers as a list, or
`<system>` when none are set. A resolver entry that is not an IP address or IP:port (host names,
CIDRs, URLs, port 0) stops startup with `domain_verification_resolvers: entry N is not an IP
address or IP:port`; the value is never echoed. Organizations, domains and routing are tenant
data, managed through the admin API and the console, not through configuration keys.

## SAML (experimental)

SAML 2.0 connections are off unless `saml_experimental = true`. With the flag on, `anvilid serve`
logs a warning that SAML 2.0 is experimental and `anvilid config validate` prints it. With the flag
off, every SAML route answers 404, SAML connections cannot be created, imported, enabled or
changed (they can still be disabled and deleted), and domains routed to a SAML connection are not
routed. Turning the flag off is therefore a safe way to stop all SAML sign-ins at once.

SAML adds no background job and no new outbound destinations at sign-in: the browser carries the
request to the IdP and the response back. The only server-side fetch is an IdP metadata import
from a URL, which goes through the guarded outbound client ([Outbound requests](#outbound-requests)),
at most 1 MiB. The assertion replay guard lives in the database, so it holds across nodes.
The supported profile and its limits are in [SAML.md](SAML.md).

## Domain verification and the daily re-check

Organizations verify email domains with a DNS TXT record at `_anvilid-challenge.{domain}`
([ORGANIZATIONS.md](ORGANIZATIONS.md#domain-verification)). The lookup:

- goes to `domain_verification_resolvers` (UDP and TCP on the configured port) or, when that is
  empty, to the system resolver configuration (`/etc/resolv.conf`);
- queries the absolute name only (no search domains, `ndots` 0, no hosts file);
- has no cache: positive and negative answers are never reused, so a newly published record is seen
  on the next check (your resolvers may still cache it for its TTL);
- is bounded: 2 s per attempt, 2 attempts, 5 s overall;
- treats every failure (no record, wrong value, timeout, SERVFAIL, refused) as "not verified", and
  the admin API gives one identical answer for all of them. Queried names are logged at debug level
  only.

DNS servers are operator infrastructure, like Redis or SMTP: they are not subject to the outbound
HTTP policy and may be on private addresses. If the host has no readable resolver configuration
and no resolvers are configured, the server still starts, logs a warning, and every verification
fails until you set `domain_verification_resolvers`. Explicitly configured resolvers that cannot be
set up stop startup.

**Re-check job.** Every node schedules the `domain_recheck` job every 24 hours; a database lease
(`job_lease`) lets one node run it at a time, and its runs are counted in
`anvil_jobs_runs_total{job}`. Each run re-checks, in batches across all tenants, the verified
domains not checked in the last 23 hours:

- a passing check clears any failure streak;
- a failing check starts a streak (`failing_since`); routing and email trust keep working;
- once the streak is **7 days** old, the domain returns to `pending`, audited as
  `org_domain_unverified` with the system actor, and the `organization.domain_unverified` webhook
  is sent. Routing for that domain stops until the organization verifies it again.

A storage error on one domain is reported and the run continues with the next one. If your DNS is
unreachable for more than a week, every verified domain eventually becomes pending, so monitor the
job: each run that checked something logs one `domain re-check ran` line with the counts
(`checked`, `passed`, `failed`, `unverified`), and every unverification is an
`org_domain_unverified` audit event.

## Configuration keys added in 1.1

| Key | Environment | Flag | Default | Meaning |
|---|---|---|---|---|
| `seed` | `ANVILID_SEED` | `--seed` | unset | Seed file or directory applied on every start, before the listener binds. See [Seeding on start](#seeding-on-start) |
| `dev_mailbox` | `ANVILID_DEV_MAILBOX` | `--dev-mailbox` | `false` | Capture all outgoing email in an in-memory mailbox instead of sending it. Only allowed on a development public URL. See [Development mailbox](#development-mailbox) |
| `admin_client_id` | `ANVILID_ADMIN_CLIENT_ID` | `--admin-client-id` | unset | Client id of the automation admin client in the system tenant. See [Automation admin client](#automation-admin-client) |
| `admin_client_secret` | `ANVILID_ADMIN_CLIENT_SECRET` | none (secret: environment or config file only) | unset | Secret of the automation admin client, 32 to 512 characters, no whitespace. `config show` prints `***` |
| `admin_client_secret_file` | `ANVILID_ADMIN_CLIENT_SECRET_FILE` | `--admin-client-secret-file` | unset | Path of a file holding that secret instead (one trailing newline is stripped). Use either this or `admin_client_secret`, not both |

Startup refuses inconsistent settings and names the key, never the value:

- `dev_mailbox` with a public URL that is not a development URL: `invalid configuration:
  dev_mailbox: requires a development public URL (http on localhost, 127.0.0.1 or [::1])`.
  `insecure_http = true` does not make another host name a development URL.
- `admin_client_secret` or `admin_client_secret_file` without `admin_client_id` (the error names
  `admin_client_id`), `admin_client_id` without a secret (the error names `admin_client_secret`),
  and both secret keys at once.

Empty values count as unset.

## Seeding on start

`ANVILID_SEED` points at a file or a directory that turns a fresh installation into one with
tenants, clients and users, with no clicks. It is meant for development, test and CI instances,
and for provisioning that should live next to the deployment. Seeding uses the same code as
`anvilid config apply` ([Declarative tenant configuration](CONFIG-YAML.md)) and `anvilid users
import` ([Importing and exporting users](IMPORT-EXPORT.md)). There is no second format.

**Layout.** A directory may contain:

| Entry | Meaning |
|---|---|
| `*.yaml`, `*.yml` | Tenant configuration documents (`kind: TenantConfig`, the format of `anvilid config export`) |
| `<slug>.ndjson`, `<slug>.users.ndjson` | Users for tenant `<slug>`, in the user import format, one JSON object per line |
| `*.md` and dotfiles | Ignored, so a seed directory can carry a README |

Any other file, and any subdirectory, stops startup with an error that names it. YAML documents
are applied first, then the user files, each group sorted by file name. A single file path works
as well. [`examples/seed`](https://github.com/specianic/anvil-id/tree/main/examples/seed) is a
complete seed directory (six example clients and a test user).

**Order and idempotency.** The seed runs on every start: after the database migrations and the
[automation admin client](#automation-admin-client), before the signing keys are checked and before
the listener binds. Requests are therefore only served once the seed has been applied.

- Documents are applied without pruning: resources the document declares are created or set back
  to the document's values, and resources it does not mention are left alone. Changes made in the
  console to something the seed declares are reverted at the next start.
- Users are imported without updating: a new user is created, an existing user is never changed.
  A record whose user already exists counts as `unchanged` when it matches (including the
  plaintext password, which is checked against the stored hash) and as `conflict` otherwise.
  Conflicts are logged as warnings and do not stop startup.
- A second start with the same seed changes nothing. The summary line in the log shows what
  happened: `seed: N documents (M changes), K users (C created, U unchanged, X conflict)`.

**Failure policy.** Every seed error stops startup with a non-zero exit before the port opens
(the error starts with `seed failed`):

- a document that does not parse or validate (the error names the file), an unknown file;
- a `{env: NAME}` reference whose variable is not set, or a `{file: path}` that cannot be read;
- a confidential client using `client_secret_basic` or `client_secret_post` without a secret in
  the seed. Seeds must be self-contained, so `{configured: true}` is refused too, and the server
  never generates (and prints) a secret for a seed;
- a rejected user record (`line N: reason`, with the reason codes of the user import).

Secret references are resolved and checked for every file before anything is written. A later
error (for example a rejected user) can leave earlier documents applied; fix the seed and start
again, which is safe because seeding is idempotent.

**Several nodes on Postgres.** The seed runs under the database lease `seed` (10 minute lease),
so one node applies it at a time. A node that finds the lease taken retries until it is free and
then applies the seed itself, which finds nothing left to change. If the lease is still held after
120 seconds, startup stops with an error saying that another node is seeding.

**Plaintext passwords.** User files may use the `plaintext` password scheme for test fixtures
(`{"scheme": "plaintext", "password": "..."}`). AnvilID hashes the password with its own Argon2id
hasher and stores only the hash. The scheme is accepted only when the public URL is a development
URL (`http://localhost`, `http://127.0.0.1` or `http://[::1]`). On any other public URL the record
is rejected with `plaintext_not_allowed` and startup stops. For real users, import existing hashes
instead ([Importing and exporting users](IMPORT-EXPORT.md)).

**Containers.** The image runs as a nonroot user: mount the seed read-only and make it readable by
others (`chmod -R o+rX seed/`), for example
`docker run -v "$PWD/seed:/seed:ro" -e ANVILID_SEED=/seed ...`. Pass the variables the seed
references (`{env: NAME}`) into the container by name.

## Admin API clients

An admin API client is a confidential client in the system tenant that gets access tokens with the
`client_credentials` grant and calls the [admin API](reference.md) with them: provisioning scripts,
CI jobs and test suites. Its scopes decide what it may do.
**A client with `admin:write` is a full system administrator**; give a script only the scopes it
needs.

**In the console** (system tenant, signed in as an administrator whose token has `admin:write`):

1. Switch to the system tenant and open **Security → Admin API access**. Application tenants do not
   show this page.
2. Choose **Create admin API client**, give it a name and pick the scopes: **Full administration**
   (`admin:read admin:write`), **Read only** (`admin:read`), or **Choose scopes** for a list of the
   individual admin scopes with their descriptions.
3. The secret is shown **once**, with a copy button. Store it in your secret store or CI secret
   store now: when you leave the page it cannot be shown again (AnvilID keeps only a hash).
4. The page also shows a ready token request with the new client id and a `$CLIENT_SECRET`
   placeholder instead of the secret:

```sh
curl -u "<client_id>:$CLIENT_SECRET" \
  -d grant_type=client_credentials -d "scope=admin:read" \
  https://id.example.com/t/system/token
```

The page lists the admin API clients of the system tenant. The console's own client
(`anvil-console`) is not listed. Each row can be:

- **rotated**: a new secret is shown once. The old secret is refused at once (`401
  invalid_client`); access tokens issued before the rotation stay valid until they expire.
- **deleted** after a confirmation. The admin API refuses the client's access tokens at once.

Creating, rotating and deleting need `admin:write`; without it the buttons are disabled with the
hint "Needs the admin:write scope". Each change is audited as `client_created`,
`client_secret_rotated` or `client_deleted` in the system tenant.

**Through the admin API**, the same client is a `POST /api/admin/v1/tenants/system/clients` with
an `admin:write` token:

```json
{
  "name": "provisioning",
  "client_type": "confidential",
  "auth_method": "client_secret_basic",
  "grant_types": ["client_credentials"],
  "redirect_uris": [],
  "scopes": ["admin:read"]
}
```

The response carries the secret once. `POST .../clients/{client_id}/secret` rotates it and
`DELETE .../clients/{client_id}` deletes the client.

**When to use the environment client instead.** For unattended setups where nobody opens the
console first, such as a CI job that starts its own AnvilID or a container that must come up ready
for automation, configure the [automation admin client](#automation-admin-client) through the
environment. It exists before the port opens and needs no setup link.

## Automation admin client

Setting `ANVILID_ADMIN_CLIENT_ID` and `ANVILID_ADMIN_CLIENT_SECRET` (or
`ANVILID_ADMIN_CLIENT_SECRET_FILE`) gives automation a client for the admin API without going
through the setup link: CI jobs, provisioning scripts and test suites. For a long-lived instance
where an administrator can open the console, [creating the client there](#admin-api-clients) is
simpler. On every start, before the
listener binds, `anvilid serve` makes sure a client with that id exists in the system tenant:

- confidential, `client_secret_basic`, grant `client_credentials` only, no redirect URIs;
- scopes `admin:read admin:write`;
- tokens from `{public_url}/t/system/token`:

```sh
curl -u "$ANVILID_ADMIN_CLIENT_ID:$ANVILID_ADMIN_CLIENT_SECRET" \
  -d grant_type=client_credentials -d "scope=admin:read admin:write" \
  http://localhost:8080/t/system/token
```

**This client is a full system administrator.** Treat its secret like any other administrator
credential: keep it in your secret store, prefer the `_FILE` variant in containers and
orchestrators, and never commit it. The secret is never logged; `anvilid config show` prints
`***`, and there is deliberately no command-line flag for the secret itself (only for the file
path). AnvilID stores only a hash of it.

**Validation.** The id must be a valid client id and must not be `anvil-console` (the console's
own client). The secret must be 32 to 512 characters without whitespace. A secret file has one
trailing newline stripped; a file that cannot be read stops startup with an error naming
`admin_client_secret_file`, the path and the error kind, never the contents. Any refusal exits
non-zero before the port opens and names the key.

**Read-only elsewhere.** The environment is the source of truth for this client. The console lists
it on **Security → Admin API access** and on its client page as "Managed by the environment" and
offers no changes; the admin API refuses changes to it (see the table below). Tenant export leaves
it out and a prune never deletes it.

**Lifecycle.** Each start logs one line, `admin client <id>: created`, `unchanged`,
`secret rotated` or `reconciled`, and audits every change with the reason `environment`:

| Situation | Result | Audit event |
|---|---|---|
| No client with that id | created | `client_created` |
| Same secret, same shape | unchanged | none |
| Different secret | the stored hash is replaced | `client_secret_rotated` |
| Change, secret rotation or deletion through the console or the admin API while the variables are set | **refused** with `409` (since 1.2.0, see [Upgrading](UPGRADING.md#111-to-120)): "this admin client is managed by the environment (ANVILID_ADMIN_CLIENT_ID): change its secret there and restart; unset the variables to manage it here". A tenant document that names the client is refused as well | none |
| Scopes or other updatable settings changed by other means (an older binary, the database directly) | set back at start | `client_updated` (with the field names) |
| A system-tenant client with that id but another shape (redirect URIs, other grants, public, another authentication method) | **refused**: startup stops, the client is left unchanged | none |

- **Rotation:** change the secret and restart. The old secret is refused at once (`401
  invalid_client`). Access tokens issued before the restart stay valid until they expire.
- **Setup clients:** if `admin_client_id` equals the id of an existing management client created
  on the setup page (`mgmt-...`), that client has the same shape: it is taken over and its secret
  is replaced by the configured one (audited as `client_secret_rotated`, reason `environment`).
  Whoever used the old secret loses access.
- **Removing it:** unset the variables and restart. The client stays in place but is now an
  ordinary admin API client: delete it in **Security → Admin API access** or through the admin API
  when it is no longer needed.
- The setup link and first administrator work as before. The automation client is an addition,
  not a replacement for the setup page.

## Development mailbox

With `dev_mailbox = true` AnvilID sends no email at all. Every message (sign-in codes, magic links,
verification and recovery mails, invitations) is captured in memory and shown on a page and a JSON
API, so tests and developers can read them without an SMTP server.

- **Development URLs only.** The key is refused unless the public URL is a development URL (http
  on localhost, 127.0.0.1 or [::1]). Startup logs a warning while it is on.
- **Replaces SMTP.** The mailbox is the only mail transport: neither `smtp_url` nor a tenant's own
  SMTP settings are used (a warning is logged when `smtp_url` is set as well).
- **Bounded and temporary.** It keeps the newest 500 messages (oldest dropped first), in the
  memory of the process. Everything is lost on restart. Each node has its own mailbox.
- **Tenant-scoped.** Each tenant sees only its own mail. Mail without a tenant (the console's SMTP
  test) never goes to the mailbox.
- **Asynchronous.** Mail goes through the outbox, which the background worker polls every 2
  seconds. A message appears a moment after the action that sends it: poll for it (up to about 10
  seconds) rather than reading once.

Routes, relative to the tenant (`/t/{slug}/dev/mailbox...` for path tenants, `/dev/mailbox...`
for the default tenant); when the key is off they do not exist (404):

| Method | Path | Answer |
|---|---|---|
| GET | `/dev/mailbox[?to=]` | HTML page, newest first: time, recipient, subject, template, codes, links and the text part (the HTML part is never rendered). Refreshes every 5 seconds |
| GET | `/dev/mailbox/api/messages[?to=]` | `{"messages": [{id, received_at, to, subject, template, text, links, codes}]}`, newest first |
| GET | `/dev/mailbox/api/messages/latest[?to=]` | One message object, or `404` `application/problem+json` when there is none |
| DELETE | `/dev/mailbox/api/messages` | `{"deleted": n}` (this tenant's messages only) |

`to` matches the bare address case-insensitively. `received_at` is RFC 3339. `codes` holds the
one-time code of code mails, `links` the mail's link first and then every http(s) URL in the text.
Responses are `Cache-Control: no-store`.

**Keep it off the network.** The mailbox has no authentication: anyone who reaches it reads every
sign-in code and recovery link, and can take over any account on the instance. Listen on
`127.0.0.1` (the default for the binary), and in containers publish the port on the loopback
interface only (`-p 127.0.0.1:8080:8080`). Do not run it on a shared host or expose it to a LAN.

## anvilid dev

`anvilid dev` starts a ready-to-use development instance with one command: the normal server
(the same code as `anvilid serve`) on `http://localhost:8080`, a fresh SQLite database in a
temporary directory, an app client, a verified test user, an automation admin client and the
development mailbox. Once the listener is bound it prints everything needed to connect an app:

```text
AnvilID development instance is ready
Issuer: http://localhost:8080
Discovery: http://localhost:8080/.well-known/openid-configuration
Client ID: dev-app
Client secret: <random>
Redirect URIs: http://localhost:3000/callback http://localhost:3000/api/auth/callback/anvilid http://localhost:5173/callback http://localhost:8000/callback http://localhost:8081/login/oauth2/code/anvilid http://localhost:8082/callback http://localhost:8083/callback
User email: dev@example.com
User password: <random>
Admin client ID: dev-admin
Admin client secret: <random>
Admin token endpoint: http://localhost:8080/t/system/token
Mailbox: http://localhost:8080/dev/mailbox
Data directory: /tmp/anvilid-dev-<uuid> (deleted on exit)
Listening: 127.0.0.1:8080
Note: login rate limit raised to 1200 requests per minute for development
Note: passwords are checked against the HIBP range API; pass --breach-check off to work offline
```

The block goes to stdout as one write (stdout also carries the audit log lines; logs go to
stderr). Every line is `Key: value`, so scripts can read it. The `Note:` lines appear only when
they apply. Secrets are random per run unless given.

| Flag | Default | Meaning |
|---|---|---|
| `--port <PORT>` | `8080` | Port of the issuer `http://localhost:<port>` and of the listener `127.0.0.1:<port>` |
| `--data <DIR>` | a new temporary directory | Keep the data in `DIR` (same as `--data-dir`) |
| `--redirect-uri <URI>` | the seven URIs above | Redirect URI of the app, exact match. Repeatable; replaces the defaults |
| `--client-id <ID>` | `dev-app` | Client id of the app |
| `--client-secret <SECRET>` | random | Client secret of the app |
| `--user-email <EMAIL>` | `dev@example.com` | Email of the verified test user ("Dev User") |
| `--user-password <PASSWORD>` | random | Password of the test user |
| `--admin-client-id <ID>` | `dev-admin` | Id of the automation admin client (random secret, or `--admin-client-secret-file`) |
| `--seed <PATH>` | none | An additional [seed](#seeding-on-start), applied after the dev items |

Every `serve` flag is accepted as well (`--breach-check off`, `--listen`, ...). `dev-app` is a
confidential `client_secret_basic` web client with `authorization_code` and `refresh_token`, PKCE
required, `consent_mode: skip_first_party`, scopes `openid profile email offline_access`, and the
root of each redirect URI's origin as post-logout redirect URI. The test user's password uses the
plaintext import scheme (development URLs only).

Rules:

- `--public-url` must be a development URL. Anything else exits non-zero before the data
  directory or the port is created.
- A configured `database_url` is refused: `anvilid dev` always uses its own SQLite database.
- The auth rate limit is raised to 1200 requests per minute only when none is configured.
- If an automation admin client is configured through the environment or the config file and no
  admin flag is given, that client is used instead of `dev-admin`.
- The setup URL is logged as on any fresh installation, if you also want a console administrator.

**Data directory.** Without `--data` the directory is created under the system temporary
directory, its path is printed on stderr (`anvilid dev: data directory <path> (deleted on exit)`),
and it is removed on a normal exit (Ctrl-C or SIGTERM: `anvilid dev: removed <path>`). A crash can
leave it behind; the printed path tells you what to delete. With `--data DIR` the directory is
kept, and the generated credentials are stored in `DIR/dev-credentials.json` (mode 0600) and
reused on the next run, so the printed values keep working. A different `--user-password` for a
user that was already created is refused (the user import never changes an existing user). Each
start re-applies the dev tenant document to the `default` tenant, so `dev-app` is reconciled and
settings of the `default` tenant changed in the console return to their defaults.

**In a container.** Listen on all interfaces inside the container and publish the port on the
host's loopback only:

```sh
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/specianic/anvil-id:1.5.0 \
  dev --listen 0.0.0.0:8080
```

The printed block then ends with `Note: listening on all interfaces; publish the port on 127.0.0.1
only`. Use the same port inside and outside the container, because the issuer is
`http://localhost:<port>`.

## Limitations in 0.4

- **KEK rotation is not supported** (see [Key rotation](#key-rotation)).
- `jwks_uri` is not accepted for dynamic or CIMD clients (inline `jwks` only). Lifted in 1.5.0.
- Without Redis, rate limits are per node.

## Limitations in 1.0

- The 0.4 limitations above still apply.
- SAML 2.0 is experimental and off by default ([SAML.md](SAML.md)).
- The domain re-check interval (24 hours) and grace period (7 days) are fixed.
- Tenant-restricted system administrators (system roles limited to some tenants) are planned for a
  later 1.x release.
