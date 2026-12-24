# Upgrading AnvilID

AnvilID migrates its database automatically when `anvilid serve` starts (turn this off with
`--no-migrate` and run `anvilid migrate` yourself). Migrations are forward-only. Back up the
database and the key-encryption key (KEK) before every upgrade; a downgrade means restoring that
backup.

**Upgrading to 1.6.0:**

- From **1.5.0**: see [1.5.0 to 1.6.0](#150-to-160). There is no migration. Authenticator-app
  sign-in for people without a password is on by default, and a node that already sets
  `otel_endpoint` now also sends logs and metrics to the collector. Turn either off first if you
  do not want it.
- From **1.4.0** or older: also read the sections for 1.5.0 and earlier below.

**Upgrading to 1.5.0:**

- From **1.4.0**: see [1.4.0 to 1.5.0](#140-to-150). One additive migration. Two new end-user
  features are on by default: self-service account deletion and recovery codes for passkey-only
  users. Turn them off first if your users must not have them.
- From **1.3.0** or older: also read the sections for 1.4.0 and earlier below.

**Upgrading to 1.4.0:**

- From **1.3.0**: see [1.3.0 to 1.4.0](#130-to-140). There is no migration. The admin API gains two
  additive operations and new audit actions.
- From **1.2.0** or older: also read the sections for 1.3.0 and earlier below.

**Upgrading to 1.3.0:**

- From **1.2.0**: see [1.2.0 to 1.3.0](#120-to-130). There is no migration. The console and the
  end-user pages are reworded and rearranged; the admin API gains two additive operations.
- From **1.1.1** or older: also read the sections for 1.2.0 and earlier below. You can start 1.3.0
  directly; it applies every older migration.

**Upgrading to 1.2.0:**

- From **1.1.1**: see [1.1.1 to 1.2.0](#111-to-120). There is no migration. One behaviour change:
  the environment admin client (`ANVILID_ADMIN_CLIENT_ID`) can no longer be changed through the
  console or the admin API.
- From **1.1.0** or **1.0.0**: also read [1.1.0 to 1.1.1](#110-to-111) (and [1.0 to 1.1](#10-to-11)).
  You can start 1.2.0 directly; it applies the 1.1.1 migration.
- From anything older: see the 1.0.0 steps below, then read every section from 1.0 on.

**Upgrading to 1.1.1:**

- From **1.1.0**: see [1.1.0 to 1.1.1](#110-to-111). One additive migration per backend; every
  existing client keeps issuing the same ID tokens.
- From **1.0.0**: read [1.0 to 1.1](#10-to-11) and [1.1.0 to 1.1.1](#110-to-111). You can start
  1.1.1 directly; it applies the migration.
- From anything older: upgrade to 1.0.0 first as described below (or start 1.1.1 directly; it
  applies the same migrations), then read both sections.

**Upgrading to 1.1.0:**

- From **1.0.0**: see [1.0 to 1.1](#10-to-11). Nothing in the database changes, and an instance
  that sets none of the new keys behaves as 1.0.0 did.
- From anything older: upgrade to 1.0.0 first as described below (or start 1.1.0 directly; it
  applies the same migrations), then read [1.0 to 1.1](#10-to-11).

**Upgrading to 1.0.0:**

- From **1.0.0-rc.4**: see [1.0.0-rc.4 to 1.0.0](#100-rc4-to-100). Nothing in the database changes.
- From an earlier **1.0 prerelease**: follow [1.0.0-beta.1 to 1.0](#100-beta1-to-10) (if you ran
  beta.1) and [1.0.0-rc.3 to 1.0.0-rc.4](#100-rc3-to-100-rc4).
- From **0.2.0** (or 0.1.0): 0.3 and 0.4 were never published as releases, so you go straight to
  1.0.0. Read [0.2 to 0.3](#02-to-03), [0.3 to 0.4](#03-to-04), [0.4 to 1.0](#04-to-10) and
  [1.0.0-rc.3 to 1.0.0-rc.4](#100-rc3-to-100-rc4) for what changes. On first start 1.0.0 applies
  all their migrations in order, automatically. The CI upgrade tests build a populated 0.1 and 0.2
  database on each backend and migrate it to the 1.0 schema. Back up first, and stop every old node
  before you start a 1.0.0 node.

## 0.1 to 0.2

The upgrade is automatic and keeps all data. Users, password hashes, clients, signing keys,
sessions, refresh tokens and pending authorization codes survive. The new tables (passkeys and TOTP
in `credential`, `recovery_code`, `consent_grant`, `access_token`, `audit_event`, `email_template`,
`smtp_settings`, `job_lease`) start empty. The new client and tenant columns get defaults that keep
0.1 behaviour, with one exception: consent. 0.1 had no consent screen. In 0.2 existing clients
default to `consent_mode = required`, so users see the screen once per client. To keep the 0.1
behaviour for your own applications, set `consent_mode` to `skip_first_party` through the admin API
or the console.

None of the 0.2 migrations is destructive, so no `--allow-destructive-migrations` flag is needed.
The CI upgrade tests (`crates/anvil-storage-*/tests/upgrade.rs`) build a 0.1 database, upgrade it
and run the full storage contract suite on the result.

**Stop every 0.1 node before you start a 0.2 node.** A rolling upgrade with 0.1 and 0.2 binaries
on the same database is not supported. 0.2 changes the `credential` table (new primary key and
columns). A 0.1 binary still running against the upgraded schema cannot write passwords there, so
registration, password recovery and the setup page fail on those nodes.

**SQLite:** there is no cross-process migration lock. `anvilid serve` holds an exclusive lock on
`{data_dir}/serve.lock`, so a second `serve` on the same data directory refuses to start. Do not run
`anvilid migrate` against a database that another process is using.

**Postgres:** migrations run under sqlx's advisory lock. Nodes that start at the same time wait
for each other, and each migration is applied once.

After the upgrade:

- The admin console is at `/console/`. Sign in as an administrator (a user of the `system`
  tenant, such as the first administrator created by the setup page).
- Rate limiting is on by default. Behind a reverse proxy, set `trusted_proxies` to the proxy
  addresses. Without it every request seems to come from the proxy and all users share one quota.
  `anvilid config show` lists the new keys (`trusted_proxies`, `trusted_proxy_header`,
  `rate_limit_*`, `key_rotation_days`, `audit_retention_days`).
- Signing keys now rotate automatically every 90 days. The current key stays published until
  tokens signed with it have expired. `anvilid keys rotate --immediate` rotates at once.
- Audit events go to the database and to stdout as one JSON object per line.

## 0.2 to 0.3

**Back up first.** Stop AnvilID, then copy the database (for SQLite, the whole data directory) and
the KEK. The KEK now also seals upstream connection secrets; without it they cannot be opened.

### Migrations

The upgrade is automatic and keeps all data. There are two migrations per backend, each applied in
a single transaction:

- **SQLite:** `0005_release_0_3`. It rebuilds the `flow`, `self_service_token` and `email_template`
  tables to widen their `kind` checks (new values `logout`, `email_change`, `login_code`,
  `email_changed`). Each rebuild creates the new table, copies every row, drops the old table and
  recreates its indexes. No other table references these three, so nothing cascades. The rebuilds
  are reviewed as non-destructive, and a failure rolls the whole migration back.
  Then `0006_release_0_3_logout_issuer`, which only adds a column (below).
- **Postgres:** `0004_release_0_3`. It swaps the same three CHECK constraints in place and only
  adds columns, tables and constraints. Then `0005_release_0_3_logout_issuer`, which only adds a
  column.

None of these migrations is destructive, so no `--allow-destructive-migrations` flag is needed. They add
the tables `connection`, `identity_link`, `rp_session`, `logout_delivery`, `branding` and
`branding_logo` (Postgres also `branding_draft`), the client columns `post_logout_redirect_uris`,
`backchannel_logout_uri`, `backchannel_logout_session_required`, `allowed_resources` and
`mfa_policy`, and a `resource` column on authorization codes, token families and opaque access
tokens, and the nullable `issuer` column on `rp_session` and `logout_delivery` (the issuer each
application signed in through, used as the back-channel logout token's `iss`). The CI upgrade tests build a 0.2 database, upgrade it, compare every row and run the full
storage contract suite on the result.

Stop every 0.2 node before you start a 0.3 node. Running 0.2 and 0.3 binaries against the same
database is not tested.

### Defaults after the upgrade

Existing tenants and clients behave as in 0.2 until you change something:

| Setting | Default | Effect |
|---|---|---|
| MFA policy (tenant `mfa_policy`) | `optional` | As in 0.2: users who enrolled TOTP are asked for it; nobody is forced to enrol. Clients have no policy of their own (`mfa_policy` unset) |
| Email code and magic link (`email_otp`, `magic_link`) | off | Not offered. They can be turned on only when SMTP is configured |
| Auto-link (`auto_link`) | on | Matters only once you add upstream connections: a trusted, verified upstream email that matches a verified local account links automatically. Turn it off to always ask the user to confirm |
| Upstream registration (`upstream_registration`) | unset | Follows the tenant's registration mode |
| Default language (`default_locale`) | `en` | |
| Consent | unchanged | Saved consent grants stay valid |
| Client logout and resources | empty | No post-logout redirect URIs, no back-channel URI, no allowed resources |

No upstream connections exist after the upgrade, so the sign-in page looks as before.

### New configuration keys

- `outbound_allow_cidrs` (`ANVILID_OUTBOUND_ALLOW_CIDRS`): destinations the outbound HTTP client
  may reach although they are in a private or reserved range. Default: loopback in development
  mode, none otherwise.
- `outbound_ca_file` (`ANVILID_OUTBOUND_CA_FILE`): extra PEM root certificates for outbound TLS,
  for example a private CA.

All outbound HTTP now goes through one guarded client: upstream identity providers, back-channel
logout, CAPTCHA verification and the breached-password check. It uses https only, refuses private,
loopback, link-local and other reserved addresses, and never follows redirects. **If your
`breach_check_url` points at a server on a private network**, or your applications' back-channel
logout endpoints are internal, add their addresses to `outbound_allow_cidrs`, and their CA to
`outbound_ca_file` if it is not publicly trusted. Plain http is accepted only in development mode.

### Behaviour changes

- **Discovery** now advertises `end_session_endpoint`, `backchannel_logout_supported`,
  `backchannel_logout_session_supported`, `ui_locales_supported`, per-tenant
  `prompt_values_supported` (`create` only when registration is open) and
  `acr_values_supported` (`urn:anvilid:acr:pwd`, `urn:anvilid:acr:mfa`). Client libraries that read
  discovery may start offering logout.
- **Logout:** `/logout` implements RP-initiated logout. Sending `post_logout_redirect_uri` requires
  that the exact URI is registered on the client (`post_logout_redirect_uris`); otherwise the user
  sees an error page. Without a valid `id_token_hint` for the current session the user is asked to
  confirm.
- **`acr_values` and `prompt`:** `acr_values=urn:anvilid:acr:mfa` now asks a single-factor session
  for a second factor (0.2 accepted and ignored it). An essential `acr` that cannot be met returns
  `unmet_authentication_requirements`. `prompt=select_account` shows an account chooser and
  `prompt=create` opens registration.
- **Resource indicators:** `resource` is accepted (and may repeat) at `/authorize` and `/token`.
  A value not in the client's `allowed_resources` is `invalid_target`. Access tokens issued for a
  resource carry that resource as `aud` instead of the client id.
- **UserInfo audience:** UserInfo accepts an access token only when its `aud` contains the calling
  client's id or `{issuer}/userinfo`. Tokens from 0.2, and tokens for clients that request no
  resource, have the client id as `aud` and are unaffected. A token requested only for another
  resource is now `invalid_token` at UserInfo.
- **Languages:** pages follow `ui_locales` and the browser's `Accept-Language` when a catalog for
  that language exists, and fall back to the tenant's `default_locale`, then English. Emails are
  not translated yet.
- **Switching users:** when a second user signs in on a browser that holds another user's session,
  the first session is signed out together with its tokens.
- **`login_hint`** that is an email address now prefills the sign-in form.
- **Everyone signs in again after the upgrade.** Session, flow and upstream cookie names now end
  in a suffix derived from the whole tenant id (the first 16 hex characters of its SHA-256) instead
  of the first 12 hex characters of the tenant UUID. The old suffix was only the tenant's creation
  millisecond, so two tenants created in the same millisecond shared cookie names. Old cookies are
  not read any more: existing browser sessions end, and sign-ins in progress during the upgrade
  start over. Refresh tokens already issued to applications keep working. Old cookies expire with
  the browser session and are harmless.
- **Email code and magic link are independent settings:** `email_otp` offers the 6-digit code and
  `magic_link` the sign-in link; turning on either one offers email sign-in, and the `login_code`
  email carries only the enabled methods. Custom `login_code` templates must guard `code` and
  `link` with `{% if code is defined %}` / `{% if link is defined %}`; an unguarded use is refused
  when the template is saved.
- **Upstream accounts follow `require_verified_email`:** an account created at first upstream
  sign-in from an untrusted or unverified email gets a verification email. When the tenant
  requires a verified email, that account (and any linked account whose email is not verified)
  cannot sign in until the address is verified. A trusted provider asserting a verified email signs
  in at once.
- **Admin API:** new `connections` and `branding` resources use the existing
  `admin:settings:{read|write}` scopes (plus `admin:write` for the `system` tenant). Tokens that
  already hold `admin:settings:write` can manage them.

### What to configure next

- Register `post_logout_redirect_uris` on clients that use RP-initiated logout, and a
  `backchannel_logout_uri` on clients that want back-channel logout.
- Add upstream connections (console: **Social & enterprise login**). Register the redirect URI shown on the
  connection page at the provider, then set the secret. Secrets are write-only.
- Choose the MFA policy and email sign-in options (console: **Sign-in & sign-up**) and, per client,
  an MFA policy override and `allowed_resources`.
- Brand the login pages (console: **Branding**), per tenant or per client.
- Back-channel logout runs on every node; no extra process or setting is needed.

## 0.3 to 0.4

**Back up first.** Stop AnvilID, then copy the database (for SQLite, the whole data directory)
and the KEK. The KEK now also seals webhook secrets. From 0.4 on, `anvilid backup create` makes
online SQLite backups ([OPERATIONS.md](OPERATIONS.md#backup-and-restore-sqlite)).

**Stop every 0.3 node before you start a 0.4 node.** Running 0.3 and 0.4 binaries against the same
database is not tested.

### Migrations

The upgrade is automatic and keeps all data. There is one migration per backend, applied in a
single transaction:

- **SQLite:** `0007_release_0_4`.
- **Postgres:** `0006_release_0_4`.

Both only add tables, columns and indexes (new columns get constant defaults), plus one backfill
(below). Neither is destructive, so no `--allow-destructive-migrations` flag is needed. They add
the tables `role`, `role_assignment`, `attribute_definition`, `webhook_endpoint`,
`webhook_delivery` and `initial_access_token`; the column `attributes` on `user` (a JSON object,
default empty); the client columns `registration_source` (default `static`),
`metadata_expires_at` and `registration_access_token_hash`; and `resources` on `consent_grant`
(default empty). The CI upgrade tests build a 0.3 database, upgrade it, compare every row, check
the backfill and run the full storage contract suite on the result (SQLite also checks that a
restart does not run the backfill twice).

**Administrator backfill.** If the `system` tenant exists, the migration creates its
`administrator` role with the permission `admin:write` and assigns it to **every existing user of
the `system` tenant**. New installations get the same role from the setup page.

### Behaviour changes

- **Console access follows roles.** In 0.3 every user of the `system` tenant got the admin scopes
  the console asked for. In 0.4 the console token's admin scopes are bounded by the user's roles in
  the `system` tenant: `admin:write` covers everything, `admin:read` every read scope, and
  `admin:{resource}:write` also its read scope. Thanks to the backfill, existing system users keep
  full access. **System users you create after the upgrade sign in to the console without any admin
  access** until you assign them a role (console: **Roles**, or
  `PUT /api/admin/v1/tenants/system/users/{user_id}/roles/administrator`). Management clients using
  `client_credentials` are not affected. The last active holder of `admin:write` cannot be removed:
  unassigning, deleting or disabling them, deleting their role or dropping `admin:write` from it is
  refused with `409`. If you lock yourself out anyway, use `anvilid admin recover`
  ([OPERATIONS.md](OPERATIONS.md#admin-access-recovery)).
- **Role and permission claims.** The default claim mapping of every tenant puts a `roles` claim
  in access tokens, ID tokens and UserInfo when the `roles` scope is granted, and a `permissions`
  claim in JWT access tokens (not gated by a scope). Users without roles get neither claim, so
  nothing changes until you create roles. Resource servers that reject unknown claims should allow
  them, or change the mapping (tenant setting `claims`; `null` disables a claim). Opaque access
  tokens and the introspection response carry no role, permission or attribute claims in 0.4.
- **Consent covers resources.** A remembered consent now skips the screen only when it covers
  every requested scope **and** every requested `resource` (RFC 8707). Grants stored by 0.3 have no
  resources, so users of clients that send `resource` see the consent screen once more after the
  upgrade (and `prompt=none` returns `consent_required` until they have). Clients that send no
  `resource` are unaffected.
- **Sessions survive the upgrade.** Cookie names do not change in 0.4, so users stay signed in.
- **Oversized request bodies** now always get `413` (pages, protocol endpoints and the admin API),
  whether the size is declared or streamed. Some routes answered `400` in 0.3.
- **Health aliases.** `/healthz` (liveness) and `/readyz` (readiness) are added next to
  `/health/live` and `/health/ready`. During a drain readiness answers `503 draining`. The probes
  no longer go through tenant resolution or rate limiting.
- **Tenant hosts.** A host that matches no tenant is remembered as a miss for 5 seconds per node,
  so a newly configured custom host can take up to 5 seconds to resolve on each node.
- **MFA `required`.** The enrolment step offers a passkey next to an authenticator app.
- **Logs.** Each request writes one access line (target `anvil_web::access`) with the route
  template, tenant, status, latency and request id. Client IP addresses are no longer logged by the
  rate limiter. Parsers of the 0.3 request log lines need updating.
- **Admin scopes on ordinary clients are refused.** Static clients outside the `system` tenant can
  no longer be created with, or updated to, an `admin` or `admin:*` scope (`422` on `scopes`, also
  in config plan/apply). Such scopes never granted admin access: the admin API accepts only
  tokens of the `system` tenant. Existing clients keep them until their scopes are next changed,
  so other fields stay editable; remove them with
  `PATCH /api/admin/v1/tenants/{slug}/clients/{client_id}` and a `scopes` list without them. A
  config document exported from such a tenant lists the scope and is refused until you remove it.
- **Config documents over HTTP** may be up to 1 MiB (plan and apply only); every other route keeps
  the 64 KiB body limit.
- **Discovery** is unchanged by default. Path tenants are also served at the OpenID Connect
  path-insertion URL `/.well-known/openid-configuration/t/{slug}`. `registration_endpoint` and
  `client_id_metadata_document_supported` appear only for tenants that enable dynamic registration
  or client metadata documents.
- **Admin API:** new resources `roles`, `attributes`, `webhooks`, `initial-access-tokens` and
  `config` (export, plan, apply); the tenant view gains `issuer` and `discovery_url`; the client view
  gains `registration_source` and `metadata_expires_at`; tenant settings gain `claims`, `dcr` and
  `cimd`. Deleting, disabling or unassigning the last administrator answers `409`.

### New configuration keys and defaults

Everything new is off until you configure it:

| Key | Default | Effect of the default |
|---|---|---|
| `redis_url` | unset | Rate limits are per node, as in 0.3 |
| `rate_limit_redis_failure` | `closed` | Only matters with `redis_url`: while Redis is unreachable, `auth`-class requests (sign-in, registration, recovery and setup form posts, `/register`) get `429` with `Retry-After`; other classes fall back to per-node limits. `local` uses per-node limits for every class instead |
| `metrics_listen`, `metrics_on_main_port` | unset, `false` | No `/metrics` |
| `otel_endpoint`, `otel_service_name` | unset, `anvilid` | No trace export |
| `shutdown_drain` | `0s` | The node stops right after SIGTERM, as in 0.3. Set it (for example `10s`) behind a load balancer |
| `database_max_connections` | `10` | Postgres pool size per node, as in 0.3 |

New tenant settings default to off as well: dynamic client registration (`dcr.policy`) and client
metadata documents (`cimd.policy`) are `disabled` in every tenant, and always in `system`.
[OPERATIONS.md](OPERATIONS.md#configuration-keys-added-in-04) describes every key, and
[OPERATIONS.md](OPERATIONS.md#client-registration-policies) the registration policies.

### Limitations in 0.4

- **`jwks_uri` is not accepted for dynamically registered or CIMD clients.** `private_key_jwt`
  clients of either kind must send inline `jwks`.
- **KEK rotation is not supported.**
- The webhook payload names the tenant by id (`data.tenant`), not by slug.

### Deployment

- A Helm chart is included (`deploy/helm/anvilid`). `database.type` selects `sqlite` (one replica)
  or `postgres` (several replicas). The chart refuses more than one replica, or an HPA, without
  `redis.url` / `redis.existingSecretKey`, unless you set `redis.acknowledgePerNodeLimits=true` and
  accept per-pod rate limits. It also refuses SQLite with more than one replica, and a termination
  grace period not longer than the drain.
- Compose examples for Postgres and an OpenTelemetry/Prometheus overlay are in `deploy/compose/`;
  see [deploy/README.md](https://github.com/specianic/anvil-id/blob/main/deploy/README.md).
- The container image has a `HEALTHCHECK` that runs `anvilid healthcheck`.

### What to configure next

- Assign roles to your console administrators and define roles for your applications
  (console: **Roles**). Add custom user attributes (console: **Attributes**) and choose which ones
  users may edit on their account page.
- Subscribe your services to user and session events: [WEBHOOKS.md](WEBHOOKS.md).
- Behind a load balancer: set `shutdown_drain`, use `/health/ready`, and for several nodes on
  Postgres set `redis_url` ([OPERATIONS.md](OPERATIONS.md#high-availability-on-postgres)).
- Turn on metrics and traces ([OPERATIONS.md](OPERATIONS.md#metrics)).
- Keep tenant configuration in version control with `anvilid tenant export` ([CONFIG-YAML.md](CONFIG-YAML.md)).
- For MCP servers and agents, enable dynamic registration or client metadata documents for the
  tenant ([MCP.md](MCP.md)).

## 0.4 to 1.0

**Back up first.** Stop AnvilID, then copy the database (for SQLite, the whole data directory, or
`anvilid backup create`) and the KEK. The SQLite upgrade rebuilds five tables (below); a backup is
the only way back if anything goes wrong, and a downgrade to 0.4 means restoring it.

**Stop every 0.4 node before you start a 1.0 node.** Running 0.4 and 1.0 binaries against the
same database is not supported: 0.4 does not know the new columns and constraints.

### Migrations

The upgrade is automatic and keeps all data. None of the migrations is destructive, so no
`--allow-destructive-migrations` flag is needed.

- **SQLite:** three migrations.
  - `0008_release_1_0` (one transaction, additive): the tables `organization`, `org_membership`,
    `org_invitation` and `org_domain`; `org_id` on `authorization_code` and `token_family`;
    `organization` on `client` (default `off`).
  - `0009_release_1_0_rebuild` rebuilds `connection`, `role`, `role_assignment`, `replay_guard` and
    `email_template` to add organization columns, foreign keys and new kinds (`saml` connections,
    `saml_assertion_id` replay entries, the `org_invitation` email template). SQLite cannot alter
    these constraints in place, and `identity_link` and `role_assignment` reference the rebuilt
    tables, so this migration runs **outside** sqlx's per-migration transaction: it turns foreign
    keys off, rebuilds the five tables in its own transaction (each: create the new table, copy
    every column of every row, drop the old one, rename, recreate every index), checks
    `pragma_foreign_key_check` before `COMMIT` (any violation rolls everything back), then turns
    foreign keys on again. Re-running it after a crash between its commit and sqlx's bookkeeping
    is safe. This is why a backup matters most for SQLite.
  - `0010_release_1_0_par_import` (one transaction, additive): the tables
    `pushed_authorization_request` and `password_hash_profile`, and the client columns
    `require_pushed_authorization_requests` (default false), `client_kind` (default `application`)
    and `headless_native` (default false).
- **Postgres:** two migrations, each one transaction, in place.
  - `0007_release_1_0`: the same four organization tables, new columns, swapped CHECK constraints
    for the new kinds, the role-assignment primary key replaced by two partial unique indexes, and
    composite foreign keys. Rows are not copied.
  - `0008_release_1_0_par_import` (additive): the same two tables and three client columns as
    SQLite `0010`.

The CI upgrade tests build a populated 0.4 database on each backend (tenants, users, roles and
assignments, connections of several kinds with identity links, replay entries, email templates,
a client, a token family and a code), upgrade it, compare every row and run the full storage
contract suite on the result. Every 0.4 row becomes tenant-level: `org_id` is null and every
client's `organization` policy is `off`. Every client keeps its behaviour: PAR is not required,
the client is an `application` and not a native headless client. The two new tables start empty.

### Tenants without organizations behave as in 0.4

Nothing changes for a tenant until you create an organization, set a client's `organization`
policy, or verify and route a domain:

- The sign-in page stays the combined form. It turns into the email-first page only for tenants
  with a verified domain routed to an enabled organization connection.
- Clients default to `organization: off`, so no token carries organization claims.
- Organization connections never appear on the tenant's sign-in page.

Changes that do apply to every tenant:

- **Opaque tokens:** introspection and UserInfo now return the role, permission and attribute
  claims that a JWT access token would carry (0.4 returned none for opaque tokens).
- **Reserved claim names:** `org_id`, `org_slug`, `org_roles` and `org_permissions` are reserved.
  A custom attribute claim or a renamed role/permission claim with one of these names is refused
  when saved and is never emitted.
- **Discovery:** `claims_supported` lists the four organization claims.
- **`org:admin` is a reserved scope:** it can never be registered through dynamic registration or
  a client metadata document, cannot be listed in `dcr.allowed_scopes`, and cannot be held by
  `system` tenant clients.
- **Second-factor passkeys:** at the second-factor step the browser's passkey picker now offers
  only the signing-in user's passkeys.
- **Admin API:** new `organizations` resource with the scopes `admin:organizations:read|write`;
  signing keys (`GET /tenants/{slug}/keys`, `POST /tenants/{slug}/keys/rotate`, scope
  `admin:settings:*`); the email template kind `org_invitation` (nine kinds); the client field
  `organization`; tenant settings `claims.org_roles` / `claims.org_permissions`; the tenant view
  field `features.saml`; the connection view fields `organization` and, for SAML, `sp`. The
  tenant's `GET …/connections` list now includes organization connections (with `organization`
  set); changing one there answers `409`, so automation that edits every listed connection should
  skip them.
- **Tenant YAML** documents never contain organizations or anything they own, and `--prune` never
  deletes them ([CONFIG-YAML.md](CONFIG-YAML.md#organizations-are-not-part-of-the-document)).
- **Console links from before 0.4** (`/console/users`, `/console/clients/…` and the other paths
  without `/t/{tenant}`) no longer redirect to the `default` tenant; they show the console's
  not-found page. Update bookmarks to `/console/t/{tenant}/…`.

### New in the final 1.0

These arrived after 1.0.0-beta.1. All of them are off or unused until you turn them on, so an
upgraded installation behaves as before.

- **Pushed authorization requests (RFC 9126).** Each tenant has a `/par` endpoint, advertised in
  discovery as `pushed_authorization_request_endpoint`. PAR can be required per client
  (`require_pushed_authorization_requests`) or for the whole tenant (tenant setting
  `par.require_pushed_authorization_requests`); both default to off ([PAR.md](PAR.md)).
- **Headless flow API** (`/api/flows/v1`): your own single-page app or first-party native app
  drives login, registration, recovery and verification with JSON. Browser mode admits only the
  tenant's own origin and the origins in the tenant setting `headless.allowed_origins` (empty by
  default). Native mode is limited to clients with `headless_native` set (default false)
  ([HEADLESS.md](HEADLESS.md)).
- **User import and export.** `anvilid users import` / `anvilid users export` and the management
  API routes `POST …/users/import`, `GET …/users/export`, `GET …/users/{user_id}/export` (with
  `?profile=gdpr` for a GDPR bundle). Imported password hashes (bcrypt, Argon2, scrypt, Firebase
  scrypt, PBKDF2 variants and salted SHA-2) are verified at first sign-in and replaced with
  Argon2id. Firebase parameters live in per-tenant password hash
  profiles (`…/password-hash-profiles`, scopes `admin:settings:read|write`)
  ([IMPORT-EXPORT.md](IMPORT-EXPORT.md)).
- **New admin scope `admin:users:export`.** Export needs `admin:users:export` or `admin:write`.
  Full administrators already hold `admin:write`, so they can export without any change.
  `admin:users:read` and `admin:users:write` do **not** grant export, and `admin:users:export`
  grants nothing else. Give automation that must export users the new scope explicitly.
  Import needs `admin:users:write`.
- **Agent marker.** The client field `client_kind` is `application` (default) or `agent`. An agent
  is an AI agent acting for the user: the consent page says so and agent clients never skip
  consent ([CONFIG-YAML.md](CONFIG-YAML.md)).
- **Admin API and tenant YAML:** the client fields `require_pushed_authorization_requests`,
  `client_kind` and `headless_native`, and the tenant settings `par` and `headless`. They are
  additive and optional; documents and requests without them keep working.

No new operator configuration keys were added after 1.0.0-beta.1.

### New configuration keys

| Key | Default | Effect of the default |
|---|---|---|
| `saml_experimental` (`ANVILID_SAML_EXPERIMENTAL`, `--saml-experimental`) | `false` | SAML 2.0 connections cannot be created or used ([SAML.md](SAML.md)) |
| `domain_verification_resolvers` (`ANVILID_DOMAIN_VERIFICATION_RESOLVERS`, `--domain-verification-resolvers`) | empty | Domain TXT lookups use the system resolver configuration |

[OPERATIONS.md](OPERATIONS.md#configuration-keys-added-in-10) describes both, the DNS lookup and
the daily domain re-check job, which every node schedules (one node runs it at a time).

### New token claims

With an active organization, tokens carry `org_id`, `org_slug`, `org_roles` and `org_permissions`
([ORGANIZATIONS.md](ORGANIZATIONS.md#organizations-in-tokens)). Resource servers that reject
unknown claims should allow them before you turn on organizations for their clients.

### Limitations in 1.0

- SAML 2.0 is experimental and off by default; IdP-initiated SSO, encrypted assertions and Single
  Logout are not supported. SAML stays experimental in 1.0.0 and is outside the compatibility
  promise. It can leave experimental status in a 1.x release, after the planned external security
  review and the real-IdP interop checklist ([SAML.md](SAML.md)).
- Tenant-restricted system administrators (system roles limited to some tenants) are deferred to
  a later 1.x release. They need a second administrator principal shape that every tenant-level
  and installation-level route would have to check. That is security-sensitive surface which
  should not be added right before the external security review. Organization administrators
  already cover delegated administration per organization ([ORGANIZATIONS.md](ORGANIZATIONS.md)).
  Adding the feature later is additive and does not change existing roles.
- KEK rotation is still not supported, and `jwks_uri` is still refused for dynamic and CIMD
  clients.
- The other open items are listed in [ORGANIZATIONS.md](ORGANIZATIONS.md#limitations-in-10).

### What to configure next

- Create organizations and set the `organization` policy of the clients that serve business
  customers ([ORGANIZATIONS.md](ORGANIZATIONS.md)).
- Organization connections create accounts just in time for addresses on the organization's
  verified domains even when the tenant's registration is closed. Other addresses, and
  tenant-level connections, follow `upstream_registration`
  ([ORGANIZATIONS.md](ORGANIZATIONS.md#enterprise-oidc-connections)).
- Behind a firewall that blocks outbound DNS, set `domain_verification_resolvers`.
- Subscribe to the `organization.*` webhook events ([WEBHOOKS.md](WEBHOOKS.md)).
- Require PAR for clients that handle sensitive authorization requests ([PAR.md](PAR.md)).
- Migrating from another identity system: import users with their password hashes
  ([IMPORT-EXPORT.md](IMPORT-EXPORT.md)).

## 1.0.0-beta.1 to 1.0

This section is for installations that ran a 1.0.0-beta.1 build. Coming from 0.4, follow
[0.4 to 1.0](#04-to-10) instead; it includes everything here.

**Back up first**, as for every upgrade, and stop every beta.1 node before you start a 1.0 node.

### Migrations

The upgrade is automatic, additive and keeps all data. No `--allow-destructive-migrations` flag is
needed, and no table is rebuilt.

- **SQLite:** `0010_release_1_0_par_import` (one transaction). `0008` and `0009` already ran on
  beta.1 and are unchanged.
- **Postgres:** `0008_release_1_0_par_import` (one transaction). `0007` already ran on beta.1 and
  is unchanged.

Both add the tables `pushed_authorization_request` and `password_hash_profile` and the client
columns `require_pushed_authorization_requests`, `client_kind` and `headless_native`, with
defaults that keep every existing client's behaviour. The CI upgrade tests build a populated
beta.1 database on each backend, upgrade it, compare every table, check the defaults of the new
columns, restart twice to prove the upgrade is idempotent and run the full storage contract suite
on the result.

### What changes

Everything in [New in the final 1.0](#new-in-the-final-10). In short:

- PAR, the headless flow API, user import and export, password hash profiles and the agent marker
  are new and off or unused until configured.
- The admin scope `admin:users:export` is new. Full administrators (`admin:write`) can export
  without changes; other tokens need the new scope.
- The management API and the headless flow API are now covered by the compatibility policy
  ([COMPATIBILITY.md](COMPATIBILITY.md)): from 1.0 on, changes within 1.x are additive only.

The [Limitations in 1.0](#limitations-in-10) apply.

## 1.0.0-rc.3 to 1.0.0-rc.4

This section is for installations that ran 1.0.0-rc.3. rc.4 is an operability and user-experience
release: the sign-in, account and console screens were reworked, and the management API gained a
few additive fields and one operation. **Back up first**, as for every upgrade, and stop every
rc.3 node before you start an rc.4 node.

### Migrations

The upgrade is automatic, additive and keeps all data. No `--allow-destructive-migrations` flag is
needed, and no table is rebuilt.

- **SQLite:** `0011_release_1_0_rc4` (one transaction).
- **Postgres:** `0009_release_1_0_rc4` (one transaction, metadata only, no table rewrite).

Both add two nullable columns to `client`: `client_uri` (the application's home page) and
`initiate_login_uri` (a URL that starts a sign-in at the application). Every existing client reads
`NULL`, which keeps rc.3 behaviour. The CI upgrade tests build a populated rc.3 database on each
backend (static, public, DCR and CIMD clients), upgrade it, compare every rc.3 value, restart to
prove the upgrade is idempotent and run the full storage contract suite on the result.

On start-up the built-in console client (`anvil-console`) gains the scopes `profile` and `email`
(the drift check writes one `client_updated` audit event with `fields: ["scopes"]`; later starts
change nothing).

### Management API

All changes are additive under the compatibility policy ([COMPATIBILITY.md](COMPATIBILITY.md)):

- Clients have the optional fields `client_uri` and `initiate_login_uri`. They must be absolute
  `https` URLs with a host, no user info, no fragment and at most 2048 bytes (`http` only for
  loopback hosts); a refusal is a 422 naming the field. Dynamic client registration stores and
  returns both; a Client ID Metadata Document may carry them. Only static (administrator-registered)
  clients ever get a "Back to {app}" link on the sign-in, error, signed-out and account pages.
- New operation `POST /api/admin/v1/tenants/{slug}/users/{user_id}/recovery`
  (`sendUserRecovery`, scope `admin:users:write`): sends the user the normal password-reset email.
  The response never contains the token; blocked users are refused. Audit action
  `user_recovery_sent`.
- `GET /api/admin/v1/system/info` adds `smtp_configured` (whether the installation-wide SMTP is configured).
- Deleting the built-in console client of a tenant now answers 409.
- **Enabling an incomplete upstream connection now answers 422** with the missing field
  (`config.client_id`, `config.issuer`, `secret`, ...). Such a connection never worked at sign-in.
  Every OAuth 2.0 / OIDC kind (the social presets, generic OIDC and generic OAuth2) needs a client
  secret before it can be enabled; SAML needs none. For generic OIDC the issuer must also pass
  discovery through the SSRF-guarded outbound client. Creating a connection with `enabled: true`
  and an incomplete configuration is refused the same way and stores nothing. The API default of
  `enabled` is unchanged (`true`); send `enabled: false` to save a draft. The same rule applies to
  organization connections and to tenant YAML.
- rc.3 connections that are enabled but incomplete stay stored and enabled, but are **hidden from
  sign-in** (no button, not offered on the link confirmation page or the account's "add a link"
  list) until they are completed. The console lists them with an "Incomplete" badge.
- The redirect URI refusal messages are clearer (for example a missing scheme is named). The
  decisions are unchanged.

The OpenAPI breaking-change check (`crates/anvil-web/tests/api_compat.rs`) now treats the required
path parameters and body of a **new** operation as additive; a new required input on an existing
operation is still reported as breaking.

### Tenant YAML

New optional keys, all absent by default (an absent key changes nothing):

- `clients[].client_uri` and `clients[].initiate_login_uri` (same rule as the API).
- `branding.logo`: inline image data, the SHA-256 of the stored logo, `null` to remove it, or (CLI
  only) `{file: path}`, which the CLI inlines. An absent `logo` keeps the stored logo.
- `organizations[]`: organizations with their roles, connections (write-only secrets, like tenant
  connections), domains, default roles and branding. Domain verification can never be declared;
  a new domain is claimed pending and only routes after DNS verification. The system tenant refuses
  `organizations`. Without the key, `--prune` never touches organization objects.

See [CONFIG-YAML.md](CONFIG-YAML.md).

### Behaviour changes in the browser UI

- **Post/redirect/get.** A refused form `POST` on a sign-in, registration, recovery or verification
  page now answers **303** to the same page with `?flow=`, and the `GET` answers 400 with the
  messages (carried in a sealed one-shot cookie, never containing the password or a code). Custom
  themes or scripts that read the body of a refused `POST` (a 400 in rc.3) must follow the
  redirect. Rate-limit locks (429) and CAPTCHA demands are still direct answers.
- **Detours keep the application.** Create account, forgot password, start over and "use another
  way" links carry the authorization request (`request=`), and emailed recovery and verification
  links started from an application continue to it. An unknown, expired or foreign `request=` shows
  the "sign-in link has expired" page instead of an empty form.
- **Emailed links fail early.** A used or expired reset or verification link fails when it is
  opened (before any input), without consuming anything. A reset link offers "Send a new link".
- **Recovery codes after MFA enrolment during sign-in** are shown on their own page, bound to the
  browser, and must be confirmed before the sign-in continues.
- **Account pages** show who is signed in and a sign-out button. Signing out from there is two
  steps: the button, then "Sign out" on the confirmation page. Destructive account actions (remove a
  passkey or TOTP, new recovery codes, remove an app's access, disconnect a linked account, sign out
  other devices) ask for confirmation on a server-rendered page, also without JavaScript.
- **Session times** on the account pages are shown in UTC with an explicit label; the account pages
  run no script, so local-time rendering is not available.
- **Logout:** without an active session the end-session endpoint no longer asks for confirmation.
  "Stay signed in" returns to the static client's home when there is one. The contract sentences
  and URL layout of the logout pages are unchanged.
- **Error pages** show a friendly explanation and a way forward. The technical detail line appears
  only in development mode. The `error-message` sentences are unchanged.
- **Setup:** reopening a setup link after setup answers 200 "Setup is already complete" with a
  link to the console (it was a 403). Before setup an unknown token is still refused.
- **Root page:** `/` and `/ui` show sign-in, the account and (system tenant) the console.
- **Look:** the default theme uses the new palette and self-hosts its fonts (`font-src 'self'`).
  Stored themes keep their colours; see [the theme README](https://github.com/specianic/anvil-id/blob/main/themes/default/README.md) for the
  selector contract, the new CSS variables and the new templates. Themes that override templates
  should compare them with the new defaults.

### Postgres in containers

The rc.4 test suites open many concurrent connections. Postgres in Docker defaults to a 64 MB
`/dev/shm`, which can make parallel queries fail with `could not resize shared memory segment`
(SQLSTATE 53100) under load. Give the container more shared memory (`--shm-size=256m`, or
`shm_size` in Compose) if you see it.

### Known limitations in rc.4

- There is no end-user "send a new verification email" action. An invalid or used verification
  link fails on open and offers "Go to sign in". Adding it needs a new rate-limited,
  enumeration-safe route.

### Deferred to after rc.4

These four Low findings of the rc.4 review are deliberately not fixed in rc.4:

- **U-L9**: registration reveals that an account with the address exists. Fixing it needs a new
  "someone tried to register with your address" email kind and template, part of the
  tenant-overridable email contract.
- **C-L4**: the console has no email template preview, test send or language choice. It needs a
  server-side preview render.
- **C-L6**: the "Setup URL" line on stdout is mixed with the JSON audit output. The log format is an
  operator contract; the root page and `/console/` before setup name `anvilid admin setup-url`
  instead.
- **C-L7 grace period**: rotating a client secret has no grace period, because that needs
  dual-secret support on the server. The console warns that the old secret stops working
  immediately.

## 1.0.0-rc.4 to 1.0.0

1.0.0 is the same code as 1.0.0-rc.4. Only the documentation and the version number changed.

- **No migrations.** There is no new migration on either backend; `0011_release_1_0_rc4` (SQLite)
  and `0009_release_1_0_rc4` (Postgres) remain the newest. A database that rc.4 migrated is already
  at the 1.0.0 schema. Back up first anyway, as for every upgrade.
- **No configuration, API or behaviour changes.** The management API and headless flow API are the
  rc.4 documents, and the 1.0 baselines of the compatibility policy
  ([COMPATIBILITY.md](COMPATIBILITY.md)) apply from now on.
- **Support:** 1.0 prereleases receive no further fixes ([SECURITY.md](https://github.com/specianic/anvil-id/blob/main/SECURITY.md)).
- SAML 2.0 sign-in stays experimental, as described in [Limitations in 1.0](#limitations-in-10).
  OpenID certification and an external security review are planned for the 1.x line.

The [Known limitations in rc.4](#known-limitations-in-rc4) and the items
[Deferred to after rc.4](#deferred-to-after-rc4) still apply to 1.0.0.

## 1.0 to 1.1

1.1 is the developer-experience release. Every change is additive: new configuration keys that
are off by default, a new `anvilid dev` command, a development mailbox, a new import password
scheme and new documentation. Operators who set none of the new keys see no behaviour change.

### Migrations

None. There is no new migration on either backend; `0011_release_1_0_rc4` (SQLite) and
`0009_release_1_0_rc4` (Postgres) remain the newest, so a 1.0.0 database is already at the 1.1
schema. Back up first anyway, as for every upgrade. A rolling upgrade from 1.0.0 is possible
because the schema does not change.

### New configuration keys

All are unset (or `false`) by default. See [Operations](OPERATIONS.md) for the full rules.

| Key | Environment | Meaning |
|---|---|---|
| `seed` | `ANVILID_SEED` | A tenant configuration document, an NDJSON user file or a directory of them, applied on every start before the listener binds. Idempotent: it never prunes and never updates existing users. A failure stops startup. Runs under a cluster-wide `seed` lease |
| `dev_mailbox` | `ANVILID_DEV_MAILBOX` | Capture all outgoing mail in memory and show it at `/dev/mailbox` (and a JSON API) of each tenant. Refused at startup unless `public_url` is a development URL (`http` on `localhost`, `127.0.0.1` or `[::1]`); `insecure_http` does not qualify. Replaces SMTP delivery while on |
| `admin_client_id` | `ANVILID_ADMIN_CLIENT_ID` | Create or reconcile a system-tenant admin API client (client credentials only) at startup |
| `admin_client_secret` | `ANVILID_ADMIN_CLIENT_SECRET` | Its secret (32 to 512 characters, no whitespace). Secret: never logged, `config show` prints `***`, and there is no command-line flag |
| `admin_client_secret_file` | `ANVILID_ADMIN_CLIENT_SECRET_FILE` | The secret read from a file instead (one trailing newline is stripped). Use either this or `admin_client_secret` |

New command-line flags: `--seed`, `--dev-mailbox`, `--admin-client-id` and
`--admin-client-secret-file`.

Things to know when you use them:

- Setting `admin_client_id` to the id of an existing client of a different shape (for example an
  application with redirect URIs) stops startup; the existing client is left unchanged. Setting it to
  an existing setup `mgmt-*` client id adopts that client and replaces its secret (audited as
  `client_secret_rotated` with reason `environment`). The console client id `anvil-console` is
  refused. A changed secret rotates the stored hash on the next start; the old secret stops working
  at once. The setup link path is unchanged.
- A seed must be self-contained: a confidential client in a seed document needs its secret in the
  document (inline, `{env: ...}` or `{file: ...}`); a seed that would generate a secret stops
  startup.

### `anvilid dev`

A new subcommand starts the normal server on `http://localhost:<port>` with a throwaway SQLite data
directory, a sample client, a verified test user, an admin client and the development mailbox, and
prints the details. It refuses a non-development public URL and a configured `database_url`. It is
for development only and does not change `anvilid serve`.

### User import

- New password scheme `plaintext` (`"password": {"scheme": "plaintext", "password": "..."}`) for
  test fixtures (see [Import and export](IMPORT-EXPORT.md)):
  hashed with the server's Argon2id hasher on import, checked against the password policy, and
  idempotent on re-import. It is accepted only when `public_url` is a development URL, by the
  management API, `anvilid users import` and the seed.
- New reject reason code `plaintext_not_allowed` in the import report (management API
  `POST .../users/import` and the CLI). New values are additive under the
  [compatibility policy](COMPATIBILITY.md); clients that switch on the reason code should handle
  codes they do not know.

### Themes

- New template `dev_mailbox.html` (with `dev_mailbox.ftl` messages in `en` and `de`), rendered only
  when the development mailbox is on.
- `base.html` has a new, empty `{% block head %}`, which the mailbox page uses for its
  auto-refresh. A theme that overrides `base.html` without the block still works; its mailbox page
  just does not refresh by itself.

### New in the repository

The GitHub Action (`uses: specianic/anvil-id@v1.1.0`), CI recipes (`examples/ci/`), Testcontainers
recipes (`examples/testcontainers/`), six framework quickstarts with tested example applications,
and the guides [Test your app against AnvilID](guides/testing-your-app.md) and
[CI recipes](guides/ci.md). None of these change the server.

The [Known limitations in rc.4](#known-limitations-in-rc4) and the items
[Deferred to after rc.4](#deferred-to-after-rc4) still apply to 1.1.0; they are planned for 1.2.

## 1.1.0 to 1.1.1

The upgrade is automatic and keeps all data. Back up the database and the KEK first, as for every
upgrade.

### Database

One additive migration per backend: SQLite `0012_release_1_1_1.sql` and Postgres
`0010_release_1_1_1.sql`. Both add the column `client.id_token_scope_claims` (`NOT NULL`, default
false). No existing row changes, so every client issues the same ID tokens as in 1.1.0. The
migration is not destructive and needs no `--allow-destructive-migrations` flag. The CI upgrade
tests build a populated 1.1.0 database on each backend, migrate it and run the storage contract
suite on the result. Migrations are forward-only: stop the 1.1.0 nodes before you start a 1.1.1
node, and roll back by restoring the backup.

### ID token claims option

A new per-client setting `id_token_scope_claims` (default `false`). When an administrator sets it
to `true`, the ID token also carries the claims of the granted `profile` and `email` scopes, built
by the same code as UserInfo. UserInfo is unchanged. See
[the testing guide](guides/testing-your-app.md#troubleshooting) for the rules and why it is off by
default.

- **Off by default and admin-only.** It can be set through the admin API (new optional boolean
  member on the client resource), the console (the app's settings, Advanced settings, Tokens) and the tenant
  configuration document. Dynamic client registration (RFC 7591, RFC 7592) and Client ID Metadata
  Documents ignore the member, and the admin API refuses `true` for such clients with `422`.
- **Tenant YAML is desired state.** `anvilid tenant apply` (and the seed) treats a client without
  the `id_token_scope_claims` key as `false`. If you enabled the option in the console or through
  the admin API and later apply a document that does not contain the key, the option is switched
  off again. Export the tenant first (`anvilid tenant export`) to pick up the current value; exports
  omit the key while it is `false`.
- **Older versions refuse the key.** AnvilID 1.1.0 refuses tenant documents and seeds that contain
  `id_token_scope_claims` (unknown client key). A document that uses it needs 1.1.1 or later.
- API clients that read client resources see one new member; new members are additive under the
  [compatibility policy](COMPATIBILITY.md).

The [Known limitations in rc.4](#known-limitations-in-rc4) and the items
[Deferred to after rc.4](#deferred-to-after-rc4) still apply to 1.1.1; they are planned for 1.2.

## 1.1.1 to 1.2.0

1.2.0 adds a console page for admin API clients and an opt-in SAML login hint. It changes one
operation: the environment admin client is now read-only in the console and the admin API (see
below). Back up the database and the KEK first, as for every upgrade.

### Database

No migration on either backend. SQLite `0012_release_1_1_1.sql` and Postgres
`0010_release_1_1_1.sql` remain the newest, so a 1.1.1 database is already at the 1.2.0 schema. A
rolling upgrade from 1.1.1 is possible because the schema does not change. The upgrade tests on both
backends read SAML connections stored by older versions with the login hint off.

### Admin API clients in the console

The system tenant has a new page, **Security > Admin API access**. It creates client-credentials
clients for the management API with Full administration, Read only or chosen scopes, shows the
secret once with a token request, and rotates or deletes them. These are ordinary system-tenant
clients created through the existing clients API; there is no new client type or endpoint. Create,
rotate and delete need the `admin:write` scope. See
[Operations: Admin API clients](OPERATIONS.md#admin-api-clients). For a long-lived instance this
replaces keeping the environment admin client for CI; per-run instances can keep using the
environment client.

### Behaviour change: the environment admin client is read-only

In 1.1.x, a change, secret rotation or deletion of the `ANVILID_ADMIN_CLIENT_ID` client through
the console or the admin API was accepted, and the next start set the client back. In 1.2.0 these
requests are refused while the variables are set:

- `PATCH`, secret rotation, secret replacement and `DELETE` of that client in the system tenant
  answer `409` with "this admin client is managed by the environment (ANVILID_ADMIN_CLIENT_ID):
  change its secret there and restart; unset the variables to manage it here". This holds for
  every caller, including the client's own token. `GET` is unchanged.
- `anvilid tenant apply` and the admin YAML apply refuse a system-tenant document that names the
  client, export leaves it out, and prune never deletes it.
- Startup still creates, rotates and reconciles the client from the environment, as in 1.1.x.
  Anything changed by other means (an older binary, direct database edits) is still set back at
  start.
- A client with the same id in an application tenant is an ordinary client.

If automation rotated or deleted the environment client through the API, change the variables and
restart instead, or unset them and manage the client in the console. This narrows one operation on
one specific client; scripts that relied on the old behaviour got a change that was undone at the
next start.

The client resource has a new response member `managed_by`: `environment` for this client,
`built_in` for the console's own client `anvil-console` (both in the system tenant only), and `null`
for every other client. New members are additive under the
[compatibility policy](COMPATIBILITY.md). The console uses it to show "Managed by the environment"
without settings, rotation or delete.

### SAML login hint

SAML connections have a new setting `send_login_hint` (console: "Send the email entered at sign-in
to the IdP"; admin API and tenant YAML key `send_login_hint`). It is **off by default**: with it off
the AuthnRequest is byte-identical to 1.1.1. When it is on, the email that home-realm discovery
routed to the connection goes into the AuthnRequest as a `<saml:Subject>` with an `emailAddress`
NameID. The hint is advisory; the signed-in identity always comes from the verified assertion. SAML
sign-in is still experimental and off unless `saml_experimental` is set. See
[SAML](SAML.md) for what the tested IdPs do with the hint (locally, Keycloak prefilled the user
name, SimpleSAMLphp ignored it, and Shibboleth IdP refused the request, so leave it off for
Shibboleth with the tested configuration).

- **Seeds and documents that use the key need 1.2.0.** On 1.1.x the admin API refuses
  `send_login_hint` (unknown member, `422`), while tenant documents, seeds and connections stored by
  1.2.0 are read with the key ignored, so the hint stays off. Exports omit the key while it is
  `false`.

### Conformance setup

`tests/conformance/setup.sh --existing` and `--teardown` now take the admin client secret from
`ANVILID_ADMIN_CLIENT_SECRET` as well as from `ANVILID_ADMIN_CLIENT_SECRET_FILE`. This changes only
the repository's test scripts, not the server.

### Known limitations in 1.2.0

- When an IdP answers with an error status and no assertion (for example Shibboleth IdP refusing a
  hinted request), AnvilID shows its generic SAML error correctly but audits the failure with reason
  `structure` instead of `status_not_success`.
- The [Known limitations in rc.4](#known-limitations-in-rc4) and the items
  [Deferred to after rc.4](#deferred-to-after-rc4) still apply to 1.2.0.

## 1.5.0 to 1.6.0

Back up the database and the KEK first, as for every upgrade. There is no migration.

### On by default: authenticator-app sign-in

After the upgrade, in every tenant, a user **without a password** who has set up an authenticator
app (such as Google Authenticator) can sign in with their email address and a code from the app,
from "Lost your passkey? Sign in with a code". For users with a password nothing changes: the app
stays a second factor. Related changes:

- The session of such a sign-in is single factor (`amr` `otp`): it never satisfies a multi-factor
  requirement, and a step-up asks for a passkey, never for an authenticator code.
- Recovery codes also sign in a passwordless user who has an authenticator app (before: only users
  with a passkey and nothing else).
- A user may remove their last passkey when the authenticator app still signs them in, and may
  not remove the app when it is their last way to sign in. Administrators may still remove either.
- With the MFA policy `required`, a user who already has an authenticator app is offered only a
  passkey at enrolment. The headless `mfa-enroll` form then has no `code` field and no `totp`.

To keep the authenticator app a second factor only, set the tenant setting (under `settings:`)
`authenticator_sign_in: false`: in the tenant configuration file before you upgrade, or right
after it in the console (Sign-in & sign-up) or with `PATCH /api/admin/v1/tenants/{slug}`.

### OpenTelemetry: logs and metrics next to traces

Nothing changes for nodes without `otel_endpoint`, except that JSON log lines written inside a
request or other span now start with `trace_id` and `span_id`. Adjust log parsers that expect a
fixed field order.

On a node that **already sets `otel_endpoint`**, the same endpoint now also receives:

- **logs** at `/v1/logs`: the operational log (same `RUST_LOG` filter as stderr) and every audit
  event, as records in scope `anvilid.audit` with `event.domain = "audit"`. Audit records keep the
  client IP, as on stdout and in the database; route or drop them in the collector if your log
  backend must not hold IP addresses;
- **metrics** at `/v1/metrics`, pushed every 60 seconds: the Prometheus metrics with the same
  names and labels.

A collector with only a traces pipeline rejects or drops these. Add logs and metrics pipelines
(see `deploy/compose/observability/otel-collector.yaml`), or keep traces only with
`otel_logs = false` and `otel_metrics = false` (`ANVILID_OTEL_LOGS=false`,
`ANVILID_OTEL_METRICS=false`). `otel_metrics_interval` sets the push period. An endpoint that ends
in `/v1/traces` sends logs and metrics to `/v1/logs` and `/v1/metrics` next to it.

Traces gain child spans (storage calls, password hashing, token signing, outbound requests,
email) and a root span per background job run, so expect more spans per trace. When traces are
exported, outbound requests to upstream identity providers, webhooks and back-channel logout
carry a W3C `traceparent` (nothing else); webhook receivers see that header.

### Metrics

New metrics, all with bounded labels: `anvil_build_info`, `anvil_emails_sent_total`,
`anvil_db_pool_connections`, `anvil_db_pool_max_connections`, `anvil_sessions_created_total`,
`anvil_upstream_requests_total` and `anvil_webhook_delivery_duration_seconds`.
`anvil_auth_attempts_total` gains a `method` label; queries that sum over `outcome` keep working.
Requests for a sign-in email and verification resends no longer count as failed attempts. See
[Metrics](OPERATIONS.md#metrics).

### Theme overrides

Changed templates: `login.html` and `login_recovery_code.html` ("Lost your passkey? Sign in with
a code"), the new `login_authenticator_code.html` and `login_fallback_form.html`,
`account_security.html` ("Ways to sign in"), and `mfa_enroll.html` (passkey-only enrolment), with
new messages in `signin.ftl`, `mfa.ftl` and `account_overview.ftl`. Operators who override these
must add the new controls, or their users will not see the features. See
[the theme README](https://github.com/specianic/anvil-id/blob/main/themes/default/README.md) for the variables.

## 1.4.0 to 1.5.0

Back up the database and the KEK first, as for every upgrade.

### On by default: account deletion and passkey recovery codes

After the upgrade, in every tenant:

- users can delete their own account from the Security page (recent sign-in and a confirmation
  step; the system tenant's last administrator is refused);
- users who sign in with a passkey only (no password, no authenticator app) can create recovery
  codes and sign in with one from "Lost your passkey? Use a recovery code".

If a tenant must not offer them (for example accounts that are provisioned and removed by another
system), turn them off with the tenant settings (under `settings:`) `allow_account_deletion: false` and
`passkey_recovery_codes: false`: in the tenant configuration file before you upgrade, or right
after it in the console (Sign-in & sign-up) or with `PATCH /api/admin/v1/tenants/{slug}`.

### Database

One additive migration: SQLite `0013_release_1_5_0.sql`, Postgres `0011_release_1_5_0.sql`. It adds
the nullable column `client.jwks_uri`; existing applications are unchanged. Migrations are
forward-only, so going back to 1.4.0 means restoring the backup. A rolling upgrade is possible:
1.4.0 instances ignore the new column.

### Theme overrides

Changed templates: `login.html` and `login_identify.html` ("Lost your passkey?" button),
`account_security.html` (Delete account section, recovery codes for passkey-only users),
`account_confirm.html`, `recovery_codes.html`, and the new `login_recovery_code.html`. Operators
who override these must add the new controls, or their users will not see the features. See
[the theme README](https://github.com/specianic/anvil-id/blob/main/themes/default/README.md) for the variables.

## 1.3.0 to 1.4.0

1.4.0 closes lifecycle gaps found by a review of 1.3.0: things that could be created or seen but
not edited, removed or acted on. Back up the database and the KEK first, as for every upgrade.

### Database

No migration on either backend. SQLite `0012_release_1_1_1.sql` and Postgres
`0010_release_1_1_1.sql` remain the newest, so a 1.3.0 database is already at the 1.4.0 schema, and
a rolling upgrade from 1.3.0 is possible.

### Admin API

- `PATCH /api/admin/v1/tenants/{slug}/password-hash-profiles/{id}` renames a profile, also while
  imported users still use it.
- `PATCH /api/admin/v1/tenants/{slug}/initial-access-tokens/{id}` changes a token's description.
- New audit actions: `passkey_renamed`, `verification_email_sent`, `email_change_cancelled`,
  `org_invitation_declined`, `password_profile_renamed`, `initial_access_token_updated`. Consumers
  that switch over audit actions should accept unknown values, as the compatibility policy says.
- The headless passkey enrolment step accepts an optional `label`.

### Behaviour changes

- A user can no longer remove their own last passkey when nothing else would let them sign in (no
  password, other passkey, linked account or email sign-in). The account page answers with an
  explanation; an administrator can still remove it.
- A pending email change is shown on the profile page; cancelling it, or requesting a new change,
  makes the earlier confirmation link stop working.
- Requests for a new verification or email-change link are rate limited per user and address.

### Theme overrides

Changed templates: `account_base.html` (Organizations in the account navigation),
`account_overview.html`, `account_email.html` (pending email change, verification resend),
`account_security.html` (passkey rename, one "added" message), `invitation.html` (decline, way
onward to verification), `mfa_enroll.html` (passkey name) and the new `account_organizations.html`. Operators who override templates of the default theme should
compare their copies with 1.4.0.

## 1.2.0 to 1.3.0

1.3.0 reworks the admin console and the end-user pages (sign-in, registration, account area). The
console uses task language, shared page and form building blocks, guided flows for applications,
email and webhooks, and a phone layout. The account area gains an overview page. Nothing in the
database changes and every public API stays compatible. Back up the database and the KEK first, as
for every upgrade.

### Database

No migration on either backend. SQLite `0012_release_1_1_1.sql` and Postgres
`0010_release_1_1_1.sql` remain the newest, so a 1.2.0 database is already at the 1.3.0 schema. A
rolling upgrade from 1.2.0 is possible because the schema does not change.

### Console wording and navigation

The console navigation is grouped by task. Console URLs are unchanged, except that tenant deletion
moved to a new page (see below). Renamed pages and controls:

| 1.2.0 | 1.3.0 |
|---|---|
| Clients | Applications |
| New client, Create client | Create application |
| Connections | Social & enterprise login |
| Login settings | Sign-in & sign-up (system tenant: Admin sign-in) |
| Password hash profiles | Password import |
| Dynamic client registration | App registration |
| Configuration page: Export, Plan and apply | Configuration: Download the configuration, Apply a configuration file |
| Users (system tenant) | Administrators |
| Navigation groups Applications, Users and access, Branding and email, Security, Advanced | Applications, Authentication, Users (system tenant: Administration), Branding & email, Security, Developer, Tenant |
| Application settings: Advanced | Customize settings (create) / Advanced settings (edit), with the sections Tokens, Sign-out notifications, Authorization requests and client kind |
| Back-channel logout (section) | Sign-out notifications |
| Organization tab Connections | SSO |
| "Login settings saved." | "Sign-in settings saved." |
| Slug (tenants, connections, organization SSO) | URL name |
| Client authentication: Client secret (HTTP Basic), Client secret (in the request body), Private key (signed JWT assertion) | Client secret in the Authorization header, Client secret in the request body, Signed JWT (private key) |
| Signing keys column: Leaves JWKS | Unpublished on |
| Attributes column: Flags | Options |
| Users: Export all (NDJSON) | Export all users |
| New attribute, New connection, New role, New organization, New endpoint | Create attribute, Create connection, Create role, Create organization, Create endpoint |
| Create page titles (New organization, New tenant, …) | The button's label: Create organization, Create role, Create attribute, Create connection, Create endpoint, Create admin API client, Create tenant (also the installation sidebar entry) |
| Tenants list: Discovery URL column | Removed: the row's copy icon ("Copy discovery URL of <slug>") or the tenant's Overview |
| User page: Export (JSON), GDPR export buttons | "More actions" menu in the page header |
| Webhook endpoint: Delete button | Danger zone: type the name, then "Delete endpoint" |

Protocol terms (client ID, client secret, PKCE, PAR, `client_credentials`) stay in the help text
next to the new labels. The admin API, the tenant configuration document and the CLI keep their
names (`clients`, `connections`, and so on); only the console wording changed. Scripts that drive
the console by its visible text need the new labels.

- **Tenant deletion** moved from the Login settings page to the new **Tenant settings** page
  (`/console/t/{slug}/tenant`). The `system` and `default` tenants still cannot be deleted; the page
  says so.
- **Account menu:** the administrator's email in the console header opens a menu with "Your
  account" and "Security" (the administrator's own account pages in the system tenant) and "Sign
  out".
- **Breadcrumbs:** pages reached from the sidebar (for example Overview, Audit log, Keys, Branding, Settings,
  Configuration, App registration, Tenant settings, Admin API access) have no breadcrumb; every
  page below one has one. Scripts that clicked "Overview ›" on a sidebar page must use the
  sidebar.
- **Missing items:** a console detail page for an item that does not exist (user or administrator,
  application, role, organization, webhook endpoint, attribute, connection) shows "<Kind> not
  found" and a "Back to <list>" button instead of an error alert.
- **Rotate key** on the signing keys page is a secondary button; it still asks for confirmation.
- **Email:** the Email page states where mail goes (own SMTP server, installation server, or not
  configured), and a template page shows a live preview. The preview runs in a sandboxed frame under
  the console's Content Security Policy, so inline `style=` attributes in an override are not
  applied there and the browser logs a CSP message for each; the sent email is not affected (see
  the [theme README](https://github.com/specianic/anvil-id/blob/main/themes/default/README.md#email-templates)).
  The preview frame is 520 px high and scrolls inside; on wide screens it is shown at 90 % or more,
  below 1280 px it sits under the form.

### Admin API: two additive operations

- `GET /api/admin/v1/tenants/{slug}/email-delivery`: which SMTP server delivers the tenant's email
  (`tenant`, `installation` or `none`). Always `200` for a known tenant, including when nothing is
  configured. Scopes `admin:settings:read` (or `admin:read`, or the write scopes).
- `POST /api/admin/v1/tenants/{slug}/email-templates/{kind}/preview`: renders a submitted template
  with the sample values of the save check. It runs the same checks as saving (`422` with field and
  line) and stores and sends nothing. Same scopes.

`GET …/smtp` is unchanged and still answers `404` when the tenant has no SMTP settings of its own.
The OpenAPI document lists both new operations. Additions are compatible under the
[compatibility policy](COMPATIBILITY.md).

### Account area

- **New landing page `/ui/account/`** (path form `/t/{slug}/ui/account/`): an overview with the
  name, the email and whether it is verified, the 2-step verification status, the number of active
  sessions and a link to each section. `/ui/account` (without the slash) answers `303` to it.
  Signed-out visitors go to sign-in and return to the overview.
- **`return_to` allowlist:** `/ui/account/` joins the account paths accepted as `return_to`. The
  match is exact; near misses (`/ui/account`, extra slashes, queries, fragments, encoded dots,
  absolute URLs) are still refused.
- The account link on the signed-in, root and message pages, and an accepted invitation, now lead
  to the overview instead of the profile page.
- **Account navigation:** the first entry is the new `account-nav-overview`, followed by profile,
  email, password, security, sessions, apps, linked, attributes, in three labelled groups.
  `account-nav-linked` is shown only when the tenant has at least one upstream connection (also
  on the Linked accounts page itself: without connections that page marks no item current). System-tenant users get `link-console` ("Back to console") in
  the account header. Theme overrides and tests that select account ids should check the
  [theme README](https://github.com/specianic/anvil-id/blob/main/themes/default/README.md) selector
  contract, which lists every new id and class.
- **Theme overrides:** the account pages fill new `base.html` blocks for their layout and still
  fill `content`, so an older `base.html` override keeps rendering the account pages inside its
  card.
- Session times read as relative times ("5 minutes ago"), with the UTC time next to them; the
  current session is marked "This device".
- **Phone navigation:** below 48rem the account navigation shows the group that holds the current
  page (`aria-current="page"`) with the group's name as a label and its sections as wrapping items,
  and ends with "All settings" (`account-nav-all`), which leads to the overview. The Overview item
  and the other groups are hidden with CSS `:has()`; the overview itself shows no navigation on a
  phone and lists every section first. It never scrolls sideways and needs no JavaScript.
- **Console administrators without 2-step verification** (system-tenant users with no passkey and
  no authenticator app) see `#two-step-warning` on the security page and the overview, and the
  2-step status uses `anvil-status-warn`. `#two-step-cta` links to the authenticator app row
  (`#totp`).

### Theme overrides

Operators who override templates of the default theme should compare their copies with 1.3.0.
What changed in the selector contract (the
[theme README](https://github.com/specianic/anvil-id/blob/main/themes/default/README.md) lists
every id and class):

- **New `account_method_row.html`:** the security page renders its passkeys, authenticator app and
  recovery code rows through this macro (title, one-line description, one status, one action). An
  `account_security.html` override can import it (`{% call %}` with the row's status markup).
  "You have no passkeys yet." is no longer rendered; `passkeys-empty` is now the "Not set
  up" status mark. New ids `two-step-cta`, `two-step-warning` and `passkey-name-hint`; new classes
  `anvil-method-title`, `anvil-method-desc`, `anvil-method-status`, `anvil-method-action`.
- **Removed duplicate headings:** account pages no longer repeat their h1 as an h2. The ids
  `profile-heading`, `email-heading`, `email-confirm-heading`, `password-heading`,
  `sessions-heading` and `linked-heading` are gone; select `#page-heading` instead. Sections that
  lost their h2 are no longer `aria-labelledby` a heading.
- **One action row:** `message.html`, `error.html`, `logged_out.html`, `logout_confirm.html` and
  `root.html` put their ways forward and the sign-out form in one `.anvil-actions` row with the ids
  `message-actions`, `error-actions`, `logout-actions` and `root-actions` (a `<nav aria-label="Next
  steps">` with links only, a `<div role="group">` when it holds a form). A form inside the row is
  `display: contents`. Way-forward links render `id`, `href`, `class` in that order.
- **`#error-message`** is plain body text with the class `anvil-error-sentence` and no longer has
  `role="alert"`; the sentence and `data-error-key` are unchanged. Signed in, `error.html` offers
  "Go to your account" in `#error-actions`.
- **`account_base.html`:** Overview (`account-nav-overview`) sits above the navigation groups
  (`.anvil-account-nav-top`); the header renders `brand-monogram` and the signed-in line
  (`.anvil-account-identity`); `account-nav-linked` no longer depends on the current page (the
  `or current == "linked"` condition is gone). The phone rule above is CSS in `anvil.css`, so an
  override of `account_base.html` that keeps the `.anvil-account-nav-group` wrappers keeps it.
- **Other markup:** `#login-passkey-or` has the classes `anvil-divider anvil-passkey-companion`;
  `#email-verified` is an `anvil-badge` ("Verified"); the current session's Sign out is
  `anvil-button-secondary`; new class `anvil-divider`.
- **`#account-nav a` now ends with `account-nav-all`** ("All settings"). Automation that compares
  the whole list must add it. It is hidden from 48rem and in an older `base.html` without the
  account layout.
- **`account_overview.html`:** `overview-links` moved before `overview-cards` (and is hidden from
  48rem in the account layout). `overview-email` contains `<wbr>` elements; its text is unchanged.
  Match on text, not on inner HTML.
- **`#error-message`** may carry the extra class `anvil-visually-hidden` (not_found and the generic
  error, when the heading already states the problem). Its text and `data-error-key` are
  unchanged. A check for an exact class string must allow it.
- **`account_method_row.html`** takes `block_action=true` for a multi-field action (the passkeys
  row uses it; class `anvil-method-action--block`). An operator `account_security.html` that
  imports the macro can pass it.
- **`.anvil-actions` items** use `flex: 1 1 auto`, so a theme that relied on equal 8rem halves sees
  content-based widths. `.anvil-passkey` has no top border; `[data-webauthn-status]:empty` is
  hidden. `#link-console` and `#link-back-to-app` are `anvil-button-secondary`.
- **New id `linked-none-hint`** (message `linked.none_hint`) on Linked accounts when the tenant
  offers nothing to connect.

### Sign-in pages

- **Registration field order** is now name, email, password (1.2.0: email, name, password). The
  form's shape is unchanged: the same fields with the same names, kinds and messages. Headless
  clients (`/api/flows/v1`) must select fields by `name`, not by position; see
  [Headless flows](HEADLESS.md).
- **New info message `password.min_length`** (with `args.min`, the tenant's minimum password length)
  on the new-password field of registration and password reset. New message keys are additive under
  the headless versioning rules; clients render or ignore keys they do not know.
- **Error pages** show the label "Error {status}" (for example "Error 404") above one heading, and
  button-styled ways forward.
- The sign-in card shows the tenant's initial when it has no logo, "to continue to <app>" during an
  authorization request, and a language switcher that works without JavaScript. The system
  tenant's pages, while it keeps its default name "System", read "AnvilID console". The console
  sign-in's "to continue to" line names the bootstrap console client the same way; a renamed
  console client keeps its own name.

### Known limitations and deferrals in 1.3.0

- Footer privacy and terms links are not shown: there is no tenant or client setting that holds
  them yet.
- A language chosen with the sign-in page's switcher is not carried to the consent page; that needs
  `ui_locales` passed through the authorization continuation.
- The console's users list has no prefix search, total count or status filter: each needs a new
  storage query on both backends.
- There is no "Test sign-in" button for an application: it would need a new protocol surface.
- The SMTP test send uses the stored settings only; testing unsaved form values needs a new
  operation.
- The admin API, configuration and CLI keep the name "clients"; renaming them to "applications"
  would be a breaking change.
- The console's email template preview has a fixed height and does not follow the email's length:
  measuring it would need `allow-same-origin` on the sandboxed frame, which is not granted.
- The [Known limitations in rc.4](#known-limitations-in-rc4) and the items
  [Deferred to after rc.4](#deferred-to-after-rc4) still apply to 1.3.0.
