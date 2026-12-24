# AnvilID

The easiest open-source identity and access platform to self-host.

> **Status: 1.5.0.** From 1.0.0 on AnvilID follows semantic versioning: within 1.x every public
> surface changes additively only ([docs/COMPATIBILITY.md](docs/COMPATIBILITY.md)).

AnvilID is a single binary that starts with no configuration (SQLite by default, Postgres for
several nodes) and gives you an OpenID Connect provider, hosted sign-in and account pages, a
management API and an admin console.

## What 1.0 includes

- **OpenID Connect and OAuth 2.x provider:** authorization code with PKCE (S256 only), refresh-token
  rotation, client credentials, `query` and `form_post` response modes, introspection and
  revocation, pushed authorization requests (RFC 9126), resource indicators, RP-Initiated and
  Back-Channel Logout, dynamic client registration (RFC 7591/7592) and Client ID Metadata
  Documents for MCP clients and AI agents, and RS256 / ES256 / Ed25519 signing with automatic key
  rotation.
- **Sign-in:** password, passkeys, TOTP with recovery codes, email code and magic link, social
  sign-in (Google, Apple, Microsoft, GitHub, generic OIDC and OAuth 2) with account linking, MFA
  policy and step-up, a consent screen that marks AI agent clients, and translated, brandable pages.
- **Self-service:** registration, email verification, recovery and an account page for passkeys,
  TOTP, sessions and connected apps.
- **Multi-tenant administration:** an admin console at `/console/` on top of a versioned management
  API (`/api/admin/v1`), roles and permissions mapped into tokens, custom user attributes, an audit
  log, signed webhooks and declarative tenant configuration in YAML (export, plan, apply).
- **Organizations and enterprise SSO:** organizations with members, roles, invitations and verified
  domains, per-organization OIDC connections with just-in-time accounts and home-realm discovery.
  SAML 2.0 sign-in is available as an **experimental** feature (below).
- **Your own login screen:** a versioned headless flow API (`/api/flows/v1`) for single-page and
  first-party native apps.
- **Migration:** user import with existing password hashes (bcrypt, Argon2, scrypt including
  Firebase, PBKDF2, salted SHA-2) and user export, including a GDPR data-subject export, with guides
  for moving from other identity systems.
- **Operations:** several nodes on Postgres with shared rate limits in Redis, health and readiness
  probes, Prometheus metrics, OpenTelemetry traces, logs and metrics, online SQLite backups, rate
  limiting and brute-force protection with optional CAPTCHA, a Helm chart and Docker Compose
  examples.

Upgrading from an earlier release: see [docs/UPGRADING.md](docs/UPGRADING.md).

### Conformance, security review and SAML status

- AnvilID passes the OpenID conformance suite in CI for Basic OP, Config OP, Form Post,
  RP-Initiated Logout and Back-Channel Logout ([tests/conformance](tests/conformance)); formal
  OpenID certification is planned ([docs/CERTIFICATION.md](docs/CERTIFICATION.md)).
- An external security review is planned ([docs/SECURITY-REVIEW-SCOPE.md](docs/SECURITY-REVIEW-SCOPE.md)).
  Report vulnerabilities as described in [SECURITY.md](SECURITY.md).
- SAML 2.0 sign-in is experimental in 1.0: it is off by default behind the operator flag
  `saml_experimental` and is outside the compatibility promise ([docs/SAML.md](docs/SAML.md)).

## Develop and test against AnvilID

From 1.1 on, one command gives you a local identity provider with an app client, a test user, an
admin client and a mailbox that catches every email:

```bash
anvilid dev
# or, with the container image:
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/specianic/anvil-id:1.5.0 dev --listen 0.0.0.0:8080
```

It prints the issuer (`http://localhost:8080`), the client id and secret, the test user's email and
password and the mailbox URL; the redirect URIs of common local dev servers are registered already.
The data lives in a temporary directory that is deleted on exit.

In GitHub Actions, the AnvilID action starts a seeded instance for your integration tests:

```yaml
- id: anvilid
  uses: specianic/anvil-id@v1.5.0
  with:
    seed: path/to/seed        # tenant YAML and users, optional
- run: npm test
  env:
    OIDC_ISSUER: ${{ steps.anvilid.outputs.issuer }}
```

- [Test your app against AnvilID](https://specianic.github.io/anvil-id/guides/testing-your-app.html):
  local development, seeding, browser and headless sign-in in tests, reading emails, the admin API
  and Testcontainers.
- [CI recipes](https://specianic.github.io/anvil-id/guides/ci.html): the GitHub Action, a
  GitHub service container, docker compose and GitLab CI.
- [Quickstarts](https://specianic.github.io/anvil-id/quickstarts/) for Next.js with Auth.js,
  Express, Spring Boot, FastAPI, Go and Rust, each a working app under [`examples/`](examples)
  that CI signs in to on every change.

## Documentation

The documentation site is at <https://specianic.github.io/anvil-id/>: install, integration and
migration guides, operations and the security policy. Its sources live in
[`docs/`](docs/introduction.md) (`docs/SUMMARY.md` is the table of contents). Start with
[docs/INSTALL.md](docs/INSTALL.md).

## Install

Every release publishes static Linux binaries (x86_64, arm64), macOS binaries (Apple silicon,
Intel) and a multi-arch container image. See [Releases](https://github.com/specianic/anvil-id/releases)
and [docs/RELEASING.md](docs/RELEASING.md) for what is published and how to verify it.

**Container image** (linux/amd64, linux/arm64, under 50 MB, runs as nonroot):

```bash
docker run -p 8080:8080 -v anvilid-data:/data ghcr.io/specianic/anvil-id:1.5.0
```

Data (SQLite database and key-encryption key) lives in `/data` in the container; the volume
(`-v anvilid-data:/data`) keeps it across restarts.

**Binary** (replace the target with `aarch64-unknown-linux-musl`, `aarch64-apple-darwin` or
`x86_64-apple-darwin` as needed):

```bash
V=1.5.0
T=x86_64-unknown-linux-musl
curl -fLO "https://github.com/specianic/anvil-id/releases/download/v$V/anvilid-$V-$T.tar.gz"
curl -fLO "https://github.com/specianic/anvil-id/releases/download/v$V/anvilid-$V-$T.tar.gz.sha256"
sha256sum -c "anvilid-$V-$T.tar.gz.sha256"     # macOS: shasum -a 256 -c ...
tar -xzf "anvilid-$V-$T.tar.gz"
./anvilid-$V-$T/anvilid serve
```

Optionally check build provenance with the GitHub CLI:
`gh attestation verify "anvilid-$V-$T.tar.gz" --repo specianic/anvil-id`.

Docker Compose with Postgres and the Helm chart are described in [docs/INSTALL.md](docs/INSTALL.md)
and [deploy/README.md](deploy/README.md).

## Quickstart

AnvilID starts with no configuration. Start the container (above) or the binary; to build the image
from source instead, run `just docker-image` (needs Docker) and `docker run -p 8080:8080 anvilid:ci`.

On first start the log prints a one-time setup URL:

```
Setup URL: http://localhost:8080/setup?token=…
```

Open it within one hour to create the first administrator (`anvilid admin setup-url` prints a new
one later). There are no default credentials. The setup page then shows a management client id and
secret for the admin API (`http://localhost:8080/api/admin/v1`, OpenAPI document at
`/api/admin/v1/openapi.json`), which are shown only once.

The admin console is at `http://localhost:8080/console/`: sign in with the administrator you just
created to manage tenants, clients, users, organizations, sessions, branding and email, and to
search the audit log. Users manage their own passkeys, TOTP, sessions and connected apps at
`/ui/account/security`.

The binary (`anvilid serve`, or `cargo run -p anvilid -- serve` from source) listens on
`127.0.0.1:8080` and keeps its SQLite database and key-encryption key in `./anvilid-data/`. In the
container the data lives in `/data`; mount a volume there to keep it.

This runs in development mode (plain http on localhost; pages show a banner). For anything else set
`--public-url https://…` and use the built-in TLS listener (`--tls-cert`, `--tls-key`) or a TLS
proxy. Behind a proxy, set `--trusted-proxies` to its addresses so rate limits see the real client
IP. Passkeys need the public URL to be a host name (not an IP address). `anvilid config show` lists
every setting and where its value comes from.

### Sample application

[`examples/node-rp`](examples/node-rp) is a small OpenID Connect relying party (authorization code
with PKCE, UserInfo, refresh-token rotation). Its README shows how to register it as a client and
run it against a local AnvilID. `just qual04 sqlite` (or `postgres`) runs the whole path from
`docker run` to a signed-in user in the sample app and fails if it takes longer than two minutes.

### Standards conformance

[`tests/conformance`](tests/conformance) runs the OpenID Foundation conformance suite against a
local build (`just conformance`); CI runs the same five plans on every push to `main`.

Design and reference documents:

- [docs/PRD.md](docs/PRD.md) — product requirements
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — architecture & implementation specification
- [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) — compatibility policy for 1.x
- [docs/UPGRADING.md](docs/UPGRADING.md) — upgrade notes
- [docs/OPERATIONS.md](docs/OPERATIONS.md) — operating AnvilID (backups, HA, metrics, traces)
- [docs/WEBHOOKS.md](docs/WEBHOOKS.md) — webhook events and signature verification
- [docs/CONFIG-YAML.md](docs/CONFIG-YAML.md) — declarative tenant configuration

## Development

### Prerequisites

- [rustup](https://rustup.rs). The toolchain is selected automatically from `rust-toolchain.toml`.
- `just`: `cargo install just --locked`
- `cargo-deny`: `cargo install cargo-deny --locked`. Run this inside the repository so the pinned
  toolchain is used (recent cargo-deny releases need a newer rustc than some distro defaults).
- `sqlx-cli` 0.9.1 (0.8.x does not understand the per-crate `sqlx.toml` files):

  ```bash
  cargo install sqlx-cli --version 0.9.1 --no-default-features --features rustls,sqlite,postgres,sqlx-toml
  ```

  Do not pass `--locked` here.
- Docker, for the Postgres tests and the OpenID conformance suite.
- Node.js 22.12 or newer, for the admin console (`just console-build` builds it into
  `admin-ui/dist`, which release builds embed).

### The one command

```bash
just ci
```

This runs formatting, clippy, cargo-deny, the crate dependency-rule check, the migration lint, the
full test suite on both storage backends, the security-test map and the admin console type check
(needs Node.js 22.12 or newer). CI runs the same recipes.

Other recipes (`just --list` shows all of them):

- `just fmt` — format the code
- `just test` — run the test suite only
- `just sqlx-prepare` / `just sqlx-check` — regenerate / verify the offline sqlx query metadata
  (uses the local development Postgres started by `just db-up`)
- `just musl [target]` — static musl release build
- `just measure <bin> <target>` — binary size and idle memory report
- `just conformance` — run the OpenID conformance suite locally
- `just clean-test-containers` — remove leftover test containers
- `just docker-image` — build the container image and check it is under 50 MB
- `just qual04 sqlite|postgres` — zero-config start to sample-app login, timed (two-minute limit)
- `just e2e [sqlite|postgres]` — Playwright browser tests against a local build, with Mailpit as
  the SMTP sink (first run `npm ci --prefix tests/e2e`, `npm ci --prefix examples/node-rp` and
  `npx --prefix tests/e2e playwright install chromium`)

## License

MIT — see [LICENSE](LICENSE).
