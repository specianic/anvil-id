# Rust quickstart (openidconnect + axum)

A minimal Rust web app that signs a user in with AnvilID. It uses
[openidconnect](https://crates.io/crates/openidconnect) 4.1.0 with
[axum](https://crates.io/crates/axum) 0.8.9 and tokio, and shows:

- OpenID Connect discovery from the issuer URL;
- the authorization code flow with PKCE (S256), `state` and `nonce`;
- ID token verification by openidconnect (signature from the JWKS, issuer, audience, expiry,
  nonce);
- the user's email, read from UserInfo when the ID token does not carry it;
- client authentication with `client_secret_basic`.

All of it is in [`src/main.rs`](src/main.rs): one page plus `/login`, `/callback`, `/logout` and
`/healthz`. Sessions are kept in memory, keyed by a random `HttpOnly` cookie, so they are lost on
restart.

## Prerequisites

- Rust 1.88 or newer (openidconnect 4.1.0's `rust-version`); the repository pins 1.100.0 in
  `rust-toolchain.toml`.
- A running AnvilID 1.1 or newer (`anvilid` binary or the container image).

## 1. Run AnvilID

**Option A: `anvilid dev`.** It provisions the client `dev-app`, whose default redirect URIs
include `http://localhost:8083/callback`, and a test user. It prints the client secret and the
user's password:

```sh
anvilid dev
# or, with only this example's redirect URI registered:
anvilid dev --redirect-uri http://localhost:8083/callback
```

Use `dev-app` and the printed `Client secret` in step 2.

**Option B: the shared example seed** ([`examples/seed`](../seed/README.md)). It registers the
client `example-rust` (confidential, `client_secret_basic`, PKCE required, redirect URI exactly
`http://localhost:8083/callback`) and the user `alice@example.com`. The client secret comes from
the environment and is generated per run:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_SEED=examples/seed anvilid serve
```

With Docker, `scripts/anvilid-ci-start.sh` starts the container with the seed (see
[`examples/ci`](../ci) for the GitHub Action and other CI systems).

## 2. Set the environment

| Variable | Example | Meaning |
|---|---|---|
| `ANVILID_ISSUER` | `http://localhost:8080` | AnvilID's public URL, exactly as discovery reports it (no trailing slash; `127.0.0.1` does not match `localhost`) |
| `ANVILID_CLIENT_ID` | `example-rust` or `dev-app` | client id |
| `ANVILID_CLIENT_SECRET` | `$EXAMPLE_CLIENT_SECRET` or the printed secret | client secret |

## 3. Start the app

```sh
ANVILID_ISSUER=http://localhost:8080 \
ANVILID_CLIENT_ID=example-rust \
ANVILID_CLIENT_SECRET="$EXAMPLE_CLIENT_SECRET" \
examples/rust/run.sh
```

`run.sh` builds with `cargo build --release --locked` (the pinned `Cargo.lock`) into
`examples/rust/target` and starts the app on <http://localhost:8083>. The first build downloads
and compiles the dependencies and takes a minute or two.

## 4. Sign in

Open <http://localhost:8083>, choose **Log in with AnvilID** and sign in (`alice@example.com` with
the seed, or the user `anvilid dev` printed). AnvilID redirects back to
`http://localhost:8083/callback`, and the home page shows `Signed in as <email>`. **Log out**
clears the app's session only; the AnvilID session stays.

## How CI tests it

```sh
scripts/example-signin.sh rust   # or: just example rust
```

The harness starts a seeded AnvilID container (`anvilid:ci`, built with `just docker-image`), runs
`run.sh` with a freshly generated client secret, and signs in twice with the shared Playwright spec:
through AnvilID's login page and through the headless helper (`tests/e2e/lib/headless-signin.ts`).
`example.env` declares the app URL, client id and paths for the harness. The
`examples.yml` workflow runs it in CI. Set `ANVILID_CI_PORT` if port 8080 is taken
locally. The guide
[Testing your app](https://specianic.github.io/anvil-id/guides/testing-your-app.html) explains the
helper and the CI setup.

## Notes

- **http issuer.** `IssuerUrl::new("http://localhost:8080")` is accepted by openidconnect, and
  AnvilID accepts a plain-http public URL only on a loopback host unless explicitly overridden for
  test setups. It works here because `localhost` is a loopback development URL; use https anywhere
  else.
- **No redirects.** The reqwest client used for discovery, token and UserInfo requests does not
  follow redirects, as the openidconnect documentation recommends.
- **Email claim.** AnvilID returns the `email` scope's claims from UserInfo, so the app calls
  UserInfo (checking that its `sub` matches the ID token) when the ID token has no `email`.
  From AnvilID 1.1.1 an administrator can instead set `id_token_scope_claims: true` on the client,
  which puts the granted `profile` and `email` claims in the ID token; this example keeps the
  UserInfo fallback (see the
  [testing guide](https://specianic.github.io/anvil-id/guides/testing-your-app.html#troubleshooting)).
- **Standalone package.** `Cargo.toml` has an empty `[workspace]` table, so the example is not part
  of the repository's Cargo workspace, has its own `Cargo.lock` and builds into its own `target/`.
  The repository's `deny.toml` rules do not apply to it (for example, its TLS stack, reqwest with
  rustls, uses `ring`). Run `cargo clean --manifest-path examples/rust/Cargo.toml` to free the
  disk space after trying it.
- No secrets are committed: the client secret is passed through the environment.
