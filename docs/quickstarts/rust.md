# Rust quickstart

A single-file [axum](https://github.com/tokio-rs/axum) app using the [openidconnect](https://github.com/ramosbugs/openidconnect-rs) crate: discovery, authorization code flow with PKCE (S256), `state` and `nonce`, ID token verification, and the email from the ID token or, when absent, from UserInfo.

The example lives in [`examples/rust`](https://github.com/specianic/anvil-id/tree/main/examples/rust); its [README](https://github.com/specianic/anvil-id/blob/main/examples/rust/README.md) has every detail.

| Component | Version |
|---|---|
| openidconnect | 4.1.0 (oauth2 5.0.0, reqwest 0.12.28) |
| axum | 0.8.9 |
| tokio | 1.54.1 |
| Rust | 1.88 or newer (`rust-version`) |

## 1. Run AnvilID

The app's redirect URI is `http://localhost:8083/callback`, and the client in AnvilID must list exactly that URI.

**Option A: `anvilid dev`** (its default redirect URIs include this one). It prints the client id
(`dev-app`), the client secret and a test user's email and password:

```sh
anvilid dev
# or with the container image:
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/specianic/anvil-id:1.1.1 dev --listen 0.0.0.0:8080
```

**Option B: the example seed** ([`examples/seed`](https://github.com/specianic/anvil-id/tree/main/examples/seed)), with the
client `example-rust` and the user `alice@example.com` (password `alice-example-password`, a
public test value). Run from a checkout of the repository:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_SEED=examples/seed anvilid serve
```

## 2. Set the environment

| Variable | Value |
|---|---|
| `ANVILID_ISSUER` | `http://localhost:8080`, exactly as printed (no trailing slash) |
| `ANVILID_CLIENT_ID` | `dev-app` (A) or `example-rust` (B) |
| `ANVILID_CLIENT_SECRET` | The printed client secret (A) or `$EXAMPLE_CLIENT_SECRET` (B) |

## 3. Start the app

From the repository root, with the option B values (use the printed values for option A):

```sh
ANVILID_ISSUER=http://localhost:8080 \
ANVILID_CLIENT_ID=example-rust \
ANVILID_CLIENT_SECRET="$EXAMPLE_CLIENT_SECRET" \
examples/rust/run.sh
```

`run.sh` builds the example (its own `Cargo.lock`, `--locked`) and runs it on `http://localhost:8083`.

## 4. Sign in

Open <http://localhost:8083>, choose **Log in with AnvilID** and sign in. The page shows "Signed in as `<email>`".

## The integration

From [`src/main.rs`](https://github.com/specianic/anvil-id/blob/main/examples/rust/src/main.rs) (abridged):

```rust
// The openidconnect docs ask for an HTTP client that does not follow redirects.
let http = reqwest::ClientBuilder::new()
    .redirect(reqwest::redirect::Policy::none())
    .build()?;

let metadata = CoreProviderMetadata::discover_async(IssuerUrl::new(issuer)?, &http).await?;
let client = CoreClient::from_provider_metadata(
    metadata,
    ClientId::new(client_id),
    Some(ClientSecret::new(client_secret)),
)
.set_redirect_uri(RedirectUrl::new("http://localhost:8083/callback".to_string())?);

// on /login
let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
let (auth_url, csrf, nonce) = client
    .authorize_url(CoreAuthenticationFlow::AuthorizationCode, CsrfToken::new_random, Nonce::new_random)
    .add_scope(Scope::new("email".into()))
    .add_scope(Scope::new("profile".into()))
    .set_pkce_challenge(pkce_challenge)
    .url();
```

- **UserInfo fallback.** AnvilID's ID token carries no `email` for the `email` scope when an access token is issued; the example asks UserInfo (`client.user_info(...)`, which checks that `sub` matches). Code that reads only the ID token's claims shows no email.
- **Alternative from AnvilID 1.1.1.** An administrator can set `id_token_scope_claims: true` on the client, which also puts the claims of the granted `profile` and `email` scopes in the ID token (dynamically registered and metadata-document clients cannot enable it). The example keeps the UserInfo fallback, which CI tests and which works on 1.1.0. See [the troubleshooting entry](../guides/testing-your-app.md#troubleshooting) for the rules and why the option is off by default.

  ```yaml
  clients:
    - client_id: my-app
      id_token_scope_claims: true   # AnvilID 1.1.1 or later
  ```
- Logout clears only the app's session.

## What CI verifies

On every change to AnvilID or to the example, the `examples` workflow runs
`scripts/example-signin.sh rust`: it starts AnvilID with the example seed, starts this app
with `run.sh`, and signs in twice with Playwright, once through AnvilID's login page and once
through the [headless helper](../guides/testing-your-app.md#headless-sign-in). Both must land on
the app's page showing the user's email. Run it locally with `just example rust` (needs
Docker and the `anvilid:ci` image from `just docker-image`). To do the same in your own app's CI, see
[Test your app against AnvilID](../guides/testing-your-app.md) and [CI recipes](../guides/ci.md).
