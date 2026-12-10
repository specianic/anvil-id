# Go example (go-oidc + x/oauth2)

A minimal Go web app that signs a user in with AnvilID. It uses
[`github.com/coreos/go-oidc/v3`](https://github.com/coreos/go-oidc) for discovery and ID token
verification and [`golang.org/x/oauth2`](https://pkg.go.dev/golang.org/x/oauth2) for the
authorization code flow with PKCE (S256). Everything else is the standard library (`net/http`,
`html/template`).

What `main.go` does:

- discovery with `oidc.NewProvider(ctx, issuer)`;
- `/login`: generates `state`, `nonce` and a PKCE verifier (`oauth2.GenerateVerifier()`), keeps
  them in short-lived HttpOnly, SameSite=Lax cookies and redirects to AnvilID with
  `oauth2.S256ChallengeOption(verifier)` and `oidc.Nonce(nonce)`;
- `/callback` (the redirect URI `http://localhost:8082/callback`): checks `state`, exchanges the
  code with `oauth2.VerifierOption(verifier)` (the client authenticates with
  `client_secret_basic`), verifies the ID token with `provider.Verifier(&oidc.Config{ClientID})`,
  checks the `nonce`, and stores the user's email in an in-memory session behind a random
  session id;
- `/`: shows "Signed in as <email>" with a sign-out button;
- `POST /logout`: forgets the local session and continues to AnvilID's `end_session_endpoint`
  with `id_token_hint` and `post_logout_redirect_uri=http://localhost:8082/`.

Sessions live in memory, so they end when the app restarts.

## Prerequisites

- Go 1.25 or newer. `go.mod` declares `go 1.25.0` (the minimum of go-oidc v3.22.0). With an older
  Go, `run.sh` sets `GOTOOLCHAIN=auto`, so `go` downloads the 1.25.0 toolchain itself.
- A running AnvilID (see below).

Pinned modules (`go.mod`, `go.sum`): `github.com/coreos/go-oidc/v3 v3.22.0`,
`golang.org/x/oauth2 v0.36.0`.

## 1. Run AnvilID

**Option A: `anvilid dev`.** It provisions the client `dev-app` and a test user and prints the
client secret and the user's password. Its default redirect URIs already include
`http://localhost:8082/callback`; to register only this one:

```sh
anvilid dev --redirect-uri http://localhost:8082/callback
```

Note the printed `Client ID`, `Client secret`, `User email` and `User password`.

**Option B: the shared example seed** ([`examples/seed`](../seed/README.md)). It has the client
`example-go` (confidential, `client_secret_basic`, PKCE required, redirect URI exactly
`http://localhost:8082/callback`) and the user `alice@example.com`. The client secret comes from
the environment, so generate one per run:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_SEED=examples/seed anvilid serve
```

The same seed in a container is what `scripts/anvilid-ci-start.sh` (and the GitHub Action) start
in CI.

## 2. Set the environment and start the app

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `ANVILID_ISSUER` | yes | | Issuer URL exactly as AnvilID advertises it, without a trailing slash (`http://localhost:8080`) |
| `ANVILID_CLIENT_ID` | yes | | `dev-app` (option A) or `example-go` (option B) |
| `ANVILID_CLIENT_SECRET` | yes | | The printed secret (A) or `$EXAMPLE_CLIENT_SECRET` (B) |
| `APP_ADDR` | no | `localhost:8082` | Listen address |
| `APP_URL` | no | `http://localhost:8082` | Public base URL; the redirect URI is `$APP_URL/callback` |

```sh
cd examples/go
ANVILID_ISSUER=http://localhost:8080 \
ANVILID_CLIENT_ID=example-go \
ANVILID_CLIENT_SECRET="$EXAMPLE_CLIENT_SECRET" \
./run.sh
```

`run.sh` builds the app with the pinned modules (`go build -mod=readonly -o bin/example .`) and
runs it in the foreground.

## 3. Sign in

Open <http://localhost:8082>, choose **Sign in with AnvilID**, and sign in on AnvilID's login page
(option B: `alice@example.com` with the password from `examples/seed/default.ndjson`). You land
back on <http://localhost:8082> with "Signed in as alice@example.com".

## How CI tests it

```sh
scripts/example-signin.sh go    # or: just example go
```

The harness starts a seeded AnvilID container (`anvilid:ci`, built with `just docker-image`) and
this app (`run.sh`, with the contract in `example.env`). It then signs in twice with the shared
Playwright spec: once through AnvilID's login page, and once through the headless helper
(`tests/e2e/lib/headless-signin.ts`). Both checks expect to land on `http://localhost:8082` with
the user's email on the page. If port 8080 is taken locally, set `ANVILID_CI_PORT`.

The [testing guide](https://specianic.github.io/anvil-id/guides/testing-your-app.html) explains how
to run the same kind of test against your own app.

## Notes

- The issuer is plain `http://localhost:8080` here because that is a loopback development URL.
  Outside local development, run AnvilID behind https and use the https issuer.
- `ANVILID_ISSUER` must match the issuer in AnvilID's discovery document exactly:
  `oidc.NewProvider` fails on a mismatch, so `http://127.0.0.1:8080` does not work when AnvilID
  advertises `http://localhost:8080`.
- The `example-go` client requires PKCE. The app always sends an S256 code challenge and the
  matching verifier.
