# Go quickstart

A standard-library `net/http` app using [go-oidc](https://github.com/coreos/go-oidc) and `golang.org/x/oauth2`: authorization code flow with PKCE (S256), `state` and `nonce`, ID token verification, the email from the ID token or UserInfo, and logout through AnvilID's end-session endpoint.

The example lives in [`examples/go`](https://github.com/specianic/anvil-id/tree/main/examples/go); its [README](https://github.com/specianic/anvil-id/blob/main/examples/go/README.md) has every detail.

| Component | Version |
|---|---|
| github.com/coreos/go-oidc/v3 | v3.22.0 |
| golang.org/x/oauth2 | v0.36.0 |
| Go | 1.25 (`go 1.25.0` in go.mod) |

## 1. Run AnvilID

The app's redirect URI is `http://localhost:8082/callback`, and the client in AnvilID must list exactly that URI.

**Option A: `anvilid dev`** (its default redirect URIs include this one). It prints the client id
(`dev-app`), the client secret and a test user's email and password:

```sh
anvilid dev
# or with the container image:
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/specianic/anvil-id:1.1.0 dev --listen 0.0.0.0:8080
```

**Option B: the example seed** ([`examples/seed`](https://github.com/specianic/anvil-id/tree/main/examples/seed)), with the
client `example-go` and the user `alice@example.com` (password `alice-example-password`, a
public test value). Run from a checkout of the repository:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_SEED=examples/seed anvilid serve
```

## 2. Set the environment

| Variable | Value |
|---|---|
| `ANVILID_ISSUER` | `http://localhost:8080`, exactly as printed (no trailing slash) |
| `ANVILID_CLIENT_ID` | `dev-app` (A) or `example-go` (B) |
| `ANVILID_CLIENT_SECRET` | The printed client secret (A) or `$EXAMPLE_CLIENT_SECRET` (B) |

## 3. Start the app

From the repository root, with the option B values (use the printed values for option A):

```sh
ANVILID_ISSUER=http://localhost:8080 \
ANVILID_CLIENT_ID=example-go \
ANVILID_CLIENT_SECRET="$EXAMPLE_CLIENT_SECRET" \
examples/go/run.sh
```

`run.sh` builds the app into `bin/` (with `GOTOOLCHAIN=auto` unless set) and runs it on `http://localhost:8082`.

## 4. Sign in

Open <http://localhost:8082>, choose **Sign in with AnvilID** and sign in. The page shows "Signed in as `<email>`".

## The integration

From [`main.go`](https://github.com/specianic/anvil-id/blob/main/examples/go/main.go) (abridged):

```go
provider, err := oidc.NewProvider(ctx, issuer) // issuer must match exactly

conf := oauth2.Config{
	ClientID:     clientID,
	ClientSecret: clientSecret,
	Endpoint:     provider.Endpoint(),
	RedirectURL:  baseURL + "/callback",
	Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
}
verifier := provider.Verifier(&oidc.Config{ClientID: clientID})

// on /login
pkce := oauth2.GenerateVerifier()
authURL := conf.AuthCodeURL(state, oauth2.S256ChallengeOption(pkce), oidc.Nonce(nonce))
```

- go-oidc refuses discovery when the issuer in the discovery document differs from `ANVILID_ISSUER` (`issuer URL provided to client ... did not match`): use the exact printed issuer.

## What CI verifies

On every change to AnvilID or to the example, the `examples` workflow runs
`scripts/example-signin.sh go`: it starts AnvilID with the example seed, starts this app
with `run.sh`, and signs in twice with Playwright, once through AnvilID's login page and once
through the [headless helper](../guides/testing-your-app.md#headless-sign-in). Both must land on
the app's page showing the user's email. Run it locally with `just example go` (needs
Docker and the `anvilid:ci` image from `just docker-image`). To do the same in your own app's CI, see
[Test your app against AnvilID](../guides/testing-your-app.md) and [CI recipes](../guides/ci.md).
