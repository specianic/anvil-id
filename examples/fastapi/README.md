# FastAPI quickstart

A minimal [FastAPI](https://fastapi.tiangolo.com/) app that signs a user in with AnvilID using
[Authlib](https://docs.authlib.org/)'s Starlette client. It shows:

- the OpenID Connect authorization code flow with PKCE (S256), `state` and `nonce`;
- discovery from `<issuer>/.well-known/openid-configuration`;
- ID token validation by Authlib (signature from the issuer's JWKS, `iss`, `aud`, `exp`, `nonce`);
- the signed-in user's email from UserInfo, kept in a signed session cookie
  (Starlette `SessionMiddleware`).

The whole app is [`app.py`](app.py): one page (`/`) plus `/login`, `/callback` and `/logout`.
`/logout` only clears the app's session; it does not end the AnvilID session.

## Prerequisites

- Python 3.10 or newer (CI uses 3.12)
- AnvilID 1.1 or newer (`anvilid dev` and seeding are 1.1 features), as the `anvilid` binary or
  the container image

The dependencies are pinned with `==` in [`requirements.txt`](requirements.txt), including the
transitive ones: `fastapi==0.162.5`, `authlib==1.9.11`, `httpx==0.29.0`, `itsdangerous==2.2.0`,
`uvicorn==0.54.0`, `starlette==1.7.0`.

## 1. Run AnvilID

**Option A: `anvilid dev`.** It creates a client and a verified test user and prints their
credentials:

```sh
anvilid dev --redirect-uri http://localhost:8000/callback
```

Note the printed `Client ID` (`dev-app`), `Client secret`, `User email` and `User password`.

**Option B: the shared example seed** ([`examples/seed`](../seed/README.md)), with the client
`example-fastapi` (redirect URI `http://localhost:8000/callback`) and the user
`alice@example.com`:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_SEED=examples/seed anvilid serve
```

In a container, `scripts/anvilid-ci-start.sh` (used by the AnvilID GitHub Action, `action.yml`)
starts the image with the same seed (`anvilid:ci` is built from this repository with
`just docker-image`):

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_CI_IMAGE=anvilid:ci ANVILID_CI_SEED=examples/seed \
  ANVILID_CI_PASS_ENV=EXAMPLE_CLIENT_SECRET scripts/anvilid-ci-start.sh
```

## 2. Configure and start the app

| Variable | Required | Meaning |
| -------- | -------- | ------- |
| `ANVILID_ISSUER` | yes | Issuer URL, exactly as AnvilID prints it: `http://localhost:8080` (no trailing slash) |
| `ANVILID_CLIENT_ID` | yes | `dev-app` (option A) or `example-fastapi` (option B) |
| `ANVILID_CLIENT_SECRET` | yes | The printed client secret (A) or `$EXAMPLE_CLIENT_SECRET` (B) |
| `APP_BASE_URL` | no | This app's URL, default `http://localhost:8000`. The redirect URI is `APP_BASE_URL/callback` and must be registered on the client exactly. |
| `SESSION_SECRET` | no | Key that signs the session cookie. Default: random per process, so a restart signs users out. |

```sh
cd examples/fastapi
ANVILID_ISSUER=http://localhost:8080 \
ANVILID_CLIENT_ID=example-fastapi \
ANVILID_CLIENT_SECRET="$EXAMPLE_CLIENT_SECRET" \
./run.sh
```

`run.sh` creates a virtual environment in `.venv`, installs `requirements.txt` and starts
uvicorn on `http://localhost:8000` (listening on 127.0.0.1). Set `PYTHON` to choose the
interpreter that creates the virtual environment.

## 3. Sign in

Open <http://localhost:8000>, choose **Log in with AnvilID** and sign in with the test user. You
land back on `/`, which shows `Signed in as <email>`.

## How CI tests it

```sh
scripts/example-signin.sh fastapi    # or: just example fastapi
```

The harness starts a seeded AnvilID container (`anvilid:ci`, built with `just docker-image`),
generates the client secret for the run, starts this app with `run.sh`, and signs in twice with
Playwright: through AnvilID's login page and through the headless helper
(`tests/e2e/lib/headless-signin.ts`). [`example.env`](example.env) declares the app's URL, client
and paths for the harness. The [testing guide](https://specianic.github.io/anvil-id/guides/testing-your-app.html)
explains how to do the same in your own app's CI.

## Notes

- **Plain http issuer.** `http://localhost:8080` works because it is a loopback development URL:
  AnvilID accepts http public URLs on loopback, and Authlib allows http for `localhost` and
  loopback addresses (`authlib.common.security.is_secure_transport`). Use https everywhere else.
- **PKCE.** `client_kwargs={"code_challenge_method": "S256"}` makes Authlib send an S256 code
  challenge and the verifier at the token endpoint. The seeded client requires PKCE, so the CI
  sign-in fails without it.
- **Client authentication.** Authlib's default token endpoint authentication is
  `client_secret_basic`, which is what the seeded client is registered with.
- `fastapi` 0.162.5 depends on `opentelemetry-api`. The API package alone records and exports
  nothing; this example installs no OpenTelemetry SDK or exporter.
