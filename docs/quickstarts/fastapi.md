# FastAPI quickstart

A one-file FastAPI app using [Authlib](https://docs.authlib.org/)'s Starlette client: authorization code flow with PKCE (S256), `state` and `nonce`, ID token validation by Authlib, and the user's email from UserInfo in a signed session cookie.

The example lives in [`examples/fastapi`](https://github.com/specianic/anvil-id/tree/main/examples/fastapi); its [README](https://github.com/specianic/anvil-id/blob/main/examples/fastapi/README.md) has every detail.

| Component | Version |
|---|---|
| fastapi | 0.162.5 |
| authlib | 1.9.11 |
| uvicorn | 0.54.0 |
| starlette | 1.7.0 |
| Python | 3.10 or newer (CI uses 3.12) |

## 1. Run AnvilID

The app's redirect URI is `http://localhost:8000/callback`, and the client in AnvilID must list exactly that URI.

**Option A: `anvilid dev`** (its default redirect URIs include this one). It prints the client id
(`dev-app`), the client secret and a test user's email and password:

```sh
anvilid dev
# or with the container image:
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/specianic/anvil-id:1.1.1 dev --listen 0.0.0.0:8080
```

**Option B: the example seed** ([`examples/seed`](https://github.com/specianic/anvil-id/tree/main/examples/seed)), with the
client `example-fastapi` and the user `alice@example.com` (password `alice-example-password`, a
public test value). Run from a checkout of the repository:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_SEED=examples/seed anvilid serve
```

## 2. Set the environment

| Variable | Value |
|---|---|
| `ANVILID_ISSUER` | `http://localhost:8080`, exactly as printed (no trailing slash) |
| `ANVILID_CLIENT_ID` | `dev-app` (A) or `example-fastapi` (B) |
| `ANVILID_CLIENT_SECRET` | The printed client secret (A) or `$EXAMPLE_CLIENT_SECRET` (B) |

## 3. Start the app

From the repository root, with the option B values (use the printed values for option A):

```sh
ANVILID_ISSUER=http://localhost:8080 \
ANVILID_CLIENT_ID=example-fastapi \
ANVILID_CLIENT_SECRET="$EXAMPLE_CLIENT_SECRET" \
examples/fastapi/run.sh
```

`run.sh` creates a virtual environment in `.venv`, installs the fully pinned `requirements.txt` and starts uvicorn on `http://localhost:8000`.

## 4. Sign in

Open <http://localhost:8000>, choose **Log in with AnvilID** and sign in. You land on `/`, which shows "Signed in as `<email>`".

## The integration

From [`app.py`](https://github.com/specianic/anvil-id/blob/main/examples/fastapi/app.py):

```python
oauth.register(
    "anvilid",
    server_metadata_url=f"{ISSUER}/.well-known/openid-configuration",
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET,
    client_kwargs={"scope": "openid email profile", "code_challenge_method": "S256"},
)
```

- `/logout` clears only the app's session, not the AnvilID session.

## What CI verifies

On every change to AnvilID or to the example, the `examples` workflow runs
`scripts/example-signin.sh fastapi`: it starts AnvilID with the example seed, starts this app
with `run.sh`, and signs in twice with Playwright, once through AnvilID's login page and once
through the [headless helper](../guides/testing-your-app.md#headless-sign-in). Both must land on
the app's page showing the user's email. Run it locally with `just example fastapi` (needs
Docker and the `anvilid:ci` image from `just docker-image`). To do the same in your own app's CI, see
[Test your app against AnvilID](../guides/testing-your-app.md) and [CI recipes](../guides/ci.md).
