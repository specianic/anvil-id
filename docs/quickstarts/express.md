# Express quickstart

An Express 5 app using [openid-client](https://github.com/panva/openid-client) 6: authorization code flow with PKCE (S256), `state` and `nonce`, ID token validation by openid-client, the user's claims from UserInfo, a refresh-token grant (AnvilID rotates refresh tokens and the app stores the new one), RP-initiated logout and back-channel logout. The Express quickstart is the repository's sample relying party, which AnvilID's end-to-end tests use as well.

The example lives in [`examples/node-rp`](https://github.com/specianic/anvil-id/tree/main/examples/node-rp); its [README](https://github.com/specianic/anvil-id/blob/main/examples/node-rp/README.md) has every detail.

| Component | Version |
|---|---|
| express | 5.3.0 |
| openid-client | 6.9.1 |
| Node.js | 20 or newer (CI uses 22) |

## 1. Run AnvilID

The app's redirect URI is `http://localhost:3000/callback`, and the client in AnvilID must list exactly that URI.

**Option A: `anvilid dev`** (its default redirect URIs include this one). It prints the client id
(`dev-app`), the client secret and a test user's email and password:

```sh
anvilid dev
# or with the container image:
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/specianic/anvil-id:1.1.1 dev --listen 0.0.0.0:8080
```

**Option B: the example seed** ([`examples/seed`](https://github.com/specianic/anvil-id/tree/main/examples/seed)), with the
client `example-express` and the user `alice@example.com` (password `alice-example-password`, a
public test value). Run from a checkout of the repository:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_SEED=examples/seed anvilid serve
```

## 2. Set the environment

| Variable | Value |
|---|---|
| `ANVILID_ISSUER` | `http://localhost:8080`, exactly as printed (no trailing slash) |
| `ANVILID_CLIENT_ID` | `dev-app` (A) or `example-express` (B) |
| `ANVILID_CLIENT_SECRET` | The printed client secret (A) or `$EXAMPLE_CLIENT_SECRET` (B) |

## 3. Start the app

From the repository root, with the option B values (use the printed values for option A):

```sh
ANVILID_ISSUER=http://localhost:8080 \
ANVILID_CLIENT_ID=example-express \
ANVILID_CLIENT_SECRET="$EXAMPLE_CLIENT_SECRET" \
examples/node-rp/run.sh
```

`run.sh` runs `npm ci` and maps `ANVILID_ISSUER`, `ANVILID_CLIENT_ID` and `ANVILID_CLIENT_SECRET` onto the names `server.js` reads (`ISSUER`, `CLIENT_ID`, `CLIENT_SECRET`).

## 4. Sign in

Open <http://localhost:3000>, choose **Log in** and sign in. `/me` shows the claims from UserInfo, `/refresh` runs a refresh-token grant.

## The integration

From [`server.js`](https://github.com/specianic/anvil-id/blob/main/examples/node-rp/server.js) (abridged):

```js
import * as client from 'openid-client';

// openid-client refuses plain-http endpoints unless allowed; only for a loopback issuer.
const DEV_LOOPBACK = ISSUER.hostname === 'localhost' || ISSUER.hostname === '127.0.0.1';
const discoveryOptions = DEV_LOOPBACK ? { execute: [client.allowInsecureRequests] } : undefined;

const config = await client.discovery(
  ISSUER,
  CLIENT_ID,
  undefined,
  client.ClientSecretBasic(CLIENT_SECRET),
  discoveryOptions,
);
```

- Port 3000 is shared with the Next.js quickstart; run one of them at a time.

## What CI verifies

On every change to AnvilID or to the example, the `examples` workflow runs
`scripts/example-signin.sh node-rp`: it starts AnvilID with the example seed, starts this app
with `run.sh`, and signs in twice with Playwright, once through AnvilID's login page and once
through the [headless helper](../guides/testing-your-app.md#headless-sign-in). Both must land on
the app's page showing the user's email. Run it locally with `just example node-rp` (needs
Docker and the `anvilid:ci` image from `just docker-image`). To do the same in your own app's CI, see
[Test your app against AnvilID](../guides/testing-your-app.md) and [CI recipes](../guides/ci.md).
