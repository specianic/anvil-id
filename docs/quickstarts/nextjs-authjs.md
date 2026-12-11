# Next.js with Auth.js quickstart

A minimal Next.js App Router app that signs in through Auth.js v5 (beta) with AnvilID as a generic OpenID Connect provider (`type: "oidc"`): authorization code flow with PKCE (S256). The home page shows "Signed in as `<email>`" with a sign-out button.

The example lives in [`examples/nextjs-authjs`](https://github.com/specianic/anvil-id/tree/main/examples/nextjs-authjs); its [README](https://github.com/specianic/anvil-id/blob/main/examples/nextjs-authjs/README.md) has every detail.

| Component | Version |
|---|---|
| next | 16.5.1 |
| next-auth | 5.0.0-beta.32 (`@auth/core` 0.41.3) |
| react, react-dom | 19.3.1 |
| Node.js | 20.9 or newer (CI uses 22) |

## 1. Run AnvilID

The app's redirect URI is `http://localhost:3000/api/auth/callback/anvilid`, and the client in AnvilID must list exactly that URI.

**Option A: `anvilid dev`** (its default redirect URIs include this one). It prints the client id
(`dev-app`), the client secret and a test user's email and password:

```sh
anvilid dev
# or with the container image:
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/specianic/anvil-id:1.1.0 dev --listen 0.0.0.0:8080
```

**Option B: the example seed** ([`examples/seed`](https://github.com/specianic/anvil-id/tree/main/examples/seed)), with the
client `example-nextjs` and the user `alice@example.com` (password `alice-example-password`, a
public test value). Run from a checkout of the repository:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_SEED=examples/seed anvilid serve
```

## 2. Set the environment

| Variable | Value |
|---|---|
| `ANVILID_ISSUER` | `http://localhost:8080`, exactly as printed (no trailing slash) |
| `ANVILID_CLIENT_ID` | `dev-app` (A) or `example-nextjs` (B) |
| `ANVILID_CLIENT_SECRET` | The printed client secret (A) or `$EXAMPLE_CLIENT_SECRET` (B) |

## 3. Start the app

From the repository root, with the option B values (use the printed values for option A):

```sh
ANVILID_ISSUER=http://localhost:8080 \
ANVILID_CLIENT_ID=example-nextjs \
ANVILID_CLIENT_SECRET="$EXAMPLE_CLIENT_SECRET" \
examples/nextjs-authjs/run.sh
```

`run.sh` maps the variables onto `AUTH_ANVILID_ISSUER`, `AUTH_ANVILID_ID` and `AUTH_ANVILID_SECRET`, generates `AUTH_SECRET` per run unless set, sets `AUTH_URL=http://localhost:3000`, then runs `npm ci`, `next build` and `next start -p 3000`.

## 4. Sign in

Open <http://localhost:3000>, choose **Sign in with AnvilID** and sign in with the test user. The home page shows "Signed in as `<email>`".

## The integration

From [`auth.ts`](https://github.com/specianic/anvil-id/blob/main/examples/nextjs-authjs/auth.ts):

```ts
import NextAuth from "next-auth";

export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [
    {
      id: "anvilid",
      name: "AnvilID",
      type: "oidc",
      issuer: process.env.AUTH_ANVILID_ISSUER,
      clientId: process.env.AUTH_ANVILID_ID,
      clientSecret: process.env.AUTH_ANVILID_SECRET,
      idToken: false, // read email and profile from UserInfo
    },
  ],
});
```

- **`idToken: false` is required.** Without it the session has no email or name: Auth.js takes the profile from the ID token, and AnvilID returns the email and profile claims from UserInfo when it issues an access token. With `idToken: false` Auth.js still validates the ID token and checks that UserInfo's `sub` matches.
- **Alternative from AnvilID 1.1.1.** An administrator can set `id_token_scope_claims: true` on the client, which also puts the claims of the granted `profile` and `email` scopes in the ID token (dynamically registered and metadata-document clients cannot enable it). The example and its seed keep `idToken: false`, the setup CI tests, and run on 1.1.0. See [the troubleshooting entry](../guides/testing-your-app.md#troubleshooting) for the rules and why the option is off by default.

  ```yaml
  clients:
    - client_id: my-app
      id_token_scope_claims: true   # AnvilID 1.1.1 or later
  ```
- Auth.js's own sign-in endpoint is a POST with a CSRF token, so the example has a `GET /login` route that calls `signIn("anvilid")` server-side.
- Port 3000 is shared with the Express quickstart; run one of them at a time.

## What CI verifies

On every change to AnvilID or to the example, the `examples` workflow runs
`scripts/example-signin.sh nextjs-authjs`: it starts AnvilID with the example seed, starts this app
with `run.sh`, and signs in twice with Playwright, once through AnvilID's login page and once
through the [headless helper](../guides/testing-your-app.md#headless-sign-in). Both must land on
the app's page showing the user's email. Run it locally with `just example nextjs-authjs` (needs
Docker and the `anvilid:ci` image from `just docker-image`). To do the same in your own app's CI, see
[Test your app against AnvilID](../guides/testing-your-app.md) and [CI recipes](../guides/ci.md).
