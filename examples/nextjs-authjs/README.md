# Next.js + Auth.js quickstart

A minimal [Next.js](https://nextjs.org) App Router app that signs users in with AnvilID through
[Auth.js](https://authjs.dev) (the `next-auth` v5 package). It uses AnvilID as a generic OpenID
Connect provider with the authorization code flow and PKCE (S256), and shows the signed-in user's
email.

Auth.js v5 is still published as a **beta** (`next-auth@5.0.0-beta.32`). The example pins it
exactly, together with the other dependencies:

| Package | Version |
|---|---|
| `next` | 16.5.1 |
| `next-auth` (Auth.js v5, beta; uses `@auth/core` 0.41.3) | 5.0.0-beta.32 |
| `react`, `react-dom` | 19.3.1 |

## What is in here

| File | Purpose |
|---|---|
| `auth.ts` | The Auth.js configuration: one OIDC provider with the id `anvilid` |
| `app/api/auth/[...nextauth]/route.ts` | Auth.js endpoints, including the callback `/api/auth/callback/anvilid` |
| `app/login/route.ts` | `GET /login` starts the sign-in server-side (Auth.js's own sign-in endpoint is a POST with a CSRF token) |
| `app/page.tsx` | Shows "Signed in as `<email>`" with a sign-out button, or a sign-in button |
| `run.sh` | Installs the pinned dependencies, builds, and starts the app on port 3000 |
| `example.env` | Values for the automated sign-in test (see [How CI tests it](#how-ci-tests-it)) |

## Prerequisites

- Node.js 20.9 or newer (CI uses Node.js 22)
- `openssl` (run.sh uses it to generate `AUTH_SECRET`)
- AnvilID 1.1 or newer: the `anvilid` binary, or Docker for the image
  `ghcr.io/specianic/anvil-id:1.1.0`

## 1. Run AnvilID

The app's redirect URI is `http://localhost:3000/api/auth/callback/anvilid`. The client
registered in AnvilID must list exactly that URI.

**Option A: `anvilid dev`.** It provisions an app client and a test user, and prints the
client id, the client secret and the user's password:

```sh
anvilid dev --redirect-uri http://localhost:3000/api/auth/callback/anvilid
```

Use the printed `Issuer`, `Client ID` (`dev-app`) and `Client secret` in step 2.

**Option B: the shared example seed** ([`examples/seed`](../seed/README.md)). It registers the
client `example-nextjs` with this redirect URI and the user `alice@example.com`. The client
secret comes from the environment:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_SEED=examples/seed anvilid serve
```

In CI, `scripts/anvilid-ci-start.sh` and the repository's GitHub Action start the same seeded
AnvilID in a container.

## 2. Set the environment and start the app

| Variable | Meaning | Example |
|---|---|---|
| `ANVILID_ISSUER` | AnvilID's public URL, exactly as printed (no trailing slash) | `http://localhost:8080` |
| `ANVILID_CLIENT_ID` | The client id | `dev-app` or `example-nextjs` |
| `ANVILID_CLIENT_SECRET` | The client secret | printed by `anvilid dev`, or `$EXAMPLE_CLIENT_SECRET` |

```sh
cd examples/nextjs-authjs
ANVILID_ISSUER=http://localhost:8080 \
ANVILID_CLIENT_ID=example-nextjs \
ANVILID_CLIENT_SECRET="$EXAMPLE_CLIENT_SECRET" \
./run.sh
```

`run.sh` runs `npm ci`, `next build` and `next start -p 3000`. It passes the three values to
Auth.js as `AUTH_ANVILID_ISSUER`, `AUTH_ANVILID_ID` and `AUTH_ANVILID_SECRET`, generates a new
`AUTH_SECRET` (the key Auth.js encrypts its session cookie with) on every start unless you set
one, and sets `AUTH_URL=http://localhost:3000`. Because the secret changes on every start,
sessions do not survive a restart; set `AUTH_SECRET` yourself to keep them.

## 3. Sign in

Open <http://localhost:3000> and choose **Sign in with AnvilID** (or open
<http://localhost:3000/login>). Sign in on AnvilID's login page with the user from step 1. You
land back on the home page, which shows `Signed in as alice@example.com` (or the `anvilid dev`
user's email). **Sign out** clears the Auth.js session.

## Notes

- **PKCE.** For a provider with `type: "oidc"`, Auth.js reads the discovery document from
  `issuer` and uses PKCE with `S256` (its default `checks` is `["pkce"]`). AnvilID advertises
  only `S256` and the seeded client requires PKCE, so a successful sign-in shows PKCE is in use.
- **Email from UserInfo.** AnvilID's ID token identifies the user (`sub`) but does not carry the
  `email` and profile claims when an access token is issued. `idToken: false` in `auth.ts` makes
  Auth.js fetch them from the UserInfo endpoint. Auth.js still validates the ID token and checks
  that UserInfo's `sub` matches it. Without that setting, the session has no email. From AnvilID
  1.1.1 an administrator can instead set `id_token_scope_claims: true` on the client, which puts
  the granted `profile` and `email` claims in the ID token; this example and its seed keep
  `idToken: false` (see the
  [testing guide](https://specianic.github.io/anvil-id/guides/testing-your-app.html#troubleshooting)).
- **http issuer.** `http://localhost:8080` works because AnvilID treats loopback URLs as a
  development setup, and `@auth/core` 0.41.3 allows plain-http requests for discovery, the token
  request and UserInfo. In production, run AnvilID behind https and use that URL as the issuer.
- **Issuer string.** Use exactly the URL AnvilID prints. `http://127.0.0.1:8080` is a different
  issuer than `http://localhost:8080`, and the ID token check fails.

## How CI tests it

```sh
scripts/example-signin.sh nextjs-authjs     # or: just example nextjs-authjs
```

The harness starts a seeded AnvilID container (`anvilid:ci`, built with `just docker-image`),
runs `run.sh` with `ANVILID_ISSUER`, `ANVILID_CLIENT_ID` and `ANVILID_CLIENT_SECRET`, and runs a
shared Playwright spec that signs in twice: through AnvilID's login page, and through the headless
helper (`tests/e2e/lib/headless-signin.ts`). Both must end on `http://localhost:3000` with the
user's email on the page. `example.env` tells the harness the app's URL, the client id and the
login path. The client secret is generated for each run; none is committed. Set
`ANVILID_CI_PORT` if port 8080 is taken locally.

The guide [Test your app against AnvilID](https://specianic.github.io/anvil-id/guides/testing-your-app.html)
covers local development, CI and seeding in more detail.
