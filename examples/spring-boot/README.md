# Spring Boot quickstart

A minimal Spring Boot app that signs a user in with AnvilID. Spring Security's `oauth2Login`
runs the OpenID Connect authorization code flow with PKCE (S256) against AnvilID. After the
callback, the app shows the signed-in user's email from the validated ID token.

The whole app is one `application.properties` (the registration `anvilid`) and one controller.
It has no security configuration class. Spring Boot's default security setup requires a
signed-in user for every page and sends anonymous users to AnvilID.

## Prerequisites

- Java 17 or newer (CI uses Temurin 21)
- No local Maven: `./mvnw` downloads Maven 3.9.16 and checks it against the SHA-256 in
  `.mvn/wrapper/maven-wrapper.properties`. The wrapper is Maven Wrapper 3.3.4, script-only, so
  the repository holds no wrapper jar.
- A running AnvilID (see below)

Pinned dependencies (`pom.xml`): `spring-boot-starter-parent` 4.2.0,
`spring-boot-starter-security-oauth2-client` and `spring-boot-starter-web`. In Spring Boot 4,
`spring-boot-starter-security-oauth2-client` replaces the deprecated
`spring-boot-starter-oauth2-client`.

## 1. Run AnvilID

**Option A: `anvilid dev`.** It creates an app client and a test user, then prints the client
id, the client secret, the user's email and the user's password:

```sh
anvilid dev --redirect-uri http://localhost:8081/login/oauth2/code/anvilid
```

Spring builds its redirect URI as `{baseUrl}/login/oauth2/code/{registrationId}`. AnvilID
matches redirect URIs exactly, so the registered URI must be
`http://localhost:8081/login/oauth2/code/anvilid`. This URI is also one of the defaults of
`anvilid dev`, so a plain `anvilid dev` works too.

**Option B: the shared example seed** ([`examples/seed`](../seed/README.md)). It provides the
client `example-spring` and the user `alice@example.com`:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_SEED=examples/seed anvilid serve
```

You can also run the seed in a container. `scripts/anvilid-ci-start.sh` does this, and so does
the AnvilID GitHub Action (`action.yml`), which runs that script:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_CI_IMAGE=ghcr.io/specianic/anvil-id:latest ANVILID_CI_SEED=examples/seed \
  ANVILID_CI_PASS_ENV=EXAMPLE_CLIENT_SECRET scripts/anvilid-ci-start.sh
```

## 2. Set the environment

| Variable | Example | Meaning |
| -------- | ------- | ------- |
| `ANVILID_ISSUER` | `http://localhost:8080` | AnvilID issuer, with no trailing slash. It must equal the `iss` in AnvilID's tokens, because Spring compares the two. |
| `ANVILID_CLIENT_ID` | `dev-app` or `example-spring` | Client id |
| `ANVILID_CLIENT_SECRET` | printed by `anvilid dev`, or `$EXAMPLE_CLIENT_SECRET` | Client secret. Spring sends it with HTTP Basic (`client_secret_basic`). |

`application.properties` reads these variables directly. Spring fetches the endpoints and keys
from `{ANVILID_ISSUER}/.well-known/openid-configuration` at startup, so AnvilID must already be
running when the app starts.

## 3. Start the app

```sh
cd examples/spring-boot
ANVILID_ISSUER=http://localhost:8080 \
ANVILID_CLIENT_ID=example-spring \
ANVILID_CLIENT_SECRET="$EXAMPLE_CLIENT_SECRET" \
./run.sh
```

`run.sh` builds the jar with `./mvnw -q -B package -DskipTests` and runs it on port 8081.
On Windows, use `mvnw.cmd package -DskipTests`, then `java -jar target\app.jar`, with the same
variables set.

## 4. Sign in

Open <http://localhost:8081>. You are sent to AnvilID's login page. Sign in with the test user
(the printed user, or `alice@example.com` with the password in
[`examples/seed`](../seed/README.md)). You come back to the app, which shows
"Signed in as alice@example.com".

"Sign out" opens Spring Security's logout confirmation page. Confirming it ends the app's
session only. The AnvilID session stays, so the next sign-in skips the login page.

## How CI tests it

```sh
scripts/example-signin.sh spring-boot   # or: just example spring-boot
```

The harness starts a seeded AnvilID container (`anvilid:ci`, built with `just docker-image`) and
runs `run.sh`. It then signs in with Playwright twice: once through AnvilID's login page, and
once through the headless helper `tests/e2e/lib/headless-signin.ts`. `example.env` declares
the app URL (`http://localhost:8081`), the client (`example-spring`) and the login path
(`/oauth2/authorization/anvilid`). The examples workflow runs the same check on every change.

To test your own app the same way, see
[Testing your app against AnvilID](https://specianic.github.io/anvil-id/guides/testing-your-app.html).

## Notes

- **PKCE.** The app has no PKCE code or configuration. Spring Security 7 sends a PKCE challenge
  for `authorization_code` registrations by default, confidential clients included. AnvilID
  requires PKCE for this client and accepts only the `S256` method, so the passing sign-in test
  proves that Spring sends an S256 challenge.
- **http issuer.** `http://localhost:8080` works because AnvilID treats an http URL on a
  loopback host as a development URL. Outside local development, run AnvilID on https, use the
  https issuer, and use https redirect URIs.
- **Port.** The app listens on 8081 (`server.port`) to match the registered redirect URI. If
  you change the port, register the new redirect URI too.
