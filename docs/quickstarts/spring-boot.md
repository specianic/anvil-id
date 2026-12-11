# Spring Boot quickstart

A Spring Boot app using Spring Security's default `oauth2Login` with a single registration, `anvilid`. There is no security configuration class and no PKCE code: Spring Security sends an S256 challenge by default, and AnvilID requires it for this client, so the passing CI sign-in proves it. The one page shows "Signed in as `<email>`" from the `OidcUser`.

The example lives in [`examples/spring-boot`](https://github.com/specianic/anvil-id/tree/main/examples/spring-boot); its [README](https://github.com/specianic/anvil-id/blob/main/examples/spring-boot/README.md) has every detail.

| Component | Version |
|---|---|
| spring-boot-starter-parent | 4.2.0 (`spring-boot-starter-security-oauth2-client`, `spring-boot-starter-web`) |
| Java | 17 or newer |
| Maven | 3.9.16 through the included Maven Wrapper (checksum-pinned) |

## 1. Run AnvilID

The app's redirect URI is `http://localhost:8081/login/oauth2/code/anvilid`, and the client in AnvilID must list exactly that URI.

**Option A: `anvilid dev`** (its default redirect URIs include this one). It prints the client id
(`dev-app`), the client secret and a test user's email and password:

```sh
anvilid dev
# or with the container image:
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/specianic/anvil-id:1.1.1 dev --listen 0.0.0.0:8080
```

**Option B: the example seed** ([`examples/seed`](https://github.com/specianic/anvil-id/tree/main/examples/seed)), with the
client `example-spring` and the user `alice@example.com` (password `alice-example-password`, a
public test value). Run from a checkout of the repository:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_SEED=examples/seed anvilid serve
```

## 2. Set the environment

| Variable | Value |
|---|---|
| `ANVILID_ISSUER` | `http://localhost:8080`, exactly as printed (no trailing slash) |
| `ANVILID_CLIENT_ID` | `dev-app` (A) or `example-spring` (B) |
| `ANVILID_CLIENT_SECRET` | The printed client secret (A) or `$EXAMPLE_CLIENT_SECRET` (B) |

## 3. Start the app

From the repository root, with the option B values (use the printed values for option A):

```sh
ANVILID_ISSUER=http://localhost:8080 \
ANVILID_CLIENT_ID=example-spring \
ANVILID_CLIENT_SECRET="$EXAMPLE_CLIENT_SECRET" \
examples/spring-boot/run.sh
```

`run.sh` builds the app with the Maven Wrapper and runs `target/app.jar` on port 8081. Spring reads the issuer's discovery document at startup, so AnvilID must be running first.

## 4. Sign in

Open <http://localhost:8081>; Spring redirects to AnvilID. Sign in with the test user and the page shows "Signed in as `<email>`".

## The integration

From [`src/main/resources/application.properties`](https://github.com/specianic/anvil-id/blob/main/examples/spring-boot/src/main/resources/application.properties):

```properties
server.port=8081

spring.security.oauth2.client.registration.anvilid.client-id=${ANVILID_CLIENT_ID}
spring.security.oauth2.client.registration.anvilid.client-secret=${ANVILID_CLIENT_SECRET}
spring.security.oauth2.client.registration.anvilid.scope=openid,profile,email

# No trailing slash: the value must equal the "iss" AnvilID puts in its tokens.
spring.security.oauth2.client.provider.anvilid.issuer-uri=${ANVILID_ISSUER}
```

- Spring's `/logout` ends only the local session (after a confirmation page); RP-initiated logout is not part of the example.

## What CI verifies

On every change to AnvilID or to the example, the `examples` workflow runs
`scripts/example-signin.sh spring-boot`: it starts AnvilID with the example seed, starts this app
with `run.sh`, and signs in twice with Playwright, once through AnvilID's login page and once
through the [headless helper](../guides/testing-your-app.md#headless-sign-in). Both must land on
the app's page showing the user's email. Run it locally with `just example spring-boot` (needs
Docker and the `anvilid:ci` image from `just docker-image`). To do the same in your own app's CI, see
[Test your app against AnvilID](../guides/testing-your-app.md) and [CI recipes](../guides/ci.md).
