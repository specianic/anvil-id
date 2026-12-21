# Test your app against AnvilID

This guide is for developers whose application signs users in with AnvilID. It shows how to run
AnvilID next to your app while you develop, how to start a prepared instance in tests and CI, and
how tests sign in, read the emails AnvilID sends and use the admin API. Everything here works
against the real server: AnvilID has no test-only endpoints, no mock mode and no way to mint
tokens without signing in.

The features used here (`anvilid dev`, seeding on start, the development mailbox and the
automation admin client) arrived in AnvilID 1.1. The operator reference for them is in
[Operating AnvilID](../OPERATIONS.md#configuration-keys-added-in-11).

Contents: [Local development](#local-development) · [Seeding](#seeding) ·
[Browser sign-in tests](#browser-sign-in-tests) · [Headless sign-in](#headless-sign-in) ·
[Reading emails](#reading-emails) · [Admin API from tests](#admin-api-from-tests) ·
[Running AnvilID in CI](#running-anvilid-in-ci) · [Testcontainers](#testcontainers) ·
[A second tenant as an upstream provider](#a-second-tenant-as-an-upstream-provider) ·
[Troubleshooting](#troubleshooting)

## The pieces

| Need | Use |
|---|---|
| An identity provider on your laptop | `anvilid dev` |
| A known set of clients and users at every start | A seed directory (`ANVILID_SEED`) |
| Sign-in in an end-to-end test | The hosted login page, or the headless helper for Playwright |
| Codes and links from emails | The development mailbox (`/dev/mailbox/api/messages/latest?to=`) |
| Setup and assertions through the API | The automation admin client (`ANVILID_ADMIN_CLIENT_ID`), or an admin API client created in the console for a long-lived instance |
| AnvilID in CI | The GitHub Action, or a recipe from [CI recipes](ci.md) |
| AnvilID started by the test suite | Testcontainers |

Working apps for six frameworks, each signed in to by CI on every change, are listed in the
[quickstarts](../quickstarts/).

## Local development

```sh
anvilid dev
```

`anvilid dev` starts the normal server on `http://localhost:8080` with a fresh SQLite database in
a temporary directory (deleted on exit), and prints, once it is ready:

```text
AnvilID development instance is ready
Issuer: http://localhost:8080
Discovery: http://localhost:8080/.well-known/openid-configuration
Client ID: dev-app
Client secret: <random>
Redirect URIs: http://localhost:3000/callback http://localhost:3000/api/auth/callback/anvilid http://localhost:5173/callback http://localhost:8000/callback http://localhost:8081/login/oauth2/code/anvilid http://localhost:8082/callback http://localhost:8083/callback
User email: dev@example.com
User password: <random>
Admin client ID: dev-admin
Admin client secret: <random>
Admin token endpoint: http://localhost:8080/t/system/token
Mailbox: http://localhost:8080/dev/mailbox
Data directory: /tmp/anvilid-dev-<uuid> (deleted on exit)
Listening: 127.0.0.1:8080
Note: login rate limit raised to 1200 requests per minute for development
Note: passwords are checked against the HIBP range API; pass --breach-check off to work offline
```

Point your app at the printed `Issuer`, `Client ID` and `Client secret`, and sign in with the
printed user. `dev-app` is a confidential web client (`client_secret_basic`, authorization code
with PKCE S256 required, refresh tokens, scopes `openid profile email offline_access`, no consent
screen).

**Redirect URIs.** Redirect URIs match exactly. The defaults cover the callback paths of the
quickstart apps. If your app uses another one, pass it (repeatable; it replaces the defaults):

```sh
anvilid dev --redirect-uri http://localhost:4000/auth/callback
```

Useful options (every `anvilid serve` flag works too):

| Option | Effect |
|---|---|
| `--port 9000` | Issuer `http://localhost:9000` |
| `--data ./anvilid-dev` | Keep the database; the generated credentials are reused on the next run |
| `--client-secret`, `--user-password` | Fixed values instead of random ones (for example from a `.env` file) |
| `--seed ./seed` | Apply your own [seed](#seeding) on top |
| `--breach-check off` | Do not check passwords against the HIBP range API (offline work) |

With the container image, listen on all interfaces inside the container and publish the port on
your machine's loopback only:

```sh
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/specianic/anvil-id:1.5.0 dev --listen 0.0.0.0:8080
```

The instance is for development only: `anvilid dev` refuses a public URL that is not
`http://localhost`, `127.0.0.1` or `[::1]`, and the mailbox it turns on shows every sign-in code
to anyone who can reach it. Details: [anvilid dev](../OPERATIONS.md#anvilid-dev).

## Seeding

A seed makes every start of AnvilID produce the same tenants, clients and users. Point
`ANVILID_SEED` (or `--seed`) at a file or directory:

```text
seed/
├── default.yaml        # tenant configuration documents (*.yaml, *.yml), applied first
└── default.ndjson      # users for tenant "default" (<slug>.ndjson or <slug>.users.ndjson)
```

The documents use the [declarative tenant configuration](../CONFIG-YAML.md) format (the output of
`anvilid config export`); the user files use the [user import](../IMPORT-EXPORT.md) format. A
client from the repository's
[example seed](https://github.com/specianic/anvil-id/tree/main/examples/seed):

```yaml
version: 1
kind: TenantConfig
tenant:
  slug: default
  display_name: Default
clients:
  - client_id: example-express
    name: Express example
    client_type: confidential
    application_type: web
    auth_method: client_secret_basic
    secret: {env: EXAMPLE_CLIENT_SECRET}
    redirect_uris: [http://localhost:3000/callback]
    post_logout_redirect_uris: [http://localhost:3000/]
    grant_types: [authorization_code, refresh_token]
    scopes: [openid, profile, email, offline_access]
    require_pkce: true
    consent_mode: skip_first_party
```

and its test user (one JSON object per line):

```json
{"email": "alice@example.com", "email_verified": true, "claims": {"name": "Alice Example"}, "password": {"scheme": "plaintext", "password": "alice-example-password"}}
```

Start with it:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"   # give the same value to your app
ANVILID_SEED=./seed anvilid serve
```

What to know:

- **Secrets come from outside the seed.** Confidential clients need a secret in the seed, usually
  `{env: NAME}` or `{file: path}`. A missing variable stops startup with an error naming it.
  AnvilID never generates a secret for a seed. Never commit a real secret into a seed.
- **Idempotent.** The seed runs on every start. Documents are applied without pruning, and
  existing users are never changed, so a restart with the same seed changes nothing.
- **Fail fast.** An invalid document, an unknown file or a rejected user record stops startup
  before the port opens, with the file and line in the error.
- **Plaintext passwords are for test fixtures only.** The `plaintext` scheme is accepted only on
  development URLs (`http://localhost`, `127.0.0.1`, `[::1]`); anywhere else the record is rejected
  with `plaintext_not_allowed`. A password in a seed is public; never reuse it.
- **Containers** run as a nonroot user: mount the seed read-only and make it world-readable
  (`chmod -R o+rX seed`).

Full rules: [Seeding on start](../OPERATIONS.md#seeding-on-start).

## Browser sign-in tests

The most faithful test drives a real browser through your app's sign-in: your app redirects to
AnvilID, the test fills the hosted login page, and AnvilID redirects back. The login page's fields
have stable ids (`#identifier`, `#password`, `#login-submit`). With Playwright:

```ts
import { test, expect } from '@playwright/test';

const issuer = process.env.ANVILID_ISSUER!;            // e.g. http://localhost:8080

test('signs in through the login page', async ({ page }) => {
  await page.goto('http://localhost:3000/login');      // your app's sign-in route
  await expect(page).toHaveURL(new RegExp(`^${issuer}/ui/login`));
  await page.locator('#identifier').fill('alice@example.com');
  await page.locator('#password').fill(process.env.TEST_USER_PASSWORD!);
  await page.locator('#login-submit').click();
  await expect(page).toHaveURL(/^http:\/\/localhost:3000/);
  await expect(page.locator('body')).toContainText('alice@example.com');
});
```

This is the first test of the shared
[examples spec](https://github.com/specianic/anvil-id/blob/main/tests/e2e/specs/examples.spec.ts)
that every quickstart app passes in CI.

## Headless sign-in

Most tests need a signed-in user, not a test of the login page. The headless helper
[`tests/e2e/lib/headless-signin.ts`](https://github.com/specianic/anvil-id/blob/main/tests/e2e/lib/headless-signin.ts)
signs a Playwright browser context in through AnvilID's public flow API, without rendering the
login page. Copy the file into your suite (it depends only on `@playwright/test`):

```ts
import { test, expect } from '@playwright/test';
import { signInHeadless } from './headless-signin';

test('profile shows the user', async ({ page }) => {
  await signInHeadless(page, {
    appLoginUrl: 'http://localhost:3000/login',   // redirects to AnvilID
    issuer: 'http://localhost:8080',              // or http://localhost:8080/t/<tenant>
    email: 'alice@example.com',
    password: process.env.TEST_USER_PASSWORD!,
  });
  await expect(page.locator('body')).toContainText('alice@example.com');
});
```

It follows your app's redirects to `…/ui/login?request=…` (your app's state, nonce and PKCE
cookies land in the browser context on the way), starts a login flow with
`POST /api/flows/v1/login`, submits the password, and navigates to the returned `continue_to`, so
AnvilID issues the code and your app's callback runs exactly as after the hosted page. Accounts
with a second factor or a single sign-on connection need the hosted pages; the helper fails with
the step it reached. Errors never contain the password.

Apps with their own login screen use the same flow API directly:
[browser mode](../HEADLESS.md#browser-mode-single-page-apps) for single-page apps, and
[native mode](../HEADLESS.md#native-apps) for first-party mobile and desktop apps (a client
registered with `headless_native: true`, starting from a pushed authorization request).

## Reading emails

With the development mailbox on (`anvilid dev` does this; elsewhere `ANVILID_DEV_MAILBOX=true`
with a development public URL), AnvilID sends no email and keeps every message in memory instead.
Your test triggers the email (registration, a sign-in code, a recovery link, an invitation) and
reads it from the tenant's mailbox API:

```sh
curl -s "http://localhost:8080/dev/mailbox/api/messages/latest?to=alice@example.com"
```

```json
{
  "id": 7,
  "received_at": "2026-12-10T20:06:51Z",
  "to": "alice@example.com",
  "subject": "…",
  "template": "login_code",
  "text": "…",
  "links": ["…"],
  "codes": ["…"]
}
```

`codes` holds the one-time code of code mails; `links` holds the mail's main link first, then every
other http(s) URL in the text. For a tenant other than `default` the path is
`/t/<tenant>/dev/mailbox/api/messages/latest`. `GET /dev/mailbox/api/messages` lists all messages
(newest first), `DELETE /dev/mailbox/api/messages` clears the tenant's mailbox, and
`/dev/mailbox` is a page for humans.

**Poll.** Mail goes through AnvilID's outbox, which the background worker picks up every 2
seconds, so the message appears shortly after the action. `latest` answers 404 until then. Poll
with a timeout of about 10 seconds:

```ts
async function latestMail(issuer: string, to: string, timeoutMs = 10_000) {
  const url = `${issuer}/dev/mailbox/api/messages/latest?to=${encodeURIComponent(to)}`;
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const res = await fetch(url);
    if (res.ok) return (await res.json()) as { subject: string; codes: string[]; links: string[] };
    if (res.status !== 404) throw new Error(`mailbox answered ${res.status}`);
    if (Date.now() > deadline) throw new Error(`no mail for ${to} within ${timeoutMs} ms`);
    await new Promise((r) => setTimeout(r, 250));
  }
}
```

To be sure you read the mail your test just caused, clear the mailbox first or use a fresh
recipient address per test. The mailbox keeps the newest 500 messages and is emptied by a restart.

The mailbox is refused on non-development public URLs. It has no authentication, so keep
AnvilID on `127.0.0.1` (see [CI recipes](ci.md#networking-rules)).

## Admin API from tests

Tests often create users, read the audit log or check what a sign-in did. Give AnvilID an
automation admin client at start:

```sh
ANVILID_ADMIN_CLIENT_ID=test-admin \
ANVILID_ADMIN_CLIENT_SECRET="$(openssl rand -hex 32)" \
anvilid serve
```

That fits an instance the test run starts itself. For a long-lived instance that tests share
(staging, a shared test server), create an admin API client in its console instead
(**Security → Admin API access**, see [Admin API clients](../OPERATIONS.md#admin-api-clients)),
choose only the scopes the tests need, and keep its id and secret in your CI's secret store.

(`anvilid dev` creates `dev-admin` and prints its secret; the GitHub Action creates `ci-admin` and
returns its secret as an output.) Get a token with `client_credentials` and call the
[admin API](../reference.md):

```sh
TOKEN=$(curl -s -u "$ADMIN_CLIENT_ID:$ADMIN_CLIENT_SECRET" \
  -d grant_type=client_credentials -d "scope=admin:read admin:write" \
  "$ISSUER/t/system/token" | jq -r .access_token)

curl -s -H "Authorization: Bearer $TOKEN" "$ISSUER/api/admin/v1/tenants"
```

The same seed formats work through the API, which helps when AnvilID cannot see your files (for
example a CI service container): `POST /api/admin/v1/tenants/{slug}/config/apply` takes a tenant
document as JSON (inline secrets only), and `POST /api/admin/v1/tenants/{slug}/users/import`
takes NDJSON (`Content-Type: application/x-ndjson`, at most 1,000 records per request).
[`seed-via-api.sh`](https://github.com/specianic/anvil-id/blob/main/examples/ci/github/seed-via-api.sh)
does both for a seed directory.

The admin client is a full system administrator: generate its secret per run or keep it in your
CI's secret store, and never commit it. See
[Automation admin client](../OPERATIONS.md#automation-admin-client).

## Running AnvilID in CI

In GitHub Actions:

```yaml
- run: |
    s=$(openssl rand -hex 32)
    echo "::add-mask::$s"
    echo "EXAMPLE_CLIENT_SECRET=$s" >> "$GITHUB_ENV"
- id: anvilid
  uses: specianic/anvil-id@v1.5.0
  with:
    seed: examples/seed
    pass-env: EXAMPLE_CLIENT_SECRET
  env:
    ANVILID_BREACH_CHECK: "off"
- run: npm test
  env:
    ANVILID_ISSUER: ${{ steps.anvilid.outputs.issuer }}
```

[CI recipes](ci.md) has the Action's inputs and outputs, and recipes for a GitHub service
container, docker compose and GitLab CI.

## Testcontainers

When the test suite should own AnvilID's lifetime, start the image with
[Testcontainers](https://testcontainers.com/) as a generic container. The issuer must be known
before AnvilID starts, so pick a free host port first and map it to the container's 8080. Node
(`testcontainers` 12.2.2):

```js
import { GenericContainer, Wait } from "testcontainers";

const port = await freePort(); // listen(0) on 127.0.0.1, read the port, close
const issuer = `http://localhost:${port}`;
const container = await new GenericContainer("ghcr.io/specianic/anvil-id:1.5.0")
  .withExposedPorts({ container: 8080, host: port })
  .withEnvironment({
    ANVILID_PUBLIC_URL: issuer,
    ANVILID_SEED: "/seed",
    ANVILID_DEV_MAILBOX: "true",
    ANVILID_ADMIN_CLIENT_ID: "test-admin",
    ANVILID_ADMIN_CLIENT_SECRET: adminSecret,
    EXAMPLE_CLIENT_SECRET: clientSecret,
  })
  .withCopyDirectoriesToContainer([{ source: "examples/seed", target: "/seed" }])
  .withWaitStrategy(Wait.forHttp("/health/ready", 8080).forStatusCode(200))
  .start();
```

Rust (`testcontainers` 0.27.3):

```rust
let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
let issuer = format!("http://localhost:{port}");
let _container = GenericImage::new("ghcr.io/specianic/anvil-id", "1.5.0")
    .with_exposed_port(8080.tcp())
    .with_mapped_port(port, 8080.tcp())
    .with_env_var("ANVILID_PUBLIC_URL", issuer.as_str())
    .with_env_var("ANVILID_SEED", "/seed")
    .with_env_var("ANVILID_DEV_MAILBOX", "true")
    .with_env_var("EXAMPLE_CLIENT_SECRET", client_secret)
    .with_copy_to("/seed/default.yaml", std::fs::read("examples/seed/default.yaml")?)
    .with_copy_to("/seed/default.ndjson", std::fs::read("examples/seed/default.ndjson")?)
    .start()
    .await?;
// then poll {issuer}/health/ready until it answers 200
```

Both are tested in AnvilID's CI. The
[Testcontainers recipes](https://github.com/specianic/anvil-id/blob/main/examples/testcontainers/README.md)
have the full versions and recipes for Java, Go and Python (documented, not tested in CI).

## A second tenant as an upstream provider

AnvilID has no simulated social login. To test your app's "Sign in with …" path end to end, use
a second AnvilID tenant as the upstream OpenID Connect provider of the tenant your app uses. AnvilID's
end-to-end suite runs this setup
([`upstream-tenant.spec.ts`](https://github.com/specianic/anvil-id/blob/main/tests/e2e/specs/upstream-tenant.spec.ts)).
With the admin API:

1. Create tenant `upstream` (`POST /api/admin/v1/tenants`) with a verified test user and a
   confidential `client_secret_basic` web client (`consent_mode: skip_first_party`, scopes
   `openid profile email`). Its only redirect URI is the downstream tenant's upstream callback,
   for tenant `default` with connection slug `upstream`:
   `http://localhost:8080/ui/login/upstream/upstream/callback`.
2. On tenant `default`, create a generic OIDC connection
   (`POST /api/admin/v1/tenants/default/connections`):

   ```json
   {
     "slug": "upstream",
     "display_name": "Upstream tenant",
     "config": {
       "type": "oidc",
       "issuer": "http://localhost:8080/t/upstream",
       "client_id": "<upstream client id>",
       "scopes": ["openid", "profile", "email"],
       "fetch_userinfo": true
     },
     "secret": "<upstream client secret>"
   }
   ```

   **`fetch_userinfo: true` is required.** Without it the sign-in fails with `email_missing`,
   because AnvilID returns the email claims from UserInfo, not in the ID token (see
   [Troubleshooting](#troubleshooting)). From AnvilID 1.1.1 an alternative is to set
   `id_token_scope_claims: true` on the upstream tenant's client, which puts the granted
   `profile` and `email` claims in its ID token.
3. The login page of tenant `default` now shows a button for the connection (`#upstream-upstream`).
   The browser signs in on the upstream tenant's login page and returns to your app signed in. The
   first sign-in creates the user on `default`, with an unverified email (the default for a generic
   connection).

## Troubleshooting

**The ID token has no `email` or `name`.** AnvilID returns the `email` and `profile` scope claims
from the UserInfo endpoint, not in the ID token, whenever it also issues an access token (the
behaviour OpenID Connect Core section 5.4 describes). An app or library that reads the user only
from the ID token shows an empty email. Call UserInfo with the access token. In the quickstarts:
Auth.js v5 needs `idToken: false` on the provider; the Rust and Go examples fall back to
UserInfo; the FastAPI and Express examples read UserInfo; the Spring Boot example gets the email
through `oauth2Login` without extra code (its CI sign-in checks for it). The same applies when one AnvilID tenant signs in through another (`fetch_userinfo:
true`).

From AnvilID 1.1.1 there is an alternative for clients an administrator registered: the client
setting `id_token_scope_claims` (default `false`). When it is `true`, the ID token also carries the
claims of the granted `profile` and `email` scopes, built by the same code as UserInfo; UserInfo is
unchanged, and `address` and `phone` stay in UserInfo only. Mapped attribute claims keep their own
per-token rules. A refreshed ID token follows the scope issued on that refresh, so a narrowed
refresh drops the claims of the scopes it left out. Set it in the admin API (`PATCH` the client
with `"id_token_scope_claims": true`), in the console (the app's settings, Advanced settings, Tokens), or
in the [tenant configuration document](../CONFIG-YAML.md#pushed-authorization-requests-agents-and-headless-10):

```yaml
clients:
  - client_id: my-app
    id_token_scope_claims: true   # AnvilID 1.1.1 or later
```

Dynamically registered clients (RFC 7591, RFC 7592) and Client ID Metadata Document clients cannot
enable it: registration ignores the member, and an admin API request that sets it to `true` on
such a client is refused with `422`. The tenant document describes the desired state, so applying
a document whose client has no `id_token_scope_claims` key sets it back to `false`. A document
that uses the key needs 1.1.1 or later; older versions refuse unknown client keys.

The option is off by default because it makes every ID token larger and puts personal data in it.
ID tokens travel further than access tokens: an app sends one back as `id_token_hint` in the
logout URL, where it can end up in browser history and server logs, and client libraries often
store the ID token in a session cookie or write it to logs. Turn it on only for clients whose
library needs the claims in the ID token.

**Issuer mismatch (`localhost` vs `127.0.0.1`).** The issuer is exactly the public URL.
`http://127.0.0.1:8080` and `http://localhost:8080` are different issuers: token validation fails
on `iss` (libraries such as go-oidc refuse at discovery), and cookies set for one host name are not
sent to the other. Use the string AnvilID prints, without a trailing slash, in the app, the test
browser and the tests.

**`redirect_uri` rejected.** Redirect URIs match exactly, including scheme, host, port and path.
`http://127.0.0.1:3000/callback` does not match `http://localhost:3000/callback`.

**`429 Too Many Requests` during a test run.** The default sign-in limit is 10 requests per
minute and client IP, and a test suite signs in far more often from one address. `anvilid dev`
raises it to 1200 per minute. Elsewhere set `ANVILID_RATE_LIMIT_AUTH_PER_MINUTE` (the quickstart
harness uses 1200) for the test instance. Do not raise it in production, where it slows down
password guessing.

**Sign-in is slow or fails without network access.** By default AnvilID checks passwords against
the HIBP range API, which needs outbound HTTPS. Test instances can set `ANVILID_BREACH_CHECK=off`
(or `--breach-check off`); the quickstart harness does, because its test password is public and
CI should not depend on an outside service. Keep the check on in production.

**Startup stops with `seed failed`.** The error names the file and, for users, the line and
reason: an unset `{env: NAME}` variable, a confidential client without a secret, an unknown file in
the seed directory (only `*.yaml`, `*.yml`, `*.ndjson`, `*.md` and dotfiles are allowed),
`plaintext_not_allowed` on a non-development URL, or a seed not readable by the container's nonroot
user.

**`/dev/mailbox` answers 404.** The mailbox is off (set `ANVILID_DEV_MAILBOX=true`), the public
URL is not a development URL (startup refuses the combination), or the tenant path is missing
(`/t/<tenant>/dev/mailbox` for tenants other than `default`). `latest` also answers 404 while no
matching mail has arrived yet: poll.
