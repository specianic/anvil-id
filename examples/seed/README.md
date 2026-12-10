# Example seed

A seed directory for `anvilid serve` (`ANVILID_SEED`) used by the framework examples, the CI
example matrix and the GitHub Action tests. It turns a fresh AnvilID into an instance with apps
and a test user, with no clicks.

| File | Contents |
| ---- | -------- |
| `default.yaml` | Tenant configuration for tenant `default`: one confidential web client per example (`example-express`, `example-nextjs`, `example-spring`, `example-fastapi`, `example-go`, `example-rust`). Each uses `client_secret_basic`, `authorization_code` + `refresh_token`, PKCE, exact `http://localhost` redirect URIs and post-logout URIs for the app root. |
| `default.ndjson` | One verified test user for tenant `default`: `alice@example.com`, name "Alice Example", password `alice-example-password`. |

| Client | Redirect URI |
| ------ | ------------ |
| `example-express` | `http://localhost:3000/callback` |
| `example-nextjs` | `http://localhost:3000/api/auth/callback/anvilid` |
| `example-spring` | `http://localhost:8081/login/oauth2/code/anvilid` |
| `example-fastapi` | `http://localhost:8000/callback` |
| `example-go` | `http://localhost:8082/callback` |
| `example-rust` | `http://localhost:8083/callback` |

## The client secret

The seed contains no secret. Every client reads its secret from the environment variable
`EXAMPLE_CLIENT_SECRET` (`secret: {env: EXAMPLE_CLIENT_SECRET}`), resolved by AnvilID when it
applies the seed. Generate one per run and pass the same value to AnvilID and to the example app:

```sh
export EXAMPLE_CLIENT_SECRET="$(openssl rand -hex 32)"
ANVILID_SEED=examples/seed anvilid serve
```

Startup stops with an error naming the variable if it is not set. Seeded confidential clients
always need a provided secret; AnvilID never generates (and prints) one for a seed.

## The test user's password

`alice-example-password` is a public test value. The user file uses the `plaintext` import
scheme, which AnvilID accepts only when the public URL is a development URL (`http://localhost`,
`http://127.0.0.1` or `http://[::1]`). On any other public URL, startup stops with
`plaintext_not_allowed` for that line. Never use this user or password outside local
development and CI.

## Behaviour

- Documents (`*.yaml`, `*.yml`) are applied first, then user files (`<tenant-slug>.ndjson` or
  `<tenant-slug>.users.ndjson`), each sorted by name. This README (`*.md`) and dotfiles are
  skipped; any other file stops startup.
- Starting again with the same seed changes nothing: no duplicate clients or users. Existing
  users with different data are left alone (logged as a warning). Nothing is ever deleted.
- Any invalid document, rejected user record or missing secret stops startup before the port
  opens. Errors name the file and, for user records, the line and reason code (never contents).

See docs/CONFIG-YAML.md for the document format and docs/IMPORT-EXPORT.md for the user format.
