# CI recipes

How to run AnvilID in a CI job so that your integration and end-to-end tests sign in against a
real OpenID Connect provider. Every recipe starts AnvilID with a [seed](testing-your-app.md#seeding)
(clients and test users), an automation admin client for the admin API and, where the issuer
allows it, the development mailbox. AnvilID's own CI runs each recipe on every change to it,
against the image it has just built (`.github/workflows/dx.yml`).

The recipes start AnvilID inside the job, so they use a per-run environment admin client
(`ANVILID_ADMIN_CLIENT_*`) with a freshly generated secret. If your tests run against a long-lived
instance instead (staging, a shared test server), create an admin API client in its console
(**Security → Admin API access**, see [Admin API clients](../OPERATIONS.md#admin-api-clients)) and
put its id and secret in your CI's secret store.

| Recipe | Use it when |
|---|---|
| [GitHub Action](#github-action) | GitHub Actions: the simplest option |
| [GitHub service container](#github-service-container) | You want AnvilID declared under `services:` |
| [docker compose](#docker-compose) | Any CI with Docker, or locally |
| [GitLab CI](#gitlab-ci) | GitLab (the release binary inside the job) |

The recipe files live in
[`examples/ci`](https://github.com/specianic/anvil-id/tree/main/examples/ci). Read the
[networking rules](#networking-rules) first: getting them wrong is the usual reason sign-in fails
in CI.

## GitHub Action

```yaml
steps:
  - uses: actions/checkout@v7
  - name: Client secret for the seeded apps
    run: |
      s=$(openssl rand -hex 32)
      echo "::add-mask::$s"
      echo "EXAMPLE_CLIENT_SECRET=$s" >> "$GITHUB_ENV"
  - id: anvilid
    uses: specianic/anvil-id@v1.1.1
    with:
      seed: examples/seed               # your seed directory
      pass-env: EXAMPLE_CLIENT_SECRET   # variables the seed references with {env: NAME}
    env:
      ANVILID_BREACH_CHECK: "off"
      ANVILID_RATE_LIMIT_AUTH_PER_MINUTE: "1200"
  - run: npm test
    env:
      OIDC_ISSUER: ${{ steps.anvilid.outputs.issuer }}
      ADMIN_CLIENT_ID: ${{ steps.anvilid.outputs.admin-client-id }}
      ADMIN_CLIENT_SECRET: ${{ steps.anvilid.outputs.admin-client-secret }}
      MAILBOX_URL: ${{ steps.anvilid.outputs.mailbox-url }}
```

The Action starts the container image on the runner, publishes it on `127.0.0.1:<port>`, waits
until `/health/ready` answers and then hands the job the details as outputs. The seed has been
applied once the step succeeds. If AnvilID exits or is not ready within 60 seconds, the step fails
and prints the container log.

| Input | Default | Meaning |
|---|---|---|
| `image` | `ghcr.io/specianic/anvil-id:1.1.1` | Container image |
| `seed` | (none) | Seed file or directory, relative to the workspace, mounted read-only (`ANVILID_SEED`) |
| `port` | `8080` | Host port on `127.0.0.1`. The issuer is `http://localhost:<port>` |
| `dev-mailbox` | `true` | Development mailbox at `<issuer>/dev/mailbox` |
| `admin-client-id` | `ci-admin` | Id of the system-tenant admin client (`client_credentials`, scopes `admin:read admin:write`). Its secret is generated per run and masked |
| `pass-env` | (none) | Extra environment variable names passed into the container, separated by spaces or commas (for `{env: NAME}` in the seed). Each must be set |
| `args` | (none) | Arguments after the image (default: the image's `serve`) |

| Output | Meaning |
|---|---|
| `issuer` | `http://localhost:<port>`: configure your app and tests with exactly this string |
| `discovery-url` | `<issuer>/.well-known/openid-configuration` |
| `admin-client-id` | The admin client's id |
| `admin-client-secret` | Its secret (masked in logs) |
| `mailbox-url` | `<issuer>/dev/mailbox`, empty when the mailbox is off |
| `container-id` | The container, for logs or cleanup |

**Settings.** Every `ANVILID_*` variable in the step's `env:` is passed into the container by name
(never on a command line), except the ones the Action sets itself (`ANVILID_PUBLIC_URL`,
`ANVILID_LISTEN`, `ANVILID_SEED`, `ANVILID_DEV_MAILBOX`, `ANVILID_DATA_DIR`,
`ANVILID_ADMIN_CLIENT_*`).

**Seed files** must be readable by the image's nonroot user. A normal checkout is; files you create
with a restrictive umask may need `chmod -R o+rX`.

**Admin token** from the outputs:

```sh
curl -u "$ADMIN_CLIENT_ID:$ADMIN_CLIENT_SECRET" -d grant_type=client_credentials \
  -d "scope=admin:read admin:write" "$OIDC_ISSUER/t/system/token"
```

**Cleanup.** Composite actions have no post step, so the Action does not stop the container.
GitHub-hosted runners are discarded after the job. On a self-hosted runner, remove it yourself:

```yaml
  - if: always()
    run: docker rm -f ${{ steps.anvilid.outputs.container-id }}
```

## GitHub service container

[`service-container.yml`](https://github.com/specianic/anvil-id/blob/main/examples/ci/github/service-container.yml)
declares AnvilID under `services:`:

```yaml
jobs:
  admin-secret:
    runs-on: ubuntu-24.04
    outputs:
      secret: ${{ steps.gen.outputs.secret }}
    steps:
      - id: gen
        run: echo "secret=$(openssl rand -hex 32)" >> "$GITHUB_OUTPUT"

  integration:
    needs: admin-secret
    runs-on: ubuntu-24.04
    services:
      anvilid:
        image: ghcr.io/specianic/anvil-id:1.1.1
        ports:
          - "127.0.0.1:8080:8080"
        env:
          ANVILID_PUBLIC_URL: http://localhost:8080
          ANVILID_ADMIN_CLIENT_ID: ci-admin
          ANVILID_ADMIN_CLIENT_SECRET: ${{ needs.admin-secret.outputs.secret }}
          ANVILID_DEV_MAILBOX: "true"
          ANVILID_BREACH_CHECK: "off"
        options: --health-interval 2s --health-timeout 3s --health-retries 30
    env:
      ANVILID_URL: http://localhost:8080
      ANVILID_ADMIN_CLIENT_ID: ci-admin
      ANVILID_ADMIN_CLIENT_SECRET: ${{ needs.admin-secret.outputs.secret }}
    steps:
      - uses: actions/checkout@v7
      - run: |
          s=$(openssl rand -hex 32)
          echo "::add-mask::$s"
          echo "EXAMPLE_CLIENT_SECRET=$s" >> "$GITHUB_ENV"
      - run: examples/ci/github/seed-via-api.sh examples/seed
      - run: npm test
```

- **Seeding through the API.** Service containers start before the checkout, so they cannot see
  your seed files. The job seeds AnvilID through the admin API with
  [`seed-via-api.sh`](https://github.com/specianic/anvil-id/blob/main/examples/ci/github/seed-via-api.sh),
  which applies the tenant documents and imports the user files in the same order as seeding on
  start. It resolves `{env: NAME}` and `{file: path}` references locally (the API takes inline
  secrets only), refuses documents for which the server would generate a secret, and fails on
  rejected user records. It needs `curl`, `jq` and Python 3 with PyYAML. Running it twice changes
  nothing.
- **The admin secret.** Services start before any step, so the secret has to come from an earlier
  job's output. GitHub drops masked values from job outputs, so this value is passed **unmasked**
  between the jobs. That is acceptable here because the instance listens only on the runner's
  loopback interface and lives only as long as the job. If you prefer, use a repository secret
  (32 or more characters) instead of the `admin-secret` job.
- **No `--health-cmd`.** The image is distroless (no shell) and already declares an exec-form
  `HEALTHCHECK` (`anvilid healthcheck`). The `--health-*` options only make the runner poll it
  faster; the runner waits until the service is healthy before the steps start.

If you can add a step instead of a service, the Action is simpler: it mounts the seed directly.

## docker compose

[`compose.yml`](https://github.com/specianic/anvil-id/blob/main/examples/ci/compose/compose.yml)
runs AnvilID with the seed mounted read-only and your app in AnvilID's network namespace:

```yaml
services:
  anvilid:
    image: ghcr.io/specianic/anvil-id:1.1.1
    environment:
      ANVILID_LISTEN: 0.0.0.0:8080          # same port inside and outside: same issuer
      ANVILID_PUBLIC_URL: http://localhost:8080
      ANVILID_SEED: /seed
      ANVILID_DEV_MAILBOX: "true"
      ANVILID_ADMIN_CLIENT_ID: ci-admin
      ANVILID_ADMIN_CLIENT_SECRET: ${ANVILID_ADMIN_CLIENT_SECRET:?}
      EXAMPLE_CLIENT_SECRET: ${EXAMPLE_CLIENT_SECRET:?}
      ANVILID_BREACH_CHECK: "off"
    volumes:
      - ./seed:/seed:ro
    ports:
      - "127.0.0.1:8080:8080"
      - "127.0.0.1:3000:3000"               # the app's port (the app shares this namespace)
    healthcheck:
      test: ["CMD", "/usr/local/bin/anvilid", "healthcheck"]
      interval: 1s
      timeout: 3s
      start_period: 30s
      retries: 60

  app:
    image: your-app
    network_mode: service:anvilid
    depends_on:
      anvilid:
        condition: service_healthy
    environment:
      OIDC_ISSUER: http://localhost:8080
```

```sh
export ANVILID_ADMIN_CLIENT_SECRET=$(openssl rand -hex 32) EXAMPLE_CLIENT_SECRET=$(openssl rand -hex 32)
docker compose up -d --wait
# ... run your tests against http://localhost:8080 and http://localhost:3000 ...
docker compose down -v
```

- `network_mode: service:anvilid` puts the app into AnvilID's network namespace, so the app, the
  test browser on the host and AnvilID all use `http://localhost:8080`. With a separate network the
  app would reach AnvilID as `http://anvilid:8080`, a different issuer from the one the browser
  sees and not a development URL.
- Because the app joins AnvilID's namespace, the app's ports are published on the `anvilid`
  service.
- The healthcheck uses the exec form: the image has no shell, so `CMD-SHELL` does not work.
  `docker compose up --wait` returns once both services are healthy.

The repository's version uses a curl stand-in for the app and
[`check.sh`](https://github.com/specianic/anvil-id/blob/main/examples/ci/compose/check.sh) brings it
up, checks it and tears it down.

## GitLab CI

**Primary: the binary inside the job.**
[`.gitlab-ci.yml`](https://github.com/specianic/anvil-id/blob/main/examples/ci/gitlab/.gitlab-ci.yml)
downloads the release binary, checks it against the published `.sha256` file and runs your tests
through
[`anvilid-in-job.sh`](https://github.com/specianic/anvil-id/blob/main/examples/ci/gitlab/anvilid-in-job.sh):

```yaml
variables:
  ANVILID_VERSION: "1.1.1"
  ANVILID_ARCHIVE: anvilid-${ANVILID_VERSION}-x86_64-unknown-linux-musl

integration-tests:
  image: node:22-bookworm          # needs bash, curl, tar and sha256sum
  variables:
    ANVILID_BIN: ${CI_PROJECT_DIR}/${ANVILID_ARCHIVE}/anvilid
    ANVILID_SEED: examples/seed
  before_script:
    - base="https://github.com/specianic/anvil-id/releases/download/v${ANVILID_VERSION}"
    - curl -fsSLO "${base}/${ANVILID_ARCHIVE}.tar.gz"
    - curl -fsSLO "${base}/${ANVILID_ARCHIVE}.tar.gz.sha256"
    - sha256sum -c "${ANVILID_ARCHIVE}.tar.gz.sha256"
    - tar -xzf "${ANVILID_ARCHIVE}.tar.gz"
  script:
    - examples/ci/gitlab/anvilid-in-job.sh npm test
```

The script starts AnvilID in the background in the job's own network namespace, listening on
`127.0.0.1:8080` with the issuer `http://localhost:8080` (a development URL: the mailbox and
plaintext seed passwords work), waits for readiness, runs the command and stops AnvilID. The
command sees `ANVILID_ISSUER`, `ANVILID_ADMIN_CLIENT_ID`, `ANVILID_ADMIN_CLIENT_SECRET`,
`EXAMPLE_CLIENT_SECRET` and `ANVILID_MAILBOX_URL`; secrets not set as CI/CD variables are generated
per job. Defaults: mailbox on, breach check off.

**Alternative: a GitLab service.** The same file has a hidden job, `.anvilid-as-service`, with
AnvilID under `services:` (alias `anvilid`). This form has limits:

- The job reaches the service by its alias, so the issuer is `http://anvilid:8080`. That is not a
  development URL: plain http needs `ANVILID_INSECURE_HTTP=true`, the mailbox is refused, and
  plaintext seed passwords are refused (create users through the admin API or import hashed
  passwords).
- Services start before the repository is cloned and cannot see it: seed through the admin API
  (`seed-via-api.sh`) with the tenant documents.
- Your app's redirect URIs and the browser must use the same host name.
- GitLab passes the job's variables to the service as well.

Prefer the binary in the job.

## Networking rules

| Rule | Why |
|---|---|
| Publish AnvilID on `127.0.0.1` only (`-p 127.0.0.1:8080:8080`) | The development mailbox shows every sign-in code and recovery link without authentication. It must never be reachable from the network |
| One issuer string everywhere | The issuer is exactly `ANVILID_PUBLIC_URL`. `http://127.0.0.1:8080` and `http://localhost:8080` are different issuers: token validation fails on `iss` and cookies do not carry over. Configure the app, its OIDC library and the test browser with the same string |
| Use a development URL (`http://localhost`, `127.0.0.1`, `[::1]`) | Plain http, the mailbox and plaintext seed passwords are allowed only there. Other plain-http host names need `ANVILID_INSECURE_HTTP=true` and lose the mailbox and plaintext passwords |
| Keep app, browser and AnvilID in one network namespace | So `localhost` means the same thing for all of them: the job itself, the runner host with published ports, or compose `network_mode: service:anvilid` |

What works and what does not:

| Setup | Works? |
|---|---|
| Action, or `docker run` on the runner with the port on `127.0.0.1`, app and tests in the job | Yes |
| GitHub `services:` container, job steps on the runner host (no job `container:`) | Yes |
| docker compose with the app in AnvilID's namespace (`network_mode: service:anvilid`) | Yes |
| GitLab: binary inside the job | Yes |
| GitHub job `container:` plus a service reached by its service name | Not supported: the issuer becomes the service host name, which is not a development URL |
| GitLab service reached by its alias | Limited (see above) |
| compose with app and AnvilID on separate networks (`http://anvilid:8080`) | Not supported: app and browser see different issuers |

## CI settings

Pass these as `ANVILID_*` environment variables to the test instance:

| Setting | Why |
|---|---|
| `ANVILID_BREACH_CHECK=off` | By default AnvilID checks passwords against the HIBP range API over the network. Test passwords are public anyway, and CI should not depend on an outside service |
| `ANVILID_RATE_LIMIT_AUTH_PER_MINUTE=1200` | The default sign-in limit is 10 requests per minute and client IP; a test suite signs in far more often from one address. `ANVILID_RATE_LIMIT_ENABLED=false` turns rate limiting off entirely |
| `ANVILID_DEV_MAILBOX=true` | Read emails from the mailbox API instead of running an SMTP sink (development URLs only) |
| `ANVILID_ADMIN_CLIENT_ID`, `ANVILID_ADMIN_CLIENT_SECRET` | Admin API access without the setup page. Generate the secret per run |

These are test settings. Do not copy them into a production configuration: there the breach check
and the sign-in rate limit protect your users' accounts.

The quickstart apps use the same setup: `scripts/example-signin.sh` starts AnvilID through the same
start script as the Action, with the example seed, `ANVILID_BREACH_CHECK=off` and a sign-in limit
of 1200 per minute. See the [quickstarts](../quickstarts/).
