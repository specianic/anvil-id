# AnvilID in CI

Recipes for running AnvilID in a CI job, so integration tests can sign in against a real OpenID
Connect provider. Each one starts AnvilID with the example seed (`examples/seed`: six example
clients and the test user `alice@example.com`), an admin client for the admin API and, where the
issuer allows it, the development mailbox. AnvilID's own CI runs every recipe against the image it
has just built (`.github/workflows/dx.yml`). To run them locally:

```sh
just docker-image                # builds anvilid:ci and the musl binary
just dx-recipes                  # all recipes; or: just dx-recipes compose|service|gitlab
```

| Recipe | Where | Use it when |
| --- | --- | --- |
| GitHub Action | [`action.yml`](../../action.yml) at the repository root | GitHub Actions, the simplest option |
| GitHub service container | [`github/service-container.yml`](github/service-container.yml) | You want AnvilID declared as a `services:` entry |
| docker compose | [`compose/compose.yml`](compose/compose.yml) | Any CI with Docker, or locally |
| GitLab CI | [`gitlab/.gitlab-ci.yml`](gitlab/.gitlab-ci.yml) | GitLab (release binary inside the job) |

## Networking rules

These apply to every recipe. Getting them wrong is the usual reason sign-in fails in CI.

1. **Bind to 127.0.0.1.** Every recipe publishes AnvilID on the loopback interface only. The
   development mailbox shows every mail AnvilID sends (including sign-in codes and reset links),
   so it must never be reachable from the network.
2. **One issuer string.** The issuer is exactly the public URL (`ANVILID_PUBLIC_URL`, for example
   `http://localhost:8080`). Your app, its OIDC library and the test browser must all use that
   string. `http://127.0.0.1:8080` is a different issuer: token validation fails on the `iss`
   claim, and cookies are scoped to the other host name.
3. **Development URLs.** `http://localhost`, `http://127.0.0.1` and `http://[::1]` are
   development URLs: plain http is allowed, and so are the development mailbox and plaintext
   passwords in seed user files. Any other plain-http host name (such as a service alias
   `http://anvilid:8080`) needs `ANVILID_INSECURE_HTTP=true`, and the mailbox and plaintext
   passwords are refused there.
4. **Same network namespace.** Keep the app, the browser and AnvilID in one network namespace
   (the job itself, or compose `network_mode: service:anvilid`) so that `localhost` means the same
   thing for all of them.

Useful settings for CI (pass them as `ANVILID_*` environment variables):

| Setting | Why |
| --- | --- |
| `ANVILID_BREACH_CHECK=off` | No outbound breached-password lookups from CI runners. |
| `ANVILID_RATE_LIMIT_AUTH_PER_MINUTE=600` | Test suites that sign in many times a minute hit the default sign-in limit (10 per minute). Alternatively `ANVILID_RATE_LIMIT_ENABLED=false`. |

## GitHub Action

```yaml
- uses: actions/checkout@v7
- run: |
    s=$(openssl rand -hex 32)
    echo "::add-mask::$s"
    echo "EXAMPLE_CLIENT_SECRET=$s" >> "$GITHUB_ENV"
- id: anvilid
  uses: specianic/anvil-id@v1.1.0
  with:
    seed: examples/seed
    pass-env: EXAMPLE_CLIENT_SECRET
  env:
    ANVILID_BREACH_CHECK: "off"
- run: npm test
  env:
    OIDC_ISSUER: ${{ steps.anvilid.outputs.issuer }}
```

| Input | Default | Meaning |
| --- | --- | --- |
| `image` | `ghcr.io/specianic/anvil-id:1.1.0` | Container image |
| `seed` | (none) | Seed file or directory in the workspace, mounted read-only (`ANVILID_SEED`) |
| `port` | `8080` | Port on 127.0.0.1; the issuer is `http://localhost:<port>` |
| `dev-mailbox` | `true` | Development mailbox at `<issuer>/dev/mailbox` |
| `admin-client-id` | `ci-admin` | System-tenant admin client; its secret is generated per run and masked |
| `pass-env` | (none) | Extra variable names passed into the container (for `{env: NAME}` in the seed) |
| `args` | (none) | Arguments after the image (default `serve`) |

Outputs: `issuer`, `discovery-url`, `admin-client-id`, `admin-client-secret`, `mailbox-url`
(empty without the mailbox) and `container-id`. Every `ANVILID_*` variable in the step's `env:` is
passed into the container. The action waits for `/health/ready`; if AnvilID exits or does not
become ready in 60 seconds the step fails and prints the container log. Seeding happens before
AnvilID answers, so the seed has been applied once the step succeeds.

Get an admin token with the outputs:

```sh
curl -u "$ADMIN_CLIENT_ID:$ADMIN_CLIENT_SECRET" -d grant_type=client_credentials \
  -d "scope=admin:read admin:write" "$ISSUER/t/system/token"
```

Composite actions have no cleanup step. GitHub-hosted runners are discarded after the job; on a
self-hosted runner add `docker rm -f ${{ steps.anvilid.outputs.container-id }}` with
`if: always()`.

## GitHub service container

[`github/service-container.yml`](github/service-container.yml) declares AnvilID under
`services:`. Service containers start before the checkout, so the seed files are not available to
them. The job seeds AnvilID through the admin API instead
([`github/seed-via-api.sh`](github/seed-via-api.sh)), using the admin client set by
`ANVILID_ADMIN_CLIENT_ID`/`ANVILID_ADMIN_CLIENT_SECRET`. The script resolves `{env: NAME}` and
`{file: path}` secret references locally (the admin API accepts inline secrets only). It needs
`curl`, `jq` and Python 3 with PyYAML.

Do not use `--health-cmd`. The image is distroless and has no shell, but it already declares an
exec-form `HEALTHCHECK` (`anvilid healthcheck`). The `--health-interval`/`--health-retries`
options only make it poll faster.

## docker compose

[`compose/compose.yml`](compose/compose.yml) runs AnvilID with the seed mounted read-only and an
`app` service in AnvilID's network namespace (`network_mode: service:anvilid`). Replace the `app`
service (a curl stand-in that fetches discovery and an admin token) with your app. The healthcheck
uses the exec form (`["CMD", "/usr/local/bin/anvilid", "healthcheck"]`), and
`docker compose up --wait` returns once everything is healthy.
[`compose/check.sh`](compose/check.sh) brings it up, checks it and tears it down.

## GitLab CI

The primary job in [`gitlab/.gitlab-ci.yml`](gitlab/.gitlab-ci.yml) downloads the release binary,
checks it against the published `.sha256` file and runs your tests through
[`gitlab/anvilid-in-job.sh`](gitlab/anvilid-in-job.sh). That script starts AnvilID in the job's own
network namespace with the issuer `http://localhost:8080`, waits for readiness, runs the command
and stops AnvilID afterwards. Set `ANVILID_BIN` to use a binary that is already on the runner.

The file also contains AnvilID as a GitLab `services:` entry (the hidden job
`.anvilid-as-service`), with its limits listed there. The issuer becomes `http://anvilid:8080`
(insecure http, no mailbox, no plaintext passwords). Services cannot see the repository, so the
job seeds through the admin API.
