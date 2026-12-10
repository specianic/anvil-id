#!/usr/bin/env bash
# scripts/example-signin.sh <name>: sign in to examples/<name> against a seeded AnvilID, in a real
# browser and through the headless helper (DX-06, plan 09-12). `just example <name>` runs it, and
# so does .github/workflows/examples.yml for every framework example.
#
# Example contract (every examples/<name>/ provides):
#   example.env   sourced by bash:
#                   APP_URL             base URL of the app, e.g. http://localhost:3000 (required)
#                   CLIENT_ID           one of the example-* clients in examples/seed (required)
#                   APP_LOGIN_PATH      GET path that starts sign-in by redirecting to AnvilID
#                                       (default /login)
#                   APP_READY_PATH      GET path that answers 2xx once the app is up (default /)
#                   APP_SIGNED_IN_TEXT  text the app shows once signed in (default: the user's email)
#   run.sh        executable; installs/builds with pinned dependencies and execs the app in the
#                 foreground. Reads ANVILID_ISSUER, ANVILID_CLIENT_ID, ANVILID_CLIENT_SECRET.
#
# Steps:
#   1. EXAMPLE_CLIENT_SECRET: generated per run unless set (never committed anywhere).
#   2. Unless ANVILID_ISSUER is already set, starts AnvilID through scripts/anvilid-ci-start.sh
#      (image ${ANVILID_IMAGE:-anvilid:ci}, seed examples/seed, auth rate limit raised).
#   3. Starts run.sh in the background (own process group), output to the app log.
#   4. Waits for APP_URL + APP_READY_PATH.
#   5. Runs tests/e2e/specs/examples.spec.ts with tests/e2e/playwright.examples.config.ts.
#   6. Always: stops the app, removes the container it started; prints the app log on failure.
#
# Environment (optional):
#   ANVILID_ISSUER            use this running AnvilID (seeded with examples/seed) instead of starting one
#   ANVILID_IMAGE             image to start (default anvilid:ci, see `just docker-image`)
#   ANVILID_CI_PORT           host port for the started AnvilID (default 8080; issuer follows)
#   EXAMPLE_CLIENT_SECRET     the example clients' secret (default: generated)
#   EXAMPLE_READY_TIMEOUT     seconds to wait for the app (default 900: first builds are slow)
#   EXAMPLE_LOG_DIR           where the app log goes (default e2e-results/example-logs; kept apart from
#                             the Playwright output dir, which Playwright empties on start)
set -euo pipefail

log() { echo "example-signin: $*" >&2; }
die() {
    log "error: $*"
    exit 1
}

[[ $# -eq 1 ]] || die "usage: $0 <example name>  (a directory under examples/)"
name=$1
[[ "$name" =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "invalid example name '$name'"

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
dir="$root/examples/$name"
[[ -d "$dir" ]] || die "examples/$name does not exist"
[[ -f "$dir/example.env" ]] || die "examples/$name/example.env is missing"
[[ -x "$dir/run.sh" ]] || die "examples/$name/run.sh is missing or not executable"

APP_URL="" CLIENT_ID="" APP_LOGIN_PATH="/login" APP_READY_PATH="/" APP_SIGNED_IN_TEXT=""
# shellcheck disable=SC1091
source "$dir/example.env"
[[ -n "$APP_URL" ]] || die "examples/$name/example.env: APP_URL is not set"
[[ -n "$CLIENT_ID" ]] || die "examples/$name/example.env: CLIENT_ID is not set"
APP_URL=${APP_URL%/}

command -v curl >/dev/null || die "curl is not installed"
command -v node >/dev/null || die "node is needed for the Playwright spec"

# Seeded user: the one record in examples/seed/default.ndjson (a public test value).
seed_users="$root/examples/seed/default.ndjson"
read -r EXAMPLE_USER_EMAIL EXAMPLE_USER_PASSWORD < <(node -e '
  const fs = require("node:fs");
  const u = JSON.parse(fs.readFileSync(process.argv[1], "utf8").split("\n").find((l) => l.trim()));
  if (!u.email || !u.password || !u.password.password) process.exit(1);
  console.log(u.email, u.password.password);
' "$seed_users") || true
[[ -n "${EXAMPLE_USER_EMAIL:-}" && -n "${EXAMPLE_USER_PASSWORD:-}" ]] ||
    die "cannot read the seeded user from $seed_users"
export EXAMPLE_USER_EMAIL EXAMPLE_USER_PASSWORD

if [[ -z "${EXAMPLE_CLIENT_SECRET:-}" ]]; then
    command -v openssl >/dev/null || die "openssl is needed to generate EXAMPLE_CLIENT_SECRET"
    EXAMPLE_CLIENT_SECRET=$(openssl rand -hex 32)
fi
export EXAMPLE_CLIENT_SECRET
if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
    echo "::add-mask::$EXAMPLE_CLIENT_SECRET"
fi

log_dir=${EXAMPLE_LOG_DIR:-$root/e2e-results/example-logs}
mkdir -p "$log_dir"
app_log="$log_dir/$name-app.log"
: >"$app_log"

container=""
app_pid=""
status=1
cleanup() {
    local rc=$?
    if ((status != 0 && rc == 0)); then rc=1; fi
    if [[ -n "$app_pid" ]] && kill -0 "$app_pid" 2>/dev/null; then
        # run.sh is the leader of its own process group: stop every child (npm, java, cargo, ...).
        kill -TERM -- "-$app_pid" 2>/dev/null || kill -TERM "$app_pid" 2>/dev/null || true
        for _ in $(seq 1 20); do
            kill -0 "$app_pid" 2>/dev/null || break
            sleep 0.5
        done
        kill -KILL -- "-$app_pid" 2>/dev/null || true
    fi
    if ((status != 0)); then
        log "failed; app log ($app_log):"
        tail -n 200 "$app_log" >&2 || true
        if [[ -n "$container" ]]; then
            log "AnvilID container logs:"
            docker logs --tail 200 "$container" >&2 2>&1 || true
        fi
    fi
    if [[ -n "$container" ]]; then
        docker rm -f "$container" >/dev/null 2>&1 || true
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

app_up() { curl -fsS -o /dev/null --max-time 5 "$APP_URL$APP_READY_PATH" 2>/dev/null; }
if app_up; then
    die "something already answers on $APP_URL$APP_READY_PATH; stop it first"
fi

if [[ -z "${ANVILID_ISSUER:-}" ]]; then
    command -v docker >/dev/null || die "docker is needed to start AnvilID (or set ANVILID_ISSUER)"
    log "starting AnvilID (${ANVILID_IMAGE:-anvilid:ci}) with examples/seed"
    # GITHUB_OUTPUT is dropped so the start script prints its outputs here.
    out=$(env -u GITHUB_OUTPUT \
        ANVILID_CI_IMAGE="${ANVILID_IMAGE:-anvilid:ci}" \
        ANVILID_CI_SEED="$root/examples/seed" \
        ANVILID_CI_PASS_ENV=EXAMPLE_CLIENT_SECRET \
        ANVILID_RATE_LIMIT_AUTH_PER_MINUTE="${ANVILID_RATE_LIMIT_AUTH_PER_MINUTE:-1200}" \
        ANVILID_BREACH_CHECK="${ANVILID_BREACH_CHECK:-off}" \
        "$root/scripts/anvilid-ci-start.sh")
    container=$(sed -n 's/^container-id=//p' <<<"$out")
    ANVILID_ISSUER=$(sed -n 's/^issuer=//p' <<<"$out")
    [[ -n "$container" && -n "$ANVILID_ISSUER" ]] || die "start script gave no issuer/container-id"
else
    log "using the running AnvilID at $ANVILID_ISSUER"
fi
ANVILID_ISSUER=${ANVILID_ISSUER%/}
export ANVILID_ISSUER
export ANVILID_CLIENT_ID="$CLIENT_ID"
export ANVILID_CLIENT_SECRET="$EXAMPLE_CLIENT_SECRET"

log "starting examples/$name (log: $app_log)"
set -m # background job in its own process group, so cleanup reaches every child
(cd "$dir" && exec ./run.sh) >>"$app_log" 2>&1 &
app_pid=$!
set +m

timeout=${EXAMPLE_READY_TIMEOUT:-900}
[[ "$timeout" =~ ^[0-9]+$ ]] || die "EXAMPLE_READY_TIMEOUT must be seconds, got '$timeout'"
deadline=$((SECONDS + timeout))
until app_up; do
    kill -0 "$app_pid" 2>/dev/null || die "examples/$name/run.sh exited before $APP_URL$APP_READY_PATH answered"
    ((SECONDS < deadline)) || die "$APP_URL$APP_READY_PATH not ready after ${timeout}s"
    sleep 1
done
log "app ready at $APP_URL"

e2e="$root/tests/e2e"
if [[ ! -d "$e2e/node_modules/@playwright/test" ]]; then
    log "installing the e2e dependencies (npm ci in tests/e2e)"
    npm ci --prefix "$e2e" --no-audit --no-fund >&2
fi

log "running the shared sign-in spec"
(
    cd "$e2e"
    EXAMPLE_URL="$APP_URL" \
        EXAMPLE_LOGIN_PATH="$APP_LOGIN_PATH" \
        EXAMPLE_SIGNED_IN_TEXT="${APP_SIGNED_IN_TEXT:-$EXAMPLE_USER_EMAIL}" \
        npx playwright test --config playwright.examples.config.ts
)
status=0
log "examples/$name: signed in through the login page and the headless helper"
