#!/usr/bin/env bash
# examples/ci/gitlab/anvilid-in-job.sh [COMMAND...]: run AnvilID inside the CI job, run COMMAND
# against it, stop AnvilID.
#
#   ANVILID_BIN=./anvilid-1.1.0-x86_64-unknown-linux-musl/anvilid \
#     examples/ci/gitlab/anvilid-in-job.sh npm test
#
# AnvilID runs as a background process in the job's own network namespace, so the job, its
# browser and AnvilID share http://localhost:<port> as the issuer (a development URL: dev
# mailbox and the example seed's plaintext test password work). It listens on 127.0.0.1 only.
#
# Environment:
#   ANVILID_BIN                  binary (default: `anvilid` on PATH)
#   ANVILID_PORT                 port (default 8080)
#   ANVILID_SEED                 seed file or directory (default examples/seed; empty = none)
#   ANVILID_ADMIN_CLIENT_ID      admin client id (default ci-admin)
#   ANVILID_ADMIN_CLIENT_SECRET  its secret (default: generated)
#   EXAMPLE_CLIENT_SECRET        secret of the example seed's clients (default: generated)
#   ANVILID_DEV_MAILBOX          default true
#   ANVILID_BREACH_CHECK         default off
#   ANVILID_READY_TIMEOUT        seconds to wait for readiness (default 60)
# Any other ANVILID_* variable is honoured by anvilid itself.
#
# COMMAND sees ANVILID_ISSUER, ANVILID_ADMIN_CLIENT_ID, ANVILID_ADMIN_CLIENT_SECRET,
# EXAMPLE_CLIENT_SECRET and ANVILID_MAILBOX_URL. Without COMMAND the script only checks that
# AnvilID starts. The exit status is COMMAND's. AnvilID's log is printed when something fails.
set -euo pipefail

BIN=${ANVILID_BIN:-anvilid}
PORT=${ANVILID_PORT:-8080}
TIMEOUT=${ANVILID_READY_TIMEOUT:-60}
command -v "$BIN" >/dev/null || [[ -x "$BIN" ]] || {
    echo "anvilid-in-job: error: $BIN not found (set ANVILID_BIN)" >&2
    exit 1
}
command -v curl >/dev/null || { echo "anvilid-in-job: error: curl is not installed" >&2; exit 1; }
gen() { od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; }

work=$(mktemp -d)
export ANVILID_LISTEN="127.0.0.1:$PORT"
export ANVILID_PUBLIC_URL="http://localhost:$PORT"
export ANVILID_DATA_DIR="$work/data"
export ANVILID_SEED=${ANVILID_SEED-examples/seed}
[[ -n "$ANVILID_SEED" ]] || unset ANVILID_SEED
export ANVILID_DEV_MAILBOX=${ANVILID_DEV_MAILBOX:-true}
export ANVILID_BREACH_CHECK=${ANVILID_BREACH_CHECK:-off}
export ANVILID_ADMIN_CLIENT_ID=${ANVILID_ADMIN_CLIENT_ID:-ci-admin}
export ANVILID_ADMIN_CLIENT_SECRET=${ANVILID_ADMIN_CLIENT_SECRET:-$(gen)}
export EXAMPLE_CLIENT_SECRET=${EXAMPLE_CLIENT_SECRET:-$(gen)}
export ANVILID_ISSUER="$ANVILID_PUBLIC_URL"
if [[ "$ANVILID_DEV_MAILBOX" == true ]]; then
    export ANVILID_MAILBOX_URL="$ANVILID_PUBLIC_URL/dev/mailbox"
fi

"$BIN" serve >"$work/anvilid.log" 2>&1 &
pid=$!
status=1
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    if ((status != 0)); then
        echo "anvilid-in-job: AnvilID log:" >&2
        cat "$work/anvilid.log" >&2 || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

ready=0
deadline=$((SECONDS + TIMEOUT))
while ((SECONDS < deadline)); do
    if curl -fsS -o /dev/null --max-time 2 "http://127.0.0.1:$PORT/health/ready" 2>/dev/null; then
        ready=1
        break
    fi
    kill -0 "$pid" 2>/dev/null || { echo "anvilid-in-job: error: anvilid exited before it was ready" >&2; exit 1; }
    sleep 0.5
done
((ready == 1)) || { echo "anvilid-in-job: error: not ready after ${TIMEOUT}s" >&2; exit 1; }
echo "anvilid-in-job: AnvilID ready at $ANVILID_ISSUER" >&2

if [[ $# -gt 0 ]]; then
    set +e
    "$@"
    status=$?
    set -e
else
    status=0
fi
exit "$status"
