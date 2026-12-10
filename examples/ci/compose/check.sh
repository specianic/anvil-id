#!/usr/bin/env bash
# examples/ci/compose/check.sh: bring up compose.yml, assert it works, tear it down.
#
#   ANVILID_IMAGE=anvilid:ci examples/ci/compose/check.sh
#
# Environment: ANVILID_IMAGE (default: the compose file's), ANVILID_PORT (default 8080),
# APP_PORT (default 3000). Secrets are generated per run unless set.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE=(docker compose -f "$DIR/compose.yml" -p "anvilid-ci-check-$$")
export ANVILID_PORT=${ANVILID_PORT:-8080}
export APP_PORT=${APP_PORT:-3000}
export ANVILID_ADMIN_CLIENT_ID=${ANVILID_ADMIN_CLIENT_ID:-ci-admin}
export ANVILID_ADMIN_CLIENT_SECRET=${ANVILID_ADMIN_CLIENT_SECRET:-$(openssl rand -hex 32)}
export EXAMPLE_CLIENT_SECRET=${EXAMPLE_CLIENT_SECRET:-$(openssl rand -hex 32)}
ISSUER="http://localhost:$ANVILID_PORT"

ok=0
cleanup() {
    if ((ok == 0)); then
        echo "compose check failed; logs:" >&2
        "${COMPOSE[@]}" logs --no-color >&2 || true
    fi
    "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

# --wait returns when anvilid and app are healthy; the app is healthy only after it fetched
# discovery and a token through the shared network namespace.
"${COMPOSE[@]}" up -d --wait --wait-timeout 120

issuer=$(curl -fsS "$ISSUER/.well-known/openid-configuration" | jq -er .issuer)
[[ "$issuer" == "$ISSUER" ]] ||
    { echo "error: discovery issuer is not $ISSUER" >&2; exit 1; }
curl -fsS -o /dev/null "$ISSUER/dev/mailbox" || { echo "error: dev mailbox does not answer" >&2; exit 1; }
# Capture first: with pipefail, `logs | grep -q` can fail on a match (SIGPIPE).
app_logs=$("${COMPOSE[@]}" logs --no-color app 2>&1 || true)
grep -q "app: discovery and token via $ISSUER ok" <<<"$app_logs" ||
    { echo "error: the app did not reach AnvilID on localhost" >&2; exit 1; }
# The seed was applied: the example clients exist (admin API with the env admin client).
at=$(curl -fsS -u "$ANVILID_ADMIN_CLIENT_ID:$ANVILID_ADMIN_CLIENT_SECRET" -d grant_type=client_credentials \
    -d "scope=admin:read" "$ISSUER/t/system/token" | jq -er .access_token)
curl -fsS -H "Authorization: Bearer $at" "$ISSUER/api/admin/v1/tenants/default/clients?limit=200" |
    jq -e '[.items[].client_id] | index("example-express") != null' >/dev/null ||
    { echo "error: seeded client example-express not found" >&2; exit 1; }

ok=1
echo "compose recipe: ok ($ISSUER, app in the shared namespace, seed applied, mailbox up)"
