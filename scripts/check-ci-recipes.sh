#!/usr/bin/env bash
# scripts/check-ci-recipes.sh <compose|service|gitlab|all>: run the CI recipes in examples/ci/
# against a local image and binary, assert they work, and clean up.
#
#   just docker-image && ANVILID_IMAGE=anvilid:ci scripts/check-ci-recipes.sh all
#
# Environment:
#   ANVILID_IMAGE  image for the container recipes (default anvilid:ci)
#   ANVILID_BIN    binary for the GitLab in-job recipe
#                  (default target/x86_64-unknown-linux-musl/release/anvilid)
#
# compose  examples/ci/compose/check.sh
# service  the GitHub service-container recipe: the same container (scripts/anvilid-ci-start.sh,
#          no mounts, no seed), seeded with examples/ci/github/seed-via-api.sh; asserts the
#          example clients and user exist and a second run changes nothing; checks that dx.yml's
#          literal services block matches the example
# gitlab   parses examples/ci/gitlab/.gitlab-ci.yml, runs anvilid-in-job.sh with ANVILID_BIN,
#          then the service form: AnvilID on a docker network under the alias `anvilid`
#          (insecure_http) and a curl container reaching it by that name
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WHICH=${1:-all}
export ANVILID_IMAGE=${ANVILID_IMAGE:-anvilid:ci}
BIN=${ANVILID_BIN:-target/x86_64-unknown-linux-musl/release/anvilid}
CURL_IMAGE=curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69

die() {
    echo "check-ci-recipes: error: $*" >&2
    exit 1
}
log() { echo "check-ci-recipes: $*" >&2; }
gen() { openssl rand -hex 32; }
output() { sed -n "s/^$1=//p" "$2"; }

# Containers, networks and files to remove on exit (also when a check fails).
CIDS=()
NETS=()
FILES=()
cleanup() {
    local x
    for x in "${CIDS[@]}"; do docker rm -f "$x" >/dev/null 2>&1 || true; done
    for x in "${NETS[@]}"; do docker network rm "$x" >/dev/null 2>&1 || true; done
    for x in "${FILES[@]}"; do rm -f "$x"; done
}
trap cleanup EXIT

admin_token() { # ISSUER ID SECRET
    curl -fsS -u "$2:$3" -d grant_type=client_credentials -d "scope=admin:read admin:write" \
        "$1/t/system/token" | jq -er .access_token
}

check_compose() {
    log "compose recipe"
    ANVILID_PORT=${COMPOSE_PORT:-18181} APP_PORT=${COMPOSE_APP_PORT:-18182} examples/ci/compose/check.sh
}

check_service() {
    log "GitHub service-container recipe"
    python3 - <<'PY'
import yaml
ex = yaml.safe_load(open("examples/ci/github/service-container.yml"))["jobs"]["integration"]["services"]["anvilid"]
dx = yaml.safe_load(open(".github/workflows/dx.yml"))["jobs"]["service-container-published"]["services"]["anvilid"]
for k in ("ports", "env", "options"):
    assert ex.get(k) == dx.get(k), f"dx.yml service-container-published services.anvilid.{k} differs from the example"
assert ex["image"] == dx["image"], "dx.yml uses a different image than the example"
PY
    local port=${SERVICE_PORT:-18183} out secret at clients
    out=$(mktemp)
    FILES+=("$out" "$out.seed1" "$out.seed2")
    secret=$(gen)
    # The service block: public URL, admin client, dev mailbox, breach check off; nothing mounted.
    # GITHUB_OUTPUT is dropped so the start script prints its outputs to "$out" under Actions too.
    env -u GITHUB_OUTPUT ANVILID_CI_IMAGE="$ANVILID_IMAGE" ANVILID_CI_PORT="$port" \
        ANVILID_CI_ADMIN_CLIENT_SECRET="$secret" ANVILID_BREACH_CHECK=off \
        scripts/anvilid-ci-start.sh >"$out"
    CIDS+=("$(output container-id "$out")")
    [[ -n "${CIDS[-1]}" ]] || die "start script printed no container-id"
    local issuer="http://localhost:$port"
    [[ "$(output issuer "$out")" == "$issuer" ]] || die "issuer output is not $issuer"

    export EXAMPLE_CLIENT_SECRET
    EXAMPLE_CLIENT_SECRET=$(gen)
    local run
    for run in 1 2; do
        ANVILID_URL=$issuer ANVILID_ADMIN_CLIENT_ID=ci-admin ANVILID_ADMIN_CLIENT_SECRET=$secret \
            examples/ci/github/seed-via-api.sh examples/seed 2>&1 | tee "$out.seed$run" >&2
    done
    grep -q '"created":1' "$out.seed1" || die "first seeding did not create the user"
    grep -q '"unchanged":1' "$out.seed2" || die "second seeding was not a no-op for the user"
    grep -q 'applied=false' "$out.seed2" || die "second seeding changed the tenant config"

    at=$(admin_token "$issuer" ci-admin "$secret")
    clients=$(curl -fsS -H "Authorization: Bearer $at" "$issuer/api/admin/v1/tenants/default/clients?limit=200" |
        jq -r '.items[].client_id')
    local c
    for c in example-express example-nextjs example-spring example-fastapi example-go example-rust; do
        grep -qx "$c" <<<"$clients" || die "client $c missing after seeding"
    done
    curl -fsS -H "Authorization: Bearer $at" "$issuer/api/admin/v1/tenants/default/users?limit=200" |
        jq -e '[.items[].email] | index("alice@example.com") != null' >/dev/null ||
        die "user alice@example.com missing after seeding"
    log "service-container recipe: ok"
}

check_gitlab() {
    log "GitLab recipe"
    python3 - <<'PY'
import yaml
d = yaml.safe_load(open("examples/ci/gitlab/.gitlab-ci.yml"))
job = d["integration-tests"]
assert any("sha256sum -c" in line for line in job["before_script"]), "checksum not verified"
assert any("anvilid-in-job.sh" in line for line in job["script"])
svc = d[".anvilid-as-service"]["services"][0]
assert svc["alias"] == "anvilid" and svc["variables"]["ANVILID_INSECURE_HTTP"] == "true"
PY
    [[ -x "$BIN" ]] || die "$BIN not found (build it with scripts/build-musl.sh or set ANVILID_BIN)"
    local port=${GITLAB_PORT:-18184}
    # Primary form: binary in the job; the test command checks discovery, the admin client, the
    # seeded clients and the mailbox.
    # shellcheck disable=SC2016
    ANVILID_BIN=$BIN ANVILID_PORT=$port ANVILID_SEED=examples/seed examples/ci/gitlab/anvilid-in-job.sh bash -euo pipefail -c '
        test "$(curl -fsS "$ANVILID_ISSUER/.well-known/openid-configuration" | jq -er .issuer)" = "$ANVILID_ISSUER"
        at=$(curl -fsS -u "$ANVILID_ADMIN_CLIENT_ID:$ANVILID_ADMIN_CLIENT_SECRET" -d grant_type=client_credentials \
            -d "scope=admin:read" "$ANVILID_ISSUER/t/system/token" | jq -er .access_token)
        curl -fsS -H "Authorization: Bearer $at" "$ANVILID_ISSUER/api/admin/v1/tenants/default/clients?limit=200" |
            jq -e "[.items[].client_id] | index(\"example-express\") != null" >/dev/null
        curl -fsS -o /dev/null "$ANVILID_MAILBOX_URL"
        echo "in-job: ok"'
    log "GitLab in-job recipe: ok"

    # Service form: alias `anvilid` on a network, plain http on a non-loopback name.
    local net="anvilid-ci-check-$$" out secret
    out=$(mktemp)
    FILES+=("$out")
    secret=$(gen)
    docker network create "$net" >/dev/null
    NETS+=("$net")
    env -u GITHUB_OUTPUT ANVILID_CI_IMAGE="$ANVILID_IMAGE" ANVILID_CI_PORT="$((port + 1))" \
        ANVILID_CI_NETWORK="$net" ANVILID_CI_NETWORK_ALIAS=anvilid \
        ANVILID_CI_PUBLIC_URL=http://anvilid:8080 ANVILID_CI_ADMIN_CLIENT_SECRET="$secret" \
        ANVILID_INSECURE_HTTP=true ANVILID_BREACH_CHECK=off \
        scripts/anvilid-ci-start.sh >"$out"
    CIDS=("$(output container-id "$out")" "${CIDS[@]}")
    [[ -n "${CIDS[0]}" ]] || die "start script printed no container-id (service form)"
    [[ -z "$(output mailbox-url "$out")" ]] || die "service form must not enable the dev mailbox"
    # shellcheck disable=SC2016
    docker run --rm --network "$net" -e "S=$secret" --entrypoint /bin/sh "$CURL_IMAGE" -c '
        set -e
        curl -fsS -o /dev/null http://anvilid:8080/health/ready
        curl -fsS http://anvilid:8080/.well-known/openid-configuration | grep -q "\"issuer\":\"http://anvilid:8080\""
        curl -fsS -u "ci-admin:$S" -d grant_type=client_credentials -d scope=admin:read \
            http://anvilid:8080/t/system/token | grep -q access_token
        echo "service form: ok"'
    log "GitLab service form: ok"
}

case "$WHICH" in
    compose) check_compose ;;
    service) check_service ;;
    gitlab) check_gitlab ;;
    all)
        check_compose
        check_service
        check_gitlab
        ;;
    *) die "usage: $0 <compose|service|gitlab|all>" ;;
esac
log "$WHICH: all checks passed"
