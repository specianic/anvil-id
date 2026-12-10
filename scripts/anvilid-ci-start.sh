#!/usr/bin/env bash
# scripts/anvilid-ci-start.sh: start an AnvilID container for CI and wait until it is ready.
#
# The one implementation of "start AnvilID in CI": the GitHub Action (action.yml) runs it, and so
# do the local recipe checks (scripts/check-ci-recipes.sh). Do not copy the docker run logic.
#
#   ANVILID_CI_IMAGE=anvilid:ci ANVILID_CI_SEED=examples/seed \
#     EXAMPLE_CLIENT_SECRET=$(openssl rand -hex 32) ANVILID_CI_PASS_ENV=EXAMPLE_CLIENT_SECRET \
#     scripts/anvilid-ci-start.sh
#
# Inputs (environment):
#   ANVILID_CI_IMAGE                image (required)
#   ANVILID_CI_PORT                 host port, published on 127.0.0.1 only (default 8080)
#   ANVILID_CI_SEED                 seed file or directory (ANVILID_SEED inside the container),
#                                   mounted read-only; empty = no seed
#   ANVILID_CI_DEV_MAILBOX          true|false: development mailbox at <issuer>/dev/mailbox
#                                   (default true; needs a development public URL)
#   ANVILID_CI_ADMIN_CLIENT_ID      system-tenant admin client id (default ci-admin)
#   ANVILID_CI_ADMIN_CLIENT_SECRET  its secret (default: generated, `openssl rand -hex 32`)
#   ANVILID_CI_PASS_ENV             extra variable names forwarded into the container
#                                   (space, comma or newline separated), e.g. EXAMPLE_CLIENT_SECRET
#   ANVILID_CI_ARGS                 arguments after the image (default: the image CMD, `serve`)
#   ANVILID_CI_TIMEOUT              seconds to wait for /health/ready (default 60)
#   ANVILID_CI_PUBLIC_URL           public URL = issuer (default http://localhost:<port>). Anything
#                                   but a loopback http URL needs ANVILID_INSECURE_HTTP=true for
#                                   plain http and turns the dev mailbox off.
#   ANVILID_CI_NETWORK              docker network to attach to (optional)
#   ANVILID_CI_NETWORK_ALIAS        network alias on that network (optional)
#   ANVILID_CI_NAME                 container name (optional)
#
# Every other ANVILID_* variable in the environment is forwarded into the container (by name, so
# values never appear on a command line), except the ones this script owns: ANVILID_PUBLIC_URL,
# ANVILID_LISTEN, ANVILID_SEED, ANVILID_DEV_MAILBOX, ANVILID_DATA_DIR and ANVILID_ADMIN_CLIENT_*.
#
# Outputs: `issuer=`, `discovery-url=`, `admin-client-id=`, `admin-client-secret=`,
# `mailbox-url=` (empty without the mailbox) and `container-id=` lines, appended to
# $GITHUB_OUTPUT when it is set, else printed on stdout. Under GitHub Actions the secret is
# masked first. Progress and errors go to stderr. On failure the container logs are printed and
# the container is removed.
#
# The container keeps running after this script; remove it with `docker rm -f <container-id>`.
set -euo pipefail

log() { echo "anvilid-ci-start: $*" >&2; }
die() {
    log "error: $*"
    exit 1
}

IMAGE=${ANVILID_CI_IMAGE:-}
PORT=${ANVILID_CI_PORT:-8080}
SEED=${ANVILID_CI_SEED:-}
DEV_MAILBOX=${ANVILID_CI_DEV_MAILBOX:-true}
ADMIN_ID=${ANVILID_CI_ADMIN_CLIENT_ID:-ci-admin}
ADMIN_SECRET=${ANVILID_CI_ADMIN_CLIENT_SECRET:-}
PASS_ENV=${ANVILID_CI_PASS_ENV:-}
ARGS=${ANVILID_CI_ARGS:-}
TIMEOUT=${ANVILID_CI_TIMEOUT:-60}
PUBLIC_URL=${ANVILID_CI_PUBLIC_URL:-http://localhost:$PORT}
NETWORK=${ANVILID_CI_NETWORK:-}
ALIAS=${ANVILID_CI_NETWORK_ALIAS:-}
NAME=${ANVILID_CI_NAME:-}

[[ -n "$IMAGE" ]] || die "ANVILID_CI_IMAGE is not set"
if ! [[ "$PORT" =~ ^[0-9]+$ ]] || ((PORT < 1 || PORT > 65535)); then
    die "port must be 1-65535, got '$PORT'"
fi
[[ "$TIMEOUT" =~ ^[0-9]+$ ]] || die "timeout must be a number of seconds, got '$TIMEOUT'"
case "$DEV_MAILBOX" in
    true | false) ;;
    *) die "dev-mailbox must be true or false, got '$DEV_MAILBOX'" ;;
esac
command -v docker >/dev/null || die "docker is not installed"
command -v curl >/dev/null || die "curl is not installed"

# The dev mailbox is refused outside development URLs (loopback http): switch it off instead of
# failing startup when a recipe uses a network hostname.
case "$PUBLIC_URL" in
    http://localhost:* | http://localhost | http://127.0.0.1:* | http://127.0.0.1 | "http://[::1]"*) ;;
    *)
        if [[ "$DEV_MAILBOX" == true ]]; then
            log "public URL $PUBLIC_URL is not a development URL: dev mailbox disabled"
            DEV_MAILBOX=false
        fi
        ;;
esac

if [[ -z "$ADMIN_SECRET" ]]; then
    command -v openssl >/dev/null || die "openssl is needed to generate the admin client secret"
    ADMIN_SECRET=$(openssl rand -hex 32)
fi
if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
    echo "::add-mask::$ADMIN_SECRET"
fi

run=(docker run -d -p "127.0.0.1:$PORT:8080"
    -e "ANVILID_PUBLIC_URL=$PUBLIC_URL"
    -e ANVILID_ADMIN_CLIENT_ID -e ANVILID_ADMIN_CLIENT_SECRET)
export ANVILID_ADMIN_CLIENT_ID="$ADMIN_ID"
export ANVILID_ADMIN_CLIENT_SECRET="$ADMIN_SECRET"

if [[ -n "$NAME" ]]; then
    run+=(--name "$NAME")
fi
if [[ -n "$NETWORK" ]]; then
    run+=(--network "$NETWORK")
    if [[ -n "$ALIAS" ]]; then
        run+=(--network-alias "$ALIAS")
    fi
fi

if [[ -n "$SEED" ]]; then
    [[ -e "$SEED" ]] || die "seed $SEED does not exist"
    seed_abs=$(realpath "$SEED")
    # The image runs as the distroless nonroot user, which is not the owner of a checkout: every
    # seed file must be world-readable and every directory world-searchable.
    unreadable=$(find "$seed_abs" \( -type f ! -perm -o=r \) -o \( -type d ! -perm -o=rx \) -print 2>/dev/null | head -n 5)
    if [[ -n "$unreadable" ]]; then
        die "seed entries not readable by the container user (nonroot): $(tr '\n' ' ' <<<"$unreadable")- run: chmod -R o+rX $SEED"
    fi
    if [[ -d "$seed_abs" ]]; then
        run+=(-v "$seed_abs:/seed:ro" -e ANVILID_SEED=/seed)
    else
        # A single file keeps its name: the file extension selects document or user file.
        base=$(basename "$seed_abs")
        run+=(-v "$seed_abs:/seed/$base:ro" -e "ANVILID_SEED=/seed/$base")
    fi
fi
if [[ "$DEV_MAILBOX" == true ]]; then
    run+=(-e ANVILID_DEV_MAILBOX=true)
fi

# Forward ANVILID_* (except the CI inputs and the keys owned above), then the pass-env names.
owned=" ANVILID_PUBLIC_URL ANVILID_LISTEN ANVILID_SEED ANVILID_DEV_MAILBOX ANVILID_DATA_DIR ANVILID_ADMIN_CLIENT_ID ANVILID_ADMIN_CLIENT_SECRET ANVILID_ADMIN_CLIENT_SECRET_FILE "
while IFS= read -r name; do
    [[ -n "$name" ]] || continue
    case "$name" in
        ANVILID_CI_*) continue ;;
    esac
    if [[ "$owned" == *" $name "* ]]; then
        [[ "$name" == ANVILID_ADMIN_CLIENT_ID || "$name" == ANVILID_ADMIN_CLIENT_SECRET ]] ||
            log "ignoring $name from the environment (set by this script)"
        continue
    fi
    run+=(-e "$name")
done < <(compgen -e | grep '^ANVILID_' || true)
for name in $(tr ',' ' ' <<<"$PASS_ENV"); do
    [[ "$name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "pass-env: invalid variable name '$name'"
    [[ -n "${!name+x}" ]] || die "pass-env: $name is not set"
    run+=(-e "$name")
done

run+=("$IMAGE")
if [[ -n "$ARGS" ]]; then
    read -r -a extra <<<"$ARGS"
    run+=("${extra[@]}")
fi

log "starting $IMAGE on 127.0.0.1:$PORT (issuer $PUBLIC_URL)"
# docker run can fail after creating the container (for example when the port is taken): the
# cid file names it so it is removed instead of left behind.
cidfile=$(mktemp -u)
if ! cid=$("${run[0]}" "${run[1]}" --cidfile "$cidfile" "${run[@]:2}"); then
    if [[ -s "$cidfile" ]]; then
        docker rm -f "$(cat "$cidfile")" >/dev/null 2>&1 || true
    fi
    rm -f "$cidfile"
    die "docker run failed"
fi
rm -f "$cidfile"

fail() {
    log "error: $*"
    log "container logs:"
    docker logs "$cid" >&2 2>&1 || true
    docker rm -f "$cid" >/dev/null 2>&1 || true
    exit 1
}

ready=0
deadline=$((SECONDS + TIMEOUT))
while ((SECONDS < deadline)); do
    if curl -fsS -o /dev/null --max-time 2 "http://127.0.0.1:$PORT/health/ready" 2>/dev/null; then
        ready=1
        break
    fi
    state=$(docker inspect -f '{{.State.Status}}' "$cid" 2>/dev/null || echo missing)
    if [[ "$state" != running && "$state" != created ]]; then
        code=$(docker inspect -f '{{.State.ExitCode}}' "$cid" 2>/dev/null || echo '?')
        fail "container exited before it was ready (state $state, exit code $code)"
    fi
    # A short poll interval keeps the measured start-to-ready time (scripts/measure-dx.sh) precise.
    sleep 0.1
done
((ready == 1)) || fail "not ready on http://127.0.0.1:$PORT/health/ready after ${TIMEOUT}s"
log "ready: $PUBLIC_URL (container ${cid:0:12})"

mailbox=""
if [[ "$DEV_MAILBOX" == true ]]; then
    mailbox="$PUBLIC_URL/dev/mailbox"
fi
outputs=$(
    cat <<EOF
issuer=$PUBLIC_URL
discovery-url=$PUBLIC_URL/.well-known/openid-configuration
admin-client-id=$ADMIN_ID
admin-client-secret=$ADMIN_SECRET
mailbox-url=$mailbox
container-id=$cid
EOF
)
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    echo "$outputs" >>"$GITHUB_OUTPUT"
else
    echo "$outputs"
fi
