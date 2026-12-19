#!/usr/bin/env bash
# Runs the certification plans on the hosted OpenID conformance suite (www.certification.openid.net)
# against a deployment that is already running and publicly reachable. This is the test run before a
# certification submission (docs/CERTIFICATION.md "Test runs on the hosted suite"); it is not part of CI.
#
# Usage: tests/conformance/hosted.sh <base-url> [basic|config|formpost|logout|backchannel|all]
#
#   1. provisions a new tenant on <base-url> with setup.sh --existing (the same clients and user as in
#      CI, callbacks pointing at the hosted suite under SUITE_ALIAS),
#   2. runs the selected plans with the suite's own run-test-plan.py, authenticated with your hosted-suite
#      API token, with the committed expected-skips and expected-failures files,
#   3. deletes the tenant again (setup.sh --teardown), unless KEEP_TENANT=1.
#
# Required environment:
#   ANVILID_ADMIN_CLIENT_ID, ANVILID_ADMIN_CLIENT_SECRET (or ANVILID_ADMIN_CLIENT_SECRET_FILE)
#                          an admin API client of the deployment with admin:read admin:write, created
#                          in the console or from the environment (docs/OPERATIONS.md "Admin API clients")
#   CONFORMANCE_TOKEN      an API token from your account on the hosted suite (or CONFORMANCE_TOKEN_FILE,
#                          a file holding it)
#   SUITE_ALIAS            an alias nobody else on the hosted suite uses (letters, digits, '.', '_', '-')
# Optional:
#   CONFORMANCE_TENANT     tenant slug to create (default conformance; must not exist yet)
#   CONFORMANCE_SERVER     suite URL (default https://www.certification.openid.net/)
#   RESULTS_DIR            exported results (default conformance-results-hosted)
#   KEEP_TENANT=1          keep the tenant after the run (to inspect it); remove it later with
#                          tests/conformance/setup.sh --teardown <base-url>
#
# The deployment needs a raised login quota while the run lasts (every module signs in from the suite's
# addresses): ANVILID_RATE_LIMIT_AUTH_PER_MINUTE=600, as run.sh uses locally.
#
# Secrets (admin secret, API token, client secrets, user password) are never printed. The rendered plan
# configs live in a temporary directory that is deleted on exit.
set -euo pipefail

log() { printf '[conformance-hosted] %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 2; }

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[[ $# -ge 1 && $# -le 2 ]] || die "usage: hosted.sh <base-url> [basic|config|formpost|logout|backchannel|all]"
BASE_URL="${1%/}"
SELECTION="${2:-all}"
[[ "$BASE_URL" == https://* ]] || die "<base-url> must be https"
[[ -n "${SUITE_ALIAS:-}" ]] || die "set SUITE_ALIAS to an alias nobody else on the hosted suite uses"
if [[ -z "${CONFORMANCE_TOKEN:-}" ]]; then
  [[ -n "${CONFORMANCE_TOKEN_FILE:-}" && -r "$CONFORMANCE_TOKEN_FILE" ]] \
    || die "set CONFORMANCE_TOKEN (or CONFORMANCE_TOKEN_FILE) to your hosted-suite API token"
  CONFORMANCE_TOKEN=$(head -n 1 "$CONFORMANCE_TOKEN_FILE")
fi
CONFORMANCE_SERVER="${CONFORMANCE_SERVER:-https://www.certification.openid.net/}"
RESULTS_DIR="${RESULTS_DIR:-conformance-results-hosted}"
KEEP_TENANT="${KEEP_TENANT:-0}"

case "$SELECTION" in
  basic) PLAN_NAMES=("$BASIC_PLAN") ;;
  config) PLAN_NAMES=("$CONFIG_PLAN") ;;
  formpost) PLAN_NAMES=("$FORMPOST_PLAN") ;;
  logout) PLAN_NAMES=("$LOGOUT_PLAN") ;;
  backchannel) PLAN_NAMES=("$BACKCHANNEL_PLAN") ;;
  all) PLAN_NAMES=("$BASIC_PLAN" "$CONFIG_PLAN" "$FORMPOST_PLAN" "$LOGOUT_PLAN" "$BACKCHANNEL_PLAN") ;;
  *) die "unknown plan selection '$SELECTION' (expected basic, config, formpost, logout, backchannel or all)" ;;
esac

fetch_suite
suite_venv

umask 077
TMP_DIR=$(mktemp -d)
mkdir -p "$RESULTS_DIR"
PROVISIONED=0
cleanup() {
  if [[ "$PROVISIONED" -eq 1 && "$KEEP_TENANT" != 1 ]]; then
    tests/conformance/setup.sh --teardown "$BASE_URL" || log "teardown failed: delete the tenant by hand"
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# The file names match the configuration-filename patterns of the expected-skips file.
CFG="$TMP_DIR/anvilid-oidcc.json"
CFG_BACKCHANNEL="$TMP_DIR/anvilid-oidcc-backchannel.json"
SUITE_URL="${CONFORMANCE_SERVER%/}" SUITE_ALIAS="$SUITE_ALIAS" \
  tests/conformance/setup.sh --existing "$BASE_URL" "$CFG" "$CFG_BACKCHANNEL"
PROVISIONED=1

# Same skip handling as run.sh: the reviewed skip belongs to the Basic/Form Post plans, and
# run-test-plan.py fails on unused skip entries.
SKIPS_FILE="$EXPECTED_SKIPS"
if [[ "$SELECTION" == "config" || "$SELECTION" == "logout" || "$SELECTION" == "backchannel" ]]; then
  SKIPS_FILE="$TMP_DIR/no-skips.json"
  printf '[]\n' > "$SKIPS_FILE"
fi
PLAN_ARGS=()
for plan in "${PLAN_NAMES[@]}"; do
  if [[ "$plan" == "$BACKCHANNEL_PLAN" ]]; then
    PLAN_ARGS+=("$plan" "$CFG_BACKCHANNEL")
  else
    PLAN_ARGS+=("$plan" "$CFG")
  fi
done

log "running ${PLAN_NAMES[*]} on $CONFORMANCE_SERVER"
set +e
CONFORMANCE_SERVER="$CONFORMANCE_SERVER" CONFORMANCE_TOKEN="$CONFORMANCE_TOKEN" \
  "$SUITE_DIR/.venv/bin/python3" "$SUITE_DIR/scripts/run-test-plan.py" --verbose \
    --expected-skips-file "$SKIPS_FILE" \
    --expected-failures-file "$EXPECTED_FAILURES" \
    --export-dir "$RESULTS_DIR" \
    "${PLAN_ARGS[@]}" 2>&1 | tee "$RESULTS_DIR/run-test-plan.log"
runner_rc=${PIPESTATUS[0]}
set -e
log "run-test-plan.py exited with $runner_rc; results are in $RESULTS_DIR/ and on the hosted suite"
exit "$runner_rc"
