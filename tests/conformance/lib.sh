# Shared by run.sh (self-hosted suite) and hosted.sh (www.certification.openid.net): the suite
# checkout, the plan names and the expected-results files. Source it from the repository root after
# setting CONFORMANCE_TAG (or accept the default) and defining log/die.
CONFORMANCE_TAG="${CONFORMANCE_TAG:-release-v5.3.5}"
SUITE_DIR="suite"
SUITE_REPO="https://gitlab.com/openid/conformance-suite.git"
TAG_MARKER="$SUITE_DIR/.anvil-conformance-tag"
EXPECTED_FAILURES="tests/conformance/expected-failures.json"
EXPECTED_SKIPS="tests/conformance/expected-skips.json"
BASIC_PLAN="oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]"
CONFIG_PLAN="oidcc-config-certification-test-plan"
# The Basic plan's module list with response_mode=form_post (suite: OIDCCFormPostBasicTestPlan).
FORMPOST_PLAN="oidcc-formpost-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]"
# Logout plans (suite: OIDCCRpInitiatedLogoutTestPlan, OIDCCBackchannelRpInitiatedLogoutTestPlan). Both
# plans fix server_metadata=discovery, client_auth_type=client_secret_basic and response_mode=default per
# module; the remaining variant parameters of AbstractOIDCCServerTest are response_type and
# client_registration (checked in the suite source at release-v5.3.5). Overridable for other suite tags.
LOGOUT_PLAN="${LOGOUT_PLAN:-oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]}"
BACKCHANNEL_PLAN="${BACKCHANNEL_PLAN:-oidcc-backchannel-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]}"

# Fetches scripts/ and docker-compose-prebuilt.yml from the suite repository at CONFORMANCE_TAG.
fetch_suite() {
  if [[ ! -f "$TAG_MARKER" || "$(cat "$TAG_MARKER")" != "$CONFORMANCE_TAG" ]]; then
    log "fetching conformance suite $CONFORMANCE_TAG"
    rm -rf "$SUITE_DIR"
    # Blobless clone without checkout, then check out only the paths we need. Avoids sparse-checkout,
    # whose cone/non-cone defaults differ across git versions (newer git rejects file patterns).
    git clone --depth 1 --branch "$CONFORMANCE_TAG" --filter=blob:none --no-checkout "$SUITE_REPO" "$SUITE_DIR"
    git -C "$SUITE_DIR" checkout HEAD -- scripts docker-compose-prebuilt.yml
    printf '%s\n' "$CONFORMANCE_TAG" > "$TAG_MARKER"
  fi
  [[ -f "$SUITE_DIR/docker-compose-prebuilt.yml" && -f "$SUITE_DIR/scripts/run-test-plan.py" ]] \
    || die "suite checkout incomplete; delete ./$SUITE_DIR and retry"
}

# The suite's own driver (run-test-plan.py) needs its requirements in a venv.
suite_venv() {
  if [[ ! -x "$SUITE_DIR/.venv/bin/python3" ]]; then
    python3 -m venv "$SUITE_DIR/.venv"
  fi
  "$SUITE_DIR/.venv/bin/python3" -m pip install --quiet --disable-pip-version-check \
    -r "$SUITE_DIR/scripts/requirements.txt"
}
