#!/usr/bin/env bash
# examples/ci/github/seed-via-api.sh SEED: apply a seed to a running AnvilID through the admin API.
#
# For CI setups where AnvilID starts before the repository is checked out (GitHub Actions
# service containers, GitLab services), so ANVILID_SEED cannot point at the files. The seed has
# the layout of ANVILID_SEED (a directory or one file, see examples/seed/README.md):
#   *.yaml / *.yml                    tenant config documents, applied first, sorted by name
#   <slug>.ndjson, <slug>.users.ndjson user files for tenant <slug>, imported next, sorted by name
#   *.md, dotfiles                    skipped
#
#   ANVILID_URL=http://localhost:8080 ANVILID_ADMIN_CLIENT_ID=ci-admin \
#     ANVILID_ADMIN_CLIENT_SECRET=... EXAMPLE_CLIENT_SECRET=... \
#     examples/ci/github/seed-via-api.sh examples/seed
#
# Environment:
#   ANVILID_URL                  AnvilID base URL = issuer (default http://localhost:8080)
#   ANVILID_ADMIN_CLIENT_ID      admin client (the server's ANVILID_ADMIN_CLIENT_ID)
#   ANVILID_ADMIN_CLIENT_SECRET  its secret
#   plus every variable the documents reference with {env: NAME}
#
# The admin API takes inline secrets only, so this script resolves `{env: NAME}` (environment)
# and `{file: path}` (relative to the document) to `{value: ...}` locally, like the CLI and
# startup seeding do, then posts JSON. Generated secrets are refused (a seed must provide them).
# Plaintext passwords in user files are accepted only when the issuer is a development URL
# (http://localhost, 127.0.0.1, [::1]). Needs bash, curl, jq and python3 with PyYAML.
set -euo pipefail

die() {
    echo "seed-via-api: error: $*" >&2
    exit 1
}
log() { echo "seed-via-api: $*" >&2; }

[[ $# -eq 1 ]] || die "usage: $0 SEED (file or directory)"
SEED=$1
URL=${ANVILID_URL:-http://localhost:8080}
URL=${URL%/}
: "${ANVILID_ADMIN_CLIENT_ID:?set ANVILID_ADMIN_CLIENT_ID}"
: "${ANVILID_ADMIN_CLIENT_SECRET:?set ANVILID_ADMIN_CLIENT_SECRET}"
[[ -e "$SEED" ]] || die "$SEED does not exist"
for tool in curl jq python3; do
    command -v "$tool" >/dev/null || die "$tool is not installed"
done
python3 -c 'import yaml' 2>/dev/null || die "python3 PyYAML is missing (pip install pyyaml)"

# Wait for readiness (a service container may still be starting).
for _ in $(seq 1 120); do
    curl -fsS -o /dev/null --max-time 2 "$URL/health/ready" 2>/dev/null && break
    sleep 0.5
done
curl -fsS -o /dev/null --max-time 5 "$URL/health/ready" || die "$URL/health/ready does not answer"

# Admin token (client_credentials, client_secret_basic).
token_json=$(curl -sS --fail-with-body -u "$ANVILID_ADMIN_CLIENT_ID:$ANVILID_ADMIN_CLIENT_SECRET" \
    --data-urlencode grant_type=client_credentials \
    --data-urlencode "scope=admin:read admin:write" \
    "$URL/t/system/token") || die "admin token request failed: $token_json"
TOKEN=$(jq -er .access_token <<<"$token_json") || die "no access_token in the token response"

# Collect files in the order of startup seeding.
docs=()
users=()
classify() {
    local f=$1 base
    base=$(basename "$f")
    case "$base" in
        .* | *.md) ;;
        *.yaml | *.yml) docs+=("$f") ;;
        *.ndjson) users+=("$f") ;;
        *) die "unknown seed file $f (expected *.yaml, *.yml or <tenant>.ndjson)" ;;
    esac
}
if [[ -d "$SEED" ]]; then
    while IFS= read -r f; do
        [[ -d "$f" ]] && die "unexpected directory $f in the seed"
        classify "$f"
    done < <(find "$SEED" -mindepth 1 -maxdepth 1 | LC_ALL=C sort)
else
    classify "$SEED"
fi

# YAML -> JSON with secret references resolved.
to_json() {
    python3 - "$1" <<'PY'
import base64, json, os, sys, yaml

path = sys.argv[1]
base = os.path.dirname(os.path.abspath(path))

def read(rel):
    p = rel if os.path.isabs(rel) else os.path.join(base, rel)
    with open(p, "rb") as fh:
        return fh.read()

def walk(node, key=None):
    if isinstance(node, dict):
        if set(node) == {"env"}:
            name = node["env"]
            value = os.environ.get(name, "")
            if not value:
                sys.exit(f"seed-via-api: error: {path}: environment variable {name} is not set")
            return {"value": value}
        if set(node) == {"file"}:
            data = read(node["file"])
            if key == "logo":
                return {"data": base64.b64encode(data).decode()}
            text = data.decode()
            return {"value": text[:-1] if text.endswith("\n") else text}
        return {k: walk(v, k) for k, v in node.items()}
    if isinstance(node, list):
        return [walk(v, key) for v in node]
    return node

with open(path) as fh:
    doc = yaml.safe_load(fh)
json.dump(walk(doc), sys.stdout)
PY
}

api() { # METHOD PATH CONTENT-TYPE BODY-FILE
    curl -sS --fail-with-body -X "$1" -H "Authorization: Bearer $TOKEN" -H "Content-Type: $3" \
        --data-binary "@$4" "$URL/api/admin/v1$2"
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for doc in "${docs[@]}"; do
    to_json "$doc" >"$tmp/doc.json"
    slug=$(jq -er '.tenant.slug' "$tmp/doc.json") || die "$doc: tenant.slug is missing"
    out=$(api POST "/tenants/$slug/config/apply" application/json "$tmp/doc.json") ||
        die "$doc: apply failed: $out"
    generated=$(jq '.generated_secrets | length' <<<"$out")
    if [[ "$generated" != 0 ]]; then
        die "$doc: the server generated $generated secret(s); give every confidential client a secret"
    fi
    log "$doc: tenant $slug applied=$(jq -r .applied <<<"$out")"
done

for file in "${users[@]}"; do
    base=$(basename "$file")
    slug=${base%.ndjson}
    slug=${slug%.users}
    # At most 1,000 records per request.
    split -l 1000 "$file" "$tmp/batch."
    for batch in "$tmp"/batch.*; do
        out=$(api POST "/tenants/$slug/users/import?source=seed" application/x-ndjson "$batch") ||
            die "$file: import failed: $out"
        rejected=$(jq '.counts.rejected' <<<"$out")
        if [[ "$rejected" != 0 ]]; then
            jq -r '.records[] | select(.outcome == "rejected") | "line \(.line): \(.reason)"' <<<"$out" >&2
            die "$file: $rejected record(s) rejected"
        fi
        log "$file: tenant $slug $(jq -c .counts <<<"$out")"
        rm -f "$batch"
    done
done
log "done"
