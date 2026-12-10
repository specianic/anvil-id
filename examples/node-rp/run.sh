#!/usr/bin/env bash
# Installs the pinned dependencies (package-lock.json) and runs the Express example in the
# foreground. Maps the example contract's ANVILID_* variables onto the names server.js reads.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

: "${ANVILID_ISSUER:?ANVILID_ISSUER is required, e.g. http://localhost:8080}"
: "${ANVILID_CLIENT_ID:?ANVILID_CLIENT_ID is required, e.g. example-express}"
: "${ANVILID_CLIENT_SECRET:?ANVILID_CLIENT_SECRET is required}"

npm ci --no-audit --no-fund

export ISSUER="$ANVILID_ISSUER"
export CLIENT_ID="$ANVILID_CLIENT_ID"
export CLIENT_SECRET="$ANVILID_CLIENT_SECRET"
exec node server.js
