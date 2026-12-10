#!/usr/bin/env bash
# Builds the Go example with the pinned modules (go.mod / go.sum) and runs it in the foreground.
# Reads the example contract's ANVILID_ISSUER, ANVILID_CLIENT_ID and ANVILID_CLIENT_SECRET.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

: "${ANVILID_ISSUER:?ANVILID_ISSUER is required, e.g. http://localhost:8080}"
: "${ANVILID_CLIENT_ID:?ANVILID_CLIENT_ID is required, e.g. example-go}"
: "${ANVILID_CLIENT_SECRET:?ANVILID_CLIENT_SECRET is required}"

# go.mod declares go 1.25.0; an older local go fetches that toolchain itself.
export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}"

go build -mod=readonly -o bin/example .
exec ./bin/example
