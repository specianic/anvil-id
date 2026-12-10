#!/usr/bin/env bash
# Installs the pinned dependencies (package-lock.json), builds the app and runs it in production
# mode on port 3000 in the foreground. Maps the example contract's ANVILID_* variables onto the
# names auth.ts reads, and generates a fresh AUTH_SECRET (session encryption key) per run.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

: "${ANVILID_ISSUER:?ANVILID_ISSUER is required, e.g. http://localhost:8080}"
: "${ANVILID_CLIENT_ID:?ANVILID_CLIENT_ID is required, e.g. example-nextjs}"
: "${ANVILID_CLIENT_SECRET:?ANVILID_CLIENT_SECRET is required}"

export NEXT_TELEMETRY_DISABLED=1
npm ci --no-audit --no-fund
npx --no-install next build

export AUTH_ANVILID_ISSUER="$ANVILID_ISSUER"
export AUTH_ANVILID_ID="$ANVILID_CLIENT_ID"
export AUTH_ANVILID_SECRET="$ANVILID_CLIENT_SECRET"
export AUTH_SECRET="${AUTH_SECRET:-$(openssl rand -hex 32)}"
export AUTH_URL="${AUTH_URL:-http://localhost:3000}"
exec npx --no-install next start -p 3000
