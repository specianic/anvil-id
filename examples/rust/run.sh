#!/usr/bin/env bash
# Builds the example with the pinned dependencies (Cargo.lock, --locked) and runs it in the
# foreground on http://localhost:8083. Reads the example contract's ANVILID_* variables directly.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

: "${ANVILID_ISSUER:?ANVILID_ISSUER is required, e.g. http://localhost:8080}"
: "${ANVILID_CLIENT_ID:?ANVILID_CLIENT_ID is required, e.g. example-rust}"
: "${ANVILID_CLIENT_SECRET:?ANVILID_CLIENT_SECRET is required}"

# Own target directory: never the repository's target/.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --release --locked
exec "$CARGO_TARGET_DIR/release/anvilid-example-rust"
