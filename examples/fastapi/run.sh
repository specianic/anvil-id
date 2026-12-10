#!/usr/bin/env bash
# Creates a virtual environment in this directory, installs the pinned dependencies
# (requirements.txt) and runs the FastAPI example on http://localhost:8000 in the foreground.
# Reads ANVILID_ISSUER, ANVILID_CLIENT_ID and ANVILID_CLIENT_SECRET (app.py uses them directly).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

: "${ANVILID_ISSUER:?ANVILID_ISSUER is required, e.g. http://localhost:8080}"
: "${ANVILID_CLIENT_ID:?ANVILID_CLIENT_ID is required, e.g. example-fastapi}"
: "${ANVILID_CLIENT_SECRET:?ANVILID_CLIENT_SECRET is required}"

PYTHON="${PYTHON:-python3}"
if [ ! -x .venv/bin/python ]; then
  "$PYTHON" -m venv .venv
fi
.venv/bin/pip install --quiet --disable-pip-version-check -r requirements.txt

export ANVILID_ISSUER ANVILID_CLIENT_ID ANVILID_CLIENT_SECRET
exec .venv/bin/uvicorn app:app --host 127.0.0.1 --port 8000
