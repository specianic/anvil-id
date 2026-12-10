#!/usr/bin/env bash
# Builds the example with the Maven Wrapper (pinned Maven, pinned Spring Boot parent) and runs it
# in the foreground on port 8081. application.properties reads the ANVILID_* variables directly.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

: "${ANVILID_ISSUER:?ANVILID_ISSUER is required, e.g. http://localhost:8080}"
: "${ANVILID_CLIENT_ID:?ANVILID_CLIENT_ID is required, e.g. example-spring}"
: "${ANVILID_CLIENT_SECRET:?ANVILID_CLIENT_SECRET is required}"
export ANVILID_ISSUER ANVILID_CLIENT_ID ANVILID_CLIENT_SECRET

./mvnw -q -B package -DskipTests
exec java -jar target/app.jar
