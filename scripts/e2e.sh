#!/usr/bin/env bash
# End-to-end run of the generated TypeScript client (packages/auth-client)
# against a real server. (The Rust black-box tests this script used to run are
# in-process tests now: crates/api/src/security_flow_tests.rs.)
#
# Starts the lullaby server on 127.0.0.1:3005 against a throwaway lullaby_test_*
# database and a Redis/Dragonfly, waits for /health, runs the client round
# trip, then stops the server. Never points at dev or prod: the database name must
# start with lullaby_test_ or the script refuses.
#
#   LULLABY_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:55432/lullaby_test_e2e \
#   LULLABY_TEST_REDIS_URL=redis://127.0.0.1:6379 \
#   scripts/e2e.sh
set -euo pipefail

db="${LULLABY_TEST_DATABASE_URL:?set LULLABY_TEST_DATABASE_URL}"
redis="${LULLABY_TEST_REDIS_URL:?set LULLABY_TEST_REDIS_URL}"
name="${db##*/}"; name="${name%%\?*}"
case "$name" in
  lullaby_test_*) ;;
  *) echo "refusing: database name '$name' must start with lullaby_test_" >&2; exit 1 ;;
esac

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
keys="$(mktemp -d)"
trap 'kill "${server_pid:-}" 2>/dev/null || true; rm -rf "$keys"' EXIT

cargo build -p lullaby-api --bin lullaby

# AUTH_ENABLE_UNVERIFIED_REGISTER opens POST /register (test accounts, `.invalid` addresses
# only), which the TypeScript client round trip signs up with.
AUTH_ENABLE_UNVERIFIED_REGISTER=1 \
HOST=127.0.0.1 PORT=3005 \
DATABASE_URL="$db" DRAGONFLY_URL="$redis" \
JWT_ISSUER=http://localhost:3005 BASE_URL=http://localhost:3005 \
KEYS_PATH="$keys" \
SECRETS_MASTER_KEYS="${SECRETS_MASTER_KEYS:-t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=}" \
CORS_ALLOWED_ORIGINS=http://localhost:3005 \
RUST_LOG="${RUST_LOG:-warn}" \
  target/debug/lullaby > "${E2E_SERVER_LOG:-/tmp/lullaby-e2e-server.log}" 2>&1 &
server_pid=$!

for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:3005/health > /dev/null 2>&1; then break; fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    echo "server exited before becoming healthy; log follows" >&2
    tail -40 "${E2E_SERVER_LOG:-/tmp/lullaby-e2e-server.log}" >&2
    exit 1
  fi
  sleep 1
done
curl -fsS http://127.0.0.1:3005/health > /dev/null

# The generated TypeScript client against the same server (packages/auth-client): identify,
# password sign-in, refresh, logout and the OTP routes' refusals. Needs node and npm.
if command -v npm > /dev/null 2>&1; then
  (cd packages/auth-client && npm ci && AUTH_CLIENT_E2E_URL=http://127.0.0.1:3005 npm test)
else
  echo "npm not found: skipping the packages/auth-client round trip" >&2
fi
