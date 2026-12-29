#!/bin/sh
# Equivalent cold-start check for environments WITHOUT Docker.
# Replicates the Dockerfile steps in a clean temp dir: copy solution/,
# `go build -o /svc .`, run the binary with PORT (ENTRYPOINT equivalent),
# health-check /healthz, exercise HTTP + gRPC, then stop it.
# This is NOT `docker compose up`; where Docker exists, use that instead
# (it also starts Postgres 16). Requires Go 1.22+ and curl.
set -eu
cd "$(dirname "$0")"
TMP=$(mktemp -d)
trap 'kill ${PID:-} 2>/dev/null || true; rm -rf "$TMP"' EXIT
cp -R solution "$TMP/src"
(cd "$TMP/src" && go build -o "$TMP/svc" .)
PORT=18099 GRPC_PORT=50099 "$TMP/svc" >"$TMP/svc.log" 2>&1 &
PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
  curl -sf http://127.0.0.1:18099/healthz && break || sleep 0.5
done
echo
curl -sf -H 'Authorization: Bearer svc-token-2026' -H 'X-Tenant-Id: acme' \
  'http://127.0.0.1:18099/v1/users?limit=3'
echo
(cd tests/grpcclient && go run . 127.0.0.1:50099)
echo "COLDSTART PASS (no Docker; Dockerfile steps replicated)"
