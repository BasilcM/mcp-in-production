#!/usr/bin/env bash
# Two OpsDesk replicas + nginx round-robin on :8080. Ctrl-C to stop.
set -euo pipefail
cd "$(dirname "$0")/.."
export OPSDESK_SECRET="${OPSDESK_SECRET:-$(python -c 'import secrets;print(secrets.token_hex(32))')}"
export OPSDESK_PUBLIC_URL="http://localhost:8080/mcp" OPSDESK_STATE="${OPSDESK_STATE:-/tmp/opsdesk}"
for i in 1 2; do OPSDESK_REPLICA=$i PORT=808$i python -m opsdesk.http & done
nginx -c "$PWD/deploy/nginx.conf" -g "daemon off; pid /tmp/opsdesk-nginx.pid; error_log /tmp/opsdesk-nginx.err;" &
trap 'kill $(jobs -p)' EXIT
wait
