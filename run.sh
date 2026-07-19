#!/usr/bin/env bash
# Start the full FieldNotes stack: report service, app core, edge proxy.
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x proxy/proxy ]; then
  cc -O2 -Wall -o proxy/proxy proxy/proxy.c
fi

mkdir -p data

python3 stats/report.py &
STATS_PID=$!
node app/server.js &
APP_PID=$!

cleanup() {
  kill "$APP_PID" "$STATS_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "FieldNotes up on http://127.0.0.1:18080"
exec ./proxy/proxy
