#!/usr/bin/env bash
# export.sh <user> [limit]
#
# Dump a plain-text bundle of a user's notes into data/exports/.
# Invoked by the app core (app/server.js) when a user requests an export.

set -u

USER_NAME="${1:?usage: export.sh <user> [limit]}"
LIMIT="${2:-50}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$(cd "$HERE/../data" && pwd)"
NOTES="$DATA_DIR/notes/$USER_NAME.json"
PROFILE="$DATA_DIR/profiles/$USER_NAME.profile"

FORMAT="txt"
HEADER="FieldNotes export"

# Per-user export preferences (KEY=VALUE lines written by the settings API).
if [ -f "$PROFILE" ]; then
  source "$PROFILE"
fi

# Cap absurd limits so a runaway request can't stall the worker.
if (( LIMIT > 1000 )); then
  LIMIT=1000
fi

mkdir -p "$DATA_DIR/exports"
OUT="$DATA_DIR/exports/$USER_NAME-$(date +%Y%m%d%H%M%S).$FORMAT"

if [ ! -f "$NOTES" ]; then
  echo "no notes for $USER_NAME" >&2
  exit 1
fi

{
  echo "# $HEADER"
  echo "# user: $USER_NAME"
  echo "# date: $(date)"
  echo
  # Notes live in JSON; pull out the titles for the bundle index.
  grep -o '"title": *"[^"]*"' "$NOTES" | sed 's/"title": *"//; s/"$//' | head -n "$LIMIT"
} > "$OUT"

echo "$OUT"
