#!/bin/sh
# C13: generate the example report bundle (HTML/JSON/CSV/PDF) using the app's
# OWN exporter, from synthetic C09 datasets only. Output: docs/example-report/.
# Usage: scripts/gen_example_report.sh [port]   (default port 38431)
set -u
scratch=$(mktemp -d /tmp/chronicle-test.XXXXXXXX) || exit 1
PORT=${1:-38431}
REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$REPO" || exit 1
B="http://127.0.0.1:${PORT}"
BIN=dist/chronicle-standalone/chronicle
[ -x "$BIN" ] || BIN=dist/chronicle
[ -x "$BIN" ] || { echo "no binary; run scripts/package_standalone.sh or make build" >&2; exit 1; }
STAMP=$$
DB="$scratch/c13-example-${STAMP}.db"
LOG="$scratch/c13-example-server-${STAMP}.log"
OUT=docs/example-report
mkdir -p "$OUT"
stop_server() { kill "$SRV" 2>/dev/null || true; }
if curl -s -o /dev/null --max-time 2 "$B/api/healthz"; then echo "Port busy" >&2; exit 1; fi
trap stop_server EXIT INT TERM
"$BIN" -addr "127.0.0.1:${PORT}" -db "$DB" -actor c13-example > "$LOG" 2>&1 &
SRV=$!
up=000; i=0
while [ "$i" -lt 20 ]; do
  up=$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 "$B/api/healthz" 2>/dev/null || true)
  [ "$up" = 200 ] && break
  sleep 0.5; i=$((i+1))
done
[ "$up" = 200 ] || { echo "server never came up; see $LOG"; exit 1; }
BODY="$scratch/c13-example-body-${STAMP}"
code() { curl -s -o "$BODY" -w "%{http_code}" "$@"; }
echo "healthz: $(code "$B/api/healthz")"
echo "create-case: $(code -X POST "$B/api/cases" -H "Content-Type: application/json" -d '{"title":"Example: synthetic VPN brute force","summary":"Fictional training case for the C13 example report bundle."}')"
for ds in 01-vpn-login-csv/vpn-login.csv 02-auth-events-jsonl/auth-events.jsonl 09-tz-offset-mixed; do
  f="fixtures/datasets/$ds"
  [ -f "$f" ] || f=$(ls fixtures/datasets/$ds/ 2>/dev/null | grep -vE 'exercises|answer-key' | head -1 | sed "s|^|fixtures/datasets/$ds/|")
  echo "import $(basename "$f"): $(code -X POST "$B/api/imports" -H "Content-Type: application/json" -d "{\"path\":\"$REPO/$f\"}")"
done
echo "associate: $(code -X POST "$B/api/cases/1/associate" -H "Content-Type: application/json" -d '{"batch_ids":[1,2,3],"case_id":1}')"
echo "search: $(code "$B/api/timeline/search?q=failed&limit=20")"
for fmt in html json csv pdf; do
  c=$(code "$B/api/export?format=${fmt}&case=1")
  [ "$c" = 200 ] || exit 1
  curl -fsS -o "$OUT/example-report.${fmt}" "$B/api/export?format=${fmt}&case=1" || exit 1
  echo "export-${fmt}: $c $(wc -c < "$OUT/example-report.${fmt}") bytes"
done
{
  echo "C13 example report generation - $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "server: $BIN on 127.0.0.1:${PORT}, temporary database (synthetic C09 datasets only)"
  (cd "$OUT" && sha256sum example-report.html example-report.json example-report.csv example-report.pdf)
} > "$OUT/GENERATION-EVIDENCE.txt"
cat "$OUT/GENERATION-EVIDENCE.txt"
stop_server; wait "$SRV" 2>/dev/null
echo "DONE -> $OUT"
