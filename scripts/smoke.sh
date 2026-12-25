#!/bin/sh
# C12 E2E smoke test: curl against a real running chronicle server (plan §12).
# Offline, localhost-only, synthetic data only. Usage: scripts/smoke.sh [port]
# Exit 0 = all checks PASS, 1 = any FAIL.
set -u
scratch=$(mktemp -d /tmp/chronicle-test.XXXXXXXX) || exit 1
PORT="${1:-38399}"
B="http://127.0.0.1:${PORT}"
DB="$scratch/c12-smoke-$$.db"
FIXTURE="$scratch/c12-smoke-fixture-$$.jsonl"
BIN="$scratch/chronicle-smoke-$$"
FAILS=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then printf "PASS %s (got %s)\n" "$1" "$3"; else printf "FAIL %s (expected %s got %s)\n" "$1" "$2" "$3"; head -c 300 $scratch/c12-smoke-body-$$ 2>/dev/null; echo; FAILS=$((FAILS+1)); fi
}
code() { curl -s -o $scratch/c12-smoke-body-$$ -w "%{http_code}" "$@"; }

# synthetic fixture (fictional data only)
i=1
: > "$FIXTURE"
while [ "$i" -le 5 ]; do
  printf '{"detail":"synthetic smoke event %d","event":"synthetic_action","src_ip":"198.51.100.%d","ts":"2026-12-14T00:0%d:00Z","user":"Synthetic User"}\n' "$i" "$i" "$i" >> "$FIXTURE"
  i=$((i+1))
done

cd "$(dirname "$0")/.." || exit 1
export GOPROXY=off CGO_ENABLED=1 CGO_LDFLAGS="-L$PWD/build/sqlitedev"
# preflight: fail fast if a stale server already holds the port
up0=$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 "$B/api/healthz" || true)
if [ "$up0" != 000 ]; then echo "FAIL: port ${PORT} already in use (stale server on $B); pass a free port as argument"; exit 1; fi
go build -o "$BIN" ./cmd/chronicle || { echo "FAIL build"; exit 1; }
"$BIN" -addr "127.0.0.1:${PORT}" -db "$DB" -actor smoke > $scratch/c12-smoke-server-$$.log 2>&1 &
SRV=$!
trap 'kill "$SRV" 2>/dev/null; rm -f "$DB" "$DB-shm" "$DB-wal" "$FIXTURE" "$BIN" $scratch/c12-smoke-body-$$ $scratch/c12-smoke-server-$$.log 2>/dev/null' EXIT

# wait for listener (max 10s)
up=000
i=0
while [ "$i" -lt 20 ]; do
  up=$(code "$B/api/healthz")
  [ "$up" = 200 ] && break
  sleep 0.5; i=$((i+1))
done
check healthz 200 "$up"
[ "$up" = 200 ] || exit 1

check create-case 201 "$(code -X POST "$B/api/cases" -H "Content-Type: application/json" -d "{\"title\":\"Smoke Synthetic Case\",\"summary\":\"synthetic\"}")"
check import 201 "$(code -X POST "$B/api/imports" -H "Content-Type: application/json" -d "{\"path\":\"$FIXTURE\"}")"
check import-dedupe 200 "$(code -X POST "$B/api/imports" -H "Content-Type: application/json" -d "{\"path\":\"$FIXTURE\"}")"
check associate 200 "$(code -X POST "$B/api/cases/1/associate" -H "Content-Type: application/json" -d "{\"batch_ids\":[1],\"case_id\":1}")"
check settings-theme 200 "$(code -X POST "$B/api/settings" -H "Content-Type: application/json" -d "{\"theme\":\"dark\"}")"

for p in / /import /timeline /findings /entities /charts /notes /settings /static/styles.css /static/app.js; do
  check "GET $p" 200 "$(code "$B$p")"
done

kill "$SRV" 2>/dev/null
wait "$SRV" 2>/dev/null
if [ "$FAILS" -eq 0 ]; then echo "SMOKE PASS (0 failures)"; exit 0; fi
echo "SMOKE FAIL ($FAILS failures)"; exit 1
