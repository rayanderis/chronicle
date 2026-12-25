#!/bin/sh
# C13 standalone smoke test: runs the packaged binary (dist/chronicle-standalone
# or the directory given as $1) on a loopback port and exercises the core flow:
# bundled-library resolution, healthz, case create, synthetic import + dedupe,
# associate, timeline search, export in all 4 formats, read-only guard.
# Usage: scripts/standalone_smoke.sh [dir] [port]   (defaults: dir + port 38411)
# Exits 0 only when every check prints PASS. Scratch files under /tmp are
# uniquely named ($$) and intentionally left in place (no delete commands).
set -u
scratch=$(mktemp -d /tmp/chronicle-test.XXXXXXXX) || exit 1
DIR=${1:-dist/chronicle-standalone}
PORT=${2:-38411}
REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$REPO" || exit 1
B="http://127.0.0.1:${PORT}"
RO_PORT=$((PORT+1))
STAMP=$$
DB="$scratch/c13-standalone-smoke-${STAMP}.db"
FIX="$scratch/c13-standalone-fixture-${STAMP}.jsonl"
BODY="$scratch/c13-standalone-body-${STAMP}"
LOG="$scratch/c13-standalone-server-${STAMP}.log"
FAILS=0
check() {
  if [ "$2" = "$3" ]; then
    printf "PASS %-26s (%s)\n" "$1" "$3"
  else
    printf "FAIL %-26s (expected %s got %s)\n" "$1" "$2" "$3"
    head -c 300 "$BODY" 2>/dev/null; printf "\n"
    FAILS=$((FAILS+1))
  fi
}
code() { curl -s -o "$BODY" -w "%{http_code}" "$@"; }
cleanup() { kill "$SRV" 2>/dev/null || true; kill "$RO" 2>/dev/null || true; }
[ -x "$DIR/chronicle" ] || { printf "FAIL: %s/chronicle missing or not executable - run scripts/package_standalone.sh\n" "$DIR"; exit 1; }
[ -e "$DIR/lib/libsqlite3.so.0" ] || { printf "FAIL: %s/lib/libsqlite3.so.0 missing\n" "$DIR"; exit 1; }
[ -x "$DIR/run.sh" ] || { printf "FAIL: %s/run.sh missing or not executable\n" "$DIR"; exit 1; }
res=$(LD_LIBRARY_PATH="$DIR/lib" ldd "$DIR/chronicle" 2>/dev/null | grep libsqlite3 || true)
case "$res" in
  *"$DIR/lib/libsqlite3.so.0"*) printf "PASS %-26s (%s)\n" bundled-lib-resolution "$res" ;;
  *) printf "FAIL %-26s (%s)\n" bundled-lib-resolution "$res"; FAILS=$((FAILS+1)) ;;
esac
up0=$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 "$B/api/healthz" 2>/dev/null || true)
i=1
: > "$FIX"
while [ "$i" -le 5 ]; do
  printf "{\"detail\":\"synthetic standalone smoke event %d\",\"event\":\"synthetic_action\",\"src_ip\":\"198.51.100.%d\",\"ts\":\"2026-12-14T00:%02d:00Z\",\"user\":\"synthetic-user\"}\n" "$i" "$i" "$i" >> "$FIX"
  i=$((i+1))
done
"$DIR/chronicle" -addr "127.0.0.1:${PORT}" -db "$DB" -actor c13-smoke > "$LOG" 2>&1 &
SRV=$!
trap cleanup EXIT INT TERM
up=000
i=0
while [ "$i" -lt 20 ]; do
  up=$(code "$B/api/healthz")
  [ "$up" = 200 ] && break
  sleep 0.5; i=$((i+1))
done
check healthz 200 "$up"
[ "$up" = 200 ] || { printf "STANDALONE SMOKE FAIL (server never came up); see %s\n" "$LOG"; exit 1; }
check create-case 201 "$(code -X POST "$B/api/cases" -H "Content-Type: application/json" -d "{\"title\":\"C13 standalone smoke case\",\"summary\":\"synthetic\"}")"
check import 201 "$(code -X POST "$B/api/imports" -H "Content-Type: application/json" -d "{\"path\":\"$FIX\"}")"
check import-dedupe 200 "$(code -X POST "$B/api/imports" -H "Content-Type: application/json" -d "{\"path\":\"$FIX\"}")"
check associate 200 "$(code -X POST "$B/api/cases/1/associate" -H "Content-Type: application/json" -d "{\"batch_ids\":[1],\"case_id\":1}")"
check timeline-search 200 "$(code "$B/api/timeline/search?q=synthetic")"
if grep -q "synthetic standalone smoke" "$BODY"; then printf "PASS %-26s (fixture events present)\n" search-content; else printf "FAIL %-26s (fixture events missing)\n" search-content; FAILS=$((FAILS+1)); fi
for fmt in csv html json pdf; do
  check "export-$fmt" 200 "$(code "$B/api/export?format=$fmt&case=1")"
done
check export-bad-format 400 "$(code "$B/api/export?format=xyz")"
kill "$SRV" 2>/dev/null
wait "$SRV" 2>/dev/null
"$DIR/chronicle" -addr "127.0.0.1:${RO_PORT}" -db "$DB" -read-only -actor c13-ro > "$LOG.ro" 2>&1 &
RO=$!
up=000
i=0
while [ "$i" -lt 20 ]; do
  up=$(code "http://127.0.0.1:${RO_PORT}/api/healthz")
  [ "$up" = 200 ] && break
  sleep 0.5; i=$((i+1))
done
check read-only-healthz 200 "$up"
check read-only-post-405 405 "$(code -X POST "http://127.0.0.1:${RO_PORT}/api/cases" -H "Content-Type: application/json" -d "{\"title\":\"nope\",\"summary\":\"nope\"}")"
kill "$RO" 2>/dev/null
wait "$RO" 2>/dev/null

# run.sh launcher boot: proves the packaged launcher wires LD_LIBRARY_PATH to the
# bundled lib and execs the binary (Oracle review finding 8, C13 round 1).
PORT2=$((PORT+1))
"$DIR/run.sh" -addr "127.0.0.1:${PORT2}" -db "$scratch/c13-smoke-runsh-$$.db" -actor c13-smoke >> "$LOG" 2>&1 &
SRV2=$!
up2=000
j=0
while [ "$j" -lt 20 ]; do
  up2=$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 "http://127.0.0.1:${PORT2}/api/healthz" 2>/dev/null || true)
  [ "$up2" = 200 ] && break
  sleep 0.5; j=$((j+1))
done
if [ "$up2" = 200 ]; then printf "PASS %-26s (run.sh boot 200)\n" runsh-boot; else printf "FAIL %-26s (run.sh boot %s)\n" runsh-boot "$up2"; FAILS=$((FAILS+1)); fi
kill "$SRV2" 2>/dev/null
wait "$SRV2" 2>/dev/null || true
if [ "$FAILS" -eq 0 ]; then printf "STANDALONE SMOKE PASS (0 failures)\n"; exit 0; fi
printf "STANDALONE SMOKE FAIL (%d checks failed)\n" "$FAILS"; exit 1
