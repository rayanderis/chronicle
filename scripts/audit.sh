#!/bin/sh
# C14 end-to-end audit (docs/plan.md section 13):
#   import 8 formats -> verify originals preserved byte-for-byte -> query/search
#   -> export all four report formats -> exercise redaction.
# Offline, loopback-only, synthetic data only. No network egress.
# Usage: scripts/audit.sh [port]   (default 38477)
# Exit 0 = every check PASS; 1 = at least one FAIL. Run output is archived
# under docs/evidence/C14/audit-run-<UTC stamp>.txt. Scratch lives under
# /tmp/c14-audit-<UTC stamp>/ (uniquely named, kept for inspection).
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO" || exit 1
PORT="${1:-38477}"
B="http://127.0.0.1:${PORT}"
RB="http://127.0.0.1:$((PORT + 100))"
RUN="$(date -u +%Y%m%dT%H%M%SZ)"
TMP=$(mktemp -d /tmp/chronicle-audit.XXXXXXXX) || exit 1
EVID_DIR="${EVID_DIR:-docs/evidence/C14}"
EVID_FILE="${EVID_DIR}/audit-run-${RUN}.txt"
BIN="${TMP}/chronicle"
DB="${TMP}/audit.db"
FAILS=0
CHECKS=0
SRV_PID=""
SRV_PID2=""

mkdir -p "$TMP" "$EVID_DIR" || exit 1
LOG="${TMP}/console.txt"
: > "$LOG"
# Harness assumes GNU coreutils (stat -c, fractional sleep).

export GOPROXY=off
export CGO_ENABLED=1
export CGO_LDFLAGS="-L$PWD/build/sqlitedev"

say() { printf "%s\n" "$*" | tee -a "$LOG"; }
# tonum: coerce empty/non-numeric helper output (e.g. MISSING) to 0 so shell
# arithmetic never dies on it (Oracle R-C14-04 hardening).
tonum() { case "$1" in ""|*[!0-9]*) printf "0\n" ;; *) printf "%s\n" "$1" ;; esac; }
note() { say "INFO  $*"; }
check() { # check <name> <expected> <actual>
  CHECKS=$((CHECKS + 1))
  if [ "$2" = "$3" ]; then
    say "PASS  $1 [got=$3]"
  else
    say "FAIL  $1 [expected=$2 got=$3]"
    FAILS=$((FAILS + 1))
  fi
}
checkge() { # checkge <name> <min> <actual>
  CHECKS=$((CHECKS + 1))
  if [ "$3" -ge "$2" ] 2>/dev/null; then
    say "PASS  $1 [got=$3]"
  else
    say "FAIL  $1 [expected>=$2 got=$3]"
    FAILS=$((FAILS + 1))
  fi
}
jget() { python3 scripts/audit_j.py "$@" 2>/dev/null || printf "MISSING\n"; }
code() { : > "${TMP}/body.json"; curl -s -o "${TMP}/body.json" -w "%{http_code}" --max-time 15 "$@" || true; }
wait_health() { # wait_health <base-url>
  i=0
  while [ $i -lt 60 ]; do
    C=$(code "$1/api/healthz")
    [ "$C" = "200" ] && return 0
    i=$((i + 1))
    sleep 0.5
  done
  return 1
}
finish() {
  say "=== SUMMARY checks=$CHECKS fails=$FAILS ==="
  if [ "$FAILS" -eq 0 ]; then
    say "AUDIT PASS"
    RC=0
  else
    say "AUDIT FAIL"
    RC=1
  fi
  say "evidence: $EVID_FILE"
  say "scratch:  $TMP"
  cp "$LOG" "$EVID_FILE"
  exit "$RC"
}
cleanup() {
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null
  [ -n "$SRV_PID2" ] && kill "$SRV_PID2" 2>/dev/null
  wait 2>/dev/null
}
trap cleanup EXIT INT TERM

say "=== C14 end-to-end audit run=$RUN port=$PORT ==="
say "--- Phase A: toolchain, build, boot ---"

GV=$(go env GOVERSION)
if printf '%s\n' "$GV" | grep -Eq '^go(1\.(2[2-9]|[3-9][0-9]|[0-9]{3,})|[2-9]\.)([^0-9]|$)'; then
  check "go-toolchain" "supported" "supported"
else
  check "go-toolchain" "supported" "$GV"
fi

if go build -o "$BIN" ./cmd/chronicle > "${TMP}/build.txt" 2>&1; then
  check "build" "0" "0"
else
  check "build" "0" "1"
  say "BUILD OUTPUT:"
  cat "${TMP}/build.txt" >> "$LOG"
  finish
fi
check "binary-exists" "yes" "$([ -x "$BIN" ] && echo yes || echo no)"

# stale-server preflight: refuse to audit against a leftover listener
if curl -s -o /dev/null --max-time 2 "$B/api/healthz" 2>/dev/null; then
  say "FAIL  stale-server-on-port [$B already answers]"
  FAILS=$((FAILS + 1))
  finish
fi

"$BIN" -addr "127.0.0.1:${PORT}" -db "$DB" -actor c14-audit > "${TMP}/server.log" 2>&1 &
SRV_PID=$!
if wait_health "$B"; then
  check "server-boot-healthz" "200" "200"
else
  check "server-boot-healthz" "200" "timeout"
  cat "${TMP}/server.log" >> "$LOG"
  finish
fi

# loopback bind guard: a non-loopback bind must be refused before listening
if "$BIN" -addr "0.0.0.0:$((PORT + 1))" -db "${TMP}/lb.db" -actor x > "${TMP}/loopback.txt" 2>&1; then
  check "loopback-bind-refused" "refused" "accepted"
else
  check "loopback-bind-refused" "refused" "refused"
fi

say "--- Phase B: import 8 formats, originals preservation, idempotence ---"

C=$(code -X POST -H "Content-Type: application/json" -d "{\"title\": \"C14 audit case\", \"summary\": \"end-to-end offline audit\"}" "$B/api/cases")
check "create-case-201" "201" "$C"
CASE_ID=$(jget "${TMP}/body.json" case id)
[ "$CASE_ID" = "MISSING" ] && CASE_ID=$(jget "${TMP}/body.json" id)
note "case_id=$CASE_ID"

# synthetic credential probe fixture (fictional data only)
CRED="${TMP}/c14-cred-audit.jsonl"
printf "%s\n" "{\"ts\": \"2026-12-14T02:00:00Z\", \"src_ip\": \"198.51.100.250\", \"user\": \"Testpersona Audit\", \"event\": \"synthetic_credential_probe\", \"detail\": \"login password=Sup3rSyntheticSecretValue99 token=QzWmPlsHvKdRbXtN74zZ action=probe zzc14audit7q9x2\"}" > "$CRED"
CSHACRED=$(sha256sum "$CRED" | cut -d " " -f 1)

: > "${TMP}/pairs.txt"
: > "${TMP}/batches.txt"
imp() { # imp <label> <path> <want-format>
  C=$(code -X POST -H "Content-Type: application/json" -d "{\"path\": \"$2\"}" "$B/api/imports")
  check "import-$1-status" "201" "$C"
  F=$(jget "${TMP}/body.json" format)
  check "import-$1-format" "$3" "$F"
  S=$(jget "${TMP}/body.json" source_sha256)
  R=$(sha256sum "$2" | cut -d " " -f 1)
  check "import-$1-source-sha256" "$R" "$S"
  N=$(jget "${TMP}/body.json" events_loaded)
  checkge "import-$1-events" 1 "$N"
  BID=$(jget "${TMP}/body.json" batch_id)
  printf "%s\n" "$BID" >> "${TMP}/batches.txt"
  printf "%s %s\n" "$S" "$2" >> "${TMP}/pairs.txt"
  note "dataset $1: batch=$BID format=$F events=$N quarantined=$(jget "${TMP}/body.json" quarantined) dupes=$(jget "${TMP}/body.json" duplicates_skipped) status=$(jget "${TMP}/body.json" batch_status)"
}
imp 01-csv      fixtures/datasets/01-vpn-login-csv/vpn-login.csv            csv
imp 02-jsonl    fixtures/datasets/02-auth-events-jsonl/auth-events.jsonl    jsonl
imp 03-json     fixtures/datasets/03-endpoint-events-json/endpoint-events.json json
imp 04-xml      fixtures/datasets/04-siem-export-xml/siem-export.xml        xml
imp 05-syslog   fixtures/datasets/05-syslog-rfc5424/syslog.log             syslog
imp 06-authlog  fixtures/datasets/06-authlog-classic/auth.log               authlog
imp 07-firewall fixtures/datasets/07-firewall-kernel-log/firewall-kernel.log firewall
imp 08-web      fixtures/datasets/08-web-access-combined/web-access.log     web
imp CRED-cred   "$CRED"                                                      jsonl
TOMB="${TMP}/c14-tomb-probe.jsonl"
printf '%s\n' '{"ts": "2026-12-14T03:00:00Z", "src_ip": "198.51.100.251", "user": "Tombstone Probe", "event": "tomb_probe", "detail": "unique token zzc14tombstone7q for deletion check"}' > "$TOMB"
imp TOMB-probe "$TOMB" jsonl

# originals preservation: evidence dir is filepath.Dir(db)/evidence, layout
# evidence/<source-sha256>/original.<ext>, mode 0444 (plan D-6 / C11 convention)
EV="${TMP}/evidence"
while read -r SHA SRC; do
  [ -n "$SHA" ] || continue
  D="$EV/$SHA"
  if [ -d "$D" ]; then
    F=$(find "$D" -type f | head -1)
    if [ -n "$F" ]; then
      if cmp -s "$F" "$SRC"; then
        check "original-byte-identical[$(printf "%.12s" "$SHA")]" "identical" "identical"
      else
        check "original-byte-identical[$(printf "%.12s" "$SHA")]" "identical" "DIFFERS"
      fi
      M=$(stat -c "%a" "$F" 2>/dev/null)
      check "original-mode-readonly[$(printf "%.12s" "$SHA")]" "444" "$M"
    else
      check "original-evidence-file[$(printf "%.12s" "$SHA")]" "present" "no-file"
    fi
  else
    check "original-evidence-dir[$(printf "%.12s" "$SHA")]" "present" "missing"
  fi
done < "${TMP}/pairs.txt"

# idempotence: re-importing an identical source must dedupe to 200, not duplicate rows
C=$(code -X POST -H "Content-Type: application/json" -d "{\"path\": \"$PWD/fixtures/datasets/01-vpn-login-csv/vpn-login.csv\"}" "$B/api/imports")
check "reimport-01-dedupe-status" "200" "$C"
note "reimport-01: reused=$(jget "${TMP}/body.json" reused) events=$(jget "${TMP}/body.json" events_loaded) dupes=$(jget "${TMP}/body.json" duplicates_skipped)"

# edge probes (beyond the 8 formats): BOM+CRLF malformed CSV, mixed-tz JSONL
C=$(code -X POST -H "Content-Type: application/json" -d "{\"path\": \"$PWD/fixtures/datasets/10-malformed-boundary/malformed-boundary.csv\"}" "$B/api/imports")
check "probe-10-malformed-status" "201" "$C"
note "probe-10: events=$(jget "${TMP}/body.json" events_loaded) quarantined=$(jget "${TMP}/body.json" quarantined) status=$(jget "${TMP}/body.json" batch_status)"
N10=$(tonum "$(jget "${TMP}/body.json" events_loaded)")
Q10=$(tonum "$(jget "${TMP}/body.json" quarantined)")
checkge "probe-10-events-loaded" 1 "$N10"
checkge "probe-10-quarantined" 1 "$Q10"
C=$(code -X POST -H "Content-Type: application/json" -d "{\"path\": \"$PWD/fixtures/datasets/09-tz-offset-mixed/tz-offset-mixed.jsonl\"}" "$B/api/imports")
check "probe-09-tz-status" "201" "$C"
note "probe-09: events=$(jget "${TMP}/body.json" events_loaded) quarantined=$(jget "${TMP}/body.json" quarantined)"
N09=$(tonum "$(jget "${TMP}/body.json" events_loaded)")
checkge "probe-09-events-loaded" 1 "$N09"

# associate every imported batch with the audit case
BIDS=$(paste -sd "," "${TMP}/batches.txt")
C=$(code -X POST -H "Content-Type: application/json" -d "{\"batch_ids\": [$BIDS], \"case_id\": $CASE_ID}" "$B/api/cases/$CASE_ID/associate")
check "associate-batches-200" "200" "$C"

say "--- Phase C: query, search, pagination, groups, entities, bookmarks, correlations, tombstone ---"

# full case-scope search
C=$(code "$B/api/timeline/search?case_id=$CASE_ID&limit=1000")
check "search-case-200" "200" "$C"
TOTAL=$(jget "${TMP}/body.json" count)
checkge "search-case-count" 10 "$TOTAL"
note "search case total=$TOTAL"
EVID=$(jget "${TMP}/body.json" events 0 id)

# keyword search (FTS): fixture auth data contains failed logins
C=$(code "$B/api/timeline/search?case_id=$CASE_ID&q=failed&limit=1000")
check "search-keyword-200" "200" "$C"
KF=$(jget "${TMP}/body.json" count)
checkge "search-keyword-failed" 1 "$KF"
note "keyword q=failed count=$KF"

# range filter covering all fixture timestamps (2026-12-14 UTC +- offsets)
C=$(code "$B/api/timeline/search?case_id=$CASE_ID&from=2026-12-14T00:00:00Z&to=2026-12-14T23:59:59Z&limit=1000")
check "search-range-200" "200" "$C"
RC=$(jget "${TMP}/body.json" count)
check "search-range-covers-all" "$TOTAL" "$RC"

# pagination: walk every page, assert unique ids == total and page count == ceil(total/3)
: > "${TMP}/paginated-ids.txt"
CURSOR=""
PAGES=0
while [ $PAGES -lt 500 ]; do
  if [ -z "$CURSOR" ]; then
    C=$(code "$B/api/timeline/search?case_id=$CASE_ID&limit=3")
  else
    C=$(code "$B/api/timeline/search?case_id=$CASE_ID&limit=3&cursor=$CURSOR")
  fi
  [ "$C" = "200" ] || break
  python3 scripts/audit_j.py "${TMP}/body.json" --ids >> "${TMP}/paginated-ids.txt"
  PAGES=$((PAGES + 1))
  CURSOR=$(jget "${TMP}/body.json" next_cursor)
  [ "$CURSOR" = "MISSING" ] && break
  [ -z "$CURSOR" ] && break
done
UNIQ=$(sort -u "${TMP}/paginated-ids.txt" | wc -l)
check "pagination-unique-ids" "$TOTAL" "$UNIQ"
check "pagination-pages" "$(( (TOTAL + 2) / 3 ))" "$PAGES"
note "pagination: pages=$PAGES unique=$UNIQ total=$TOTAL"

# groups + entities
C=$(code "$B/api/timeline/groups?case_id=$CASE_ID&by=day")
check "groups-day-200" "200" "$C"
GC=$(jget "${TMP}/body.json" count)
checkge "groups-day-count" 1 "$GC"
C=$(code "$B/api/entities?limit=1000")
check "entities-200" "200" "$C"
EC=$(jget "${TMP}/body.json" count)
checkge "entities-count" 1 "$EC"
note "groups=$GC entities=$EC"

# bookmarks: create, list, soft-delete, delete-twice 404
C=$(code -X POST -H "Content-Type: application/json" -d "{\"event_id\": $EVID, \"label\": \"c14-audit\"}" "$B/api/bookmarks")
check "bookmark-create-201" "201" "$C"
BID=$(jget "${TMP}/body.json" bookmark id)
C=$(code "$B/api/bookmarks")
check "bookmark-list-200" "200" "$C"
C=$(code -X DELETE "$B/api/bookmarks/$BID")
check "bookmark-delete-204" "204" "$C"
C=$(code -X DELETE "$B/api/bookmarks/$BID")
check "bookmark-delete-twice-404" "404" "$C"

# correlations: recompute then list; every row must carry sources AND alternatives
C=$(code -X POST "$B/api/cases/$CASE_ID/correlations")
check "correlations-recompute-200" "200" "$C"
C=$(code "$B/api/cases/$CASE_ID/correlations")
check "correlations-list-200" "200" "$C"
NCORR=$(python3 scripts/audit_j.py "${TMP}/body.json" --len correlations)
checkge "correlations-count" 1 "$NCORR"
BADC=$(python3 scripts/audit_j.py "${TMP}/body.json" --corr)
check "correlations-evidence-complete" "0" "$BADC"
note "correlations=$NCORR bad=$BADC"

# tombstone: search for the unique synthetic token, delete the event, re-search
C=$(code "$B/api/timeline/search?q=zzc14tombstone7q")
check "tombstone-pre-search-200" "200" "$C"
PRE=$(jget "${TMP}/body.json" count)
checkge "tombstone-pre-count" 1 "$PRE"
TID=$(jget "${TMP}/body.json" events 0 id)
C=$(code -X DELETE "$B/api/events/$TID")
check "tombstone-delete-204" "204" "$C"
C=$(code "$B/api/timeline/search?q=zzc14tombstone7q")
check "tombstone-post-search-200" "200" "$C"
POSTC=$(jget "${TMP}/body.json" count)
check "tombstone-post-count-zero" "0" "$POSTC"
CSHA=$(sha256sum "$TOMB" | cut -d " " -f 1)
CF=$(find "$EV/$CSHA" -type f 2>/dev/null | head -1)
check "tombstone-original-preserved" "present" "$([ -n "$CF" ] && echo present || echo gone)"

say "--- Phase D: export formats, redaction, provenance ---"

# JSON export parses; redaction masks fire; raw secret absent from export
C=$(code "$B/api/export?format=json&case=$CASE_ID")
check "export-json-200" "200" "$C"
check "export-json-parses" "OK" "$(python3 scripts/audit_j.py "${TMP}/body.json" --jsonok)"
NCRED=$(grep -c "REDACTED:credential" "${TMP}/body.json" || true)
checkge "redaction-credential-fired" 1 "$NCRED"
NENT=$(grep -c "REDACTED:entropy" "${TMP}/body.json" || true)
checkge "redaction-entropy-fired" 1 "$NENT"
NRAW=$(grep -c "Sup3rSyntheticSecretValue99" "${TMP}/body.json" || true)
check "redaction-secret-absent-from-export" "0" "$NRAW"
NPROV=$(grep -c "$CSHACRED" "${TMP}/body.json" || true)
checkge "export-json-provenance-sha-present" 1 "$NPROV"
note "export-json: bytes=$(wc -c < "${TMP}/body.json") provenance-sha-hits=$NPROV entropy-lines=$NENT"

# CSV export: header row + at least one data row
C=$(code "$B/api/export?format=csv&case=$CASE_ID")
check "export-csv-200" "200" "$C"
head -1 "${TMP}/body.json" > "${TMP}/csv-header.txt"
checkge "export-csv-header-fields" 3 "$(awk -F, "{print NF}" "${TMP}/csv-header.txt")"
LINES=$(awk "END {print NR}" "${TMP}/body.json")
checkge "export-csv-rows" 2 "$LINES"

# HTML export: document + redaction markers visible
C=$(code "$B/api/export?format=html&case=$CASE_ID")
check "export-html-200" "200" "$C"
check "export-html-is-document" "yes" "$(grep -qi "<html" "${TMP}/body.json" && echo yes || echo no)"
NHTMLRED=$(grep -c "REDACTED" "${TMP}/body.json" || true)
checkge "export-html-redaction-visible" 1 "$NHTMLRED"

# PDF export: %PDF header + %%EOF trailer (C08 generator convention)
C=$(code "$B/api/export?format=pdf&case=$CASE_ID")
check "export-pdf-200" "200" "$C"
check "export-pdf-header" "%PDF" "$(head -c 4 "${TMP}/body.json")"
checkge "export-pdf-eof-trailer" 1 "$(grep -c "%%EOF" "${TMP}/body.json" || true)"

# invalid format rejected
C=$(code "$B/api/export?format=bogus&case=$CASE_ID")
check "export-bogus-format-400" "400" "$C"

# strict mode inverts allow-listed entities only; allowlist preserves named PII
C=$(code -X POST -H "Content-Type: application/json" -d "{\"redact_strict\": \"on\"}" "$B/api/settings")
check "settings-strict-on-200" "200" "$C"
C=$(code "$B/api/export?format=json&case=$CASE_ID")
check "export-json-strict-200" "200" "$C"
STRICTENT=$(grep -c "REDACTED:entity" "${TMP}/body.json" || true)
checkge "redaction-strict-entity-mask" 1 "$STRICTENT"
# F-C14-01 (C15 fix): redact_allowlist now has a validated write path
# (normalizeRedactAllowlist, internal/web/c15_fix.go; POST /api/settings and
# POST /settings). Probe asserts the value persists through the JSON API.
C=$(code -X POST -H "Content-Type: application/json" -d "{\"redact_allowlist\": \"Testpersona Audit\"}" "$B/api/settings")
check "settings-allowlist-post-accepted-200" "200" "$C"
C=$(code "$B/api/settings")
check "settings-get-200" "200" "$C"
check "finding-fc14-01-allowlist-persisted" "1" "$(grep -c '"redact_allowlist":"Testpersona Audit"' "${TMP}/body.json" || true)"
# restore defaults: strict off
C=$(code -X POST -H "Content-Type: application/json" -d "{\"redact_strict\": \"off\"}" "$B/api/settings")
check "settings-strict-off-200" "200" "$C"

# redaction is export-time only: the stored original still holds the raw secret
ORIG=$(find "$EV/$CSHACRED" -type f 2>/dev/null | head -1)
check "original-still-holds-raw-secret" "yes" "$([ -n "$ORIG" ] && grep -q "Sup3rSyntheticSecretValue99" "$ORIG" && echo yes || echo no)"

say "--- Phase E: read-only mode, audit log, headers, bad input ---"

"$BIN" -addr "127.0.0.1:$((PORT + 100))" -db "$DB" -read-only -actor ro > "${TMP}/server-ro.log" 2>&1 &
SRV_PID2=$!
if wait_health "$RB"; then
  check "readonly-server-boot" "200" "200"
else
  check "readonly-server-boot" "200" "timeout"
fi
C=$(code -X POST -H "Content-Type: application/json" -d "{\"title\": \"should-fail\"}" "$RB/api/cases")
check "readonly-post-405" "405" "$C"
AH=$(curl -s -o /dev/null -D - -X POST -H "Content-Type: application/json" -d "{}" "$RB/api/cases" | grep -i "^allow:" | tr -d "\r")
check "readonly-405-allow-header" "Allow: GET, HEAD" "$AH"
C=$(code "$RB/api/timeline/search?case_id=$CASE_ID&limit=1")
check "readonly-search-200" "200" "$C"

# audit log grows on writes to the writable server
C=$(code "$B/api/audit?limit=10000")
A1=$(tonum "$(python3 scripts/audit_j.py "${TMP}/body.json" --len entries)")
C=$(code -X POST -H "Content-Type: application/json" -d "{\"event_id\": $EVID, \"label\": \"c14-audit-growth\"}" "$B/api/bookmarks")
C=$(code "$B/api/audit?limit=10000")
A2=$(tonum "$(python3 scripts/audit_j.py "${TMP}/body.json" --len entries)")
checkge "audit-log-grows-on-write" "$((A1 + 1))" "$A2"
note "audit entries before=$A1 after=$A2"

# security headers on API responses
H=$(curl -s -o /dev/null -D - "$B/api/healthz")
NT=$(printf "%s" "$H" | grep -i "x-content-type-options" | tr -d "\r")
check "header-nosniff" "X-Content-Type-Options: nosniff" "$NT"
CS=$(printf "%s" "$H" | grep -i "content-security-policy" | tr -d "\r")
check "header-csp-present" "present" "$([ -n "$CS" ] && echo present || echo missing)"

# bad input handling
C=$(code -X POST -H "Content-Type: application/json" -d "{}" "$B/api/imports")
check "bad-input-import-no-path-400" "400" "$C"
C=$(code -X POST -H "Content-Type: application/json" -d "{\"path\": \"/nonexistent-c14-file\"}" "$B/api/imports")
check "bad-input-import-missing-file-404" "404" "$C"
C=$(code "$B/api/timeline/search?limit=-5")
check "bad-input-search-limit-400" "400" "$C"

say "--- Phase F: wrap-up ---"
finish
