# Chronicle Training Guide

Offline, evidence-first training for the Chronicle security-event timeline app.
All data is synthetic: fictional names, hosts on *.invalid (RFC 6761) and IPs from
RFC 5737 documentation ranges. Nothing here touches live systems.

Target audience: SOC analysts and developers learning to import, investigate, and
report on security events with Chronicle.

## 1. What Chronicle is

Chronicle is a single-binary, offline evidence-timeline application:

- Go 1.22 backend, SQLite storage (cgo, system libsqlite3), server-rendered
  Go templates (html/template, embedded) + vanilla ES-module JS frontend
  served from the same process.
- Loopback-only HTTP server (default `127.0.0.1:8765`); it refuses non-loopback binds.
- Imports 8 log formats (csv, jsonl, json, xml, syslog, authlog, firewall, web),
  normalises timestamps to UTC RFC3339, extracts entities, dedupes by content hash,
  runs explainable correlations, and exports redacted reports in
  HTML/JSON/CSV/PDF.
- Originals are preserved byte-for-byte (mode 0444) beside the database, under
  `<db-dir>/evidence/`.

## 2. Build and run

On Linux, install Go 1.22 or newer, make, GCC and SQLite development files with FTS5. The build uses system SQLite and requires no Go module downloads.

Build and test:

    make build        # -trimpath -ldflags "-s -w" -> dist/chronicle
    make test         # full suite
    make fmt-check vet

Run on loopback:

    mkdir -p "$HOME/.local/share/chronicle"
    ./dist/chronicle -db "$HOME/.local/share/chronicle/chronicle.db"

Useful flags:

| Flag | Default | Meaning |
|---|---|---|
| `-addr` | 127.0.0.1:8765 | listen address; loopback only, enforced |
| `-db` | chronicle.db | SQLite database path |
| `-read-only` | false | writes return HTTP 405 |
| `-actor` | analyst | audit_log actor recorded on writes |
| `-airlock-manifest` | "" | verify a coreutils-format checksum manifest and exit (off by default) |
| `-airlock-root` | "" | root the manifest paths resolve against |

## 3. Guided exercises (the ten synthetic datasets)

Datasets live under `fixtures/datasets/`; each directory has the data file(s),
`exercises.md` (questions) and `answer-key.json` (answers). Verify dataset
integrity with `python3 scripts/verify_c09.py`.

Suggested order:

1. **01-vpn-login-csv** — import a CSV, list cases, filter the timeline. Teaches
   the basic import -> search loop.
2. **02-auth-events-jsonl** — JSON Lines per-line parsing; note dedupe on re-import
   (first import 201, second 200).
3. **03-endpoint-events-json** — nested JSON document; entity extraction and
   entity pages.
4. **04-siem-export-xml** — XML parsing and escaping awareness.
5. **05-syslog-rfc5424** — PRI decoding; structured timestamps.
6. **06-authlog-classic** — missing-year timestamp handling.
7. **07-firewall-kernel-log** — key=value field extraction.
8. **08-web-access-combined** — quoted-field parsing.
9. **09-tz-offset-mixed** — UTC normalisation: every stored timestamp must be
   UTC RFC3339 regardless of source offset.
10. **10-malformed-boundary** — parser robustness: quarantine and resume.

Each exercise: import via the UI (`/import`) or the API, work the questions in
`exercises.md`, then diff your answers against `answer-key.json`.

## 4. Core API workflow (curl on loopback)

    BASE=http://127.0.0.1:8765
    curl -s $BASE/api/healthz
    # create a case
    curl -s -X POST $BASE/api/cases -d '{"title":"Training: VPN brute force","summary":"synthetic"}'
    # import a dataset (JSON body {"path","case_id"}; format auto-detected)
    curl -s -X POST $BASE/api/imports -H "Content-Type: application/json" \
      -d '{"path":"'"$PWD"'/fixtures/datasets/01-vpn-login-csv/vpn-login.csv","case_id":1}'
    # timeline search (FTS5)
    curl -s "$BASE/api/timeline/search?q=failure&limit=20"
    # recompute correlations (POST), then list stored rows (GET) — every row
    # carries sources + benign alternatives
    curl -s -X POST $BASE/api/cases/1/correlations
    curl -s $BASE/api/cases/1/correlations
    # export a redacted report
    curl -s "$BASE/api/export?format=html&case=1" -o report.html

Redaction is applied **at export only** — the database and the preserved
originals always keep the full evidence. Redactions are logged.

## 5. Reading a report

Exports come in four formats (HTML, JSON, CSV, PDF) and always include the
evidence and limitations sections. Use the HTML report for review, JSON for
machine processing, CSV for spreadsheets, PDF for distribution. Compare a redacted
export against the unredacted timeline view to understand exactly what redaction
removed and why it is logged.

## 6. Deployment options

### Standalone package

    scripts/package_standalone.sh        # builds dist/chronicle-standalone/
    scripts/standalone_smoke.sh          # 16-point loopback smoke

The package contains: the `-trimpath` binary, `lib/libsqlite3.so.0` (cgo
dependency), a `run.sh` launcher that sets `LD_LIBRARY_PATH`,
a README, and SHA256SUMS (verify with `sha256sum -c SHA256SUMS`).

### Docker

On Linux, use host networking so the loopback listener is reachable from the host. This shares the host network namespace. Run only on a trusted workstation. Container imports require a path visible inside the container.

    docker build -t chronicle .
    docker run --rm --network host -v chronicle-data:/data -v "$PWD/fixtures:/fixtures:ro" chronicle

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| "refusing non-loopback host ..." or "refusing to bind all interfaces ..." at startup | `-addr` is not loopback; Chronicle refuses non-loopback binds by design |
| 405 on any write | server started with `-read-only`; restart without the flag |
| `libsqlite3.so.0` not found at runtime | run via `dist/chronicle-standalone/run.sh (template: packaging/run.sh)` (sets LD_LIBRARY_PATH to the bundled lib) or install the system library |
| cgo link errors about `-lsqlite3` | the unversioned symlink is missing: `make sqlite-link` creates `build/sqlitedev/libsqlite3.so` |
| Re-import returns 200 not 201 | content-hash dedupe working as designed |
| Search misses an event | check it is not tombstoned (deleted) — tombstoned events never surface in FTS |

## 8. Further reading

- [Dataset index](../fixtures/datasets/README.md)
- [Sample report](example-report/example-report.pdf)
- [Verification](final-verification.md)
