# Chronicle standalone package (C13)

Chronicle is an offline evidence timeline application: it ingests synthetic
log/event files into a local SQLite database and exposes a loopback-only HTTP
API plus a single-page web UI. All data used by the training datasets is
fictional; the server never listens on a non-loopback address by design.

## Contents

| File | Purpose |
| --- | --- |
| chronicle | the server binary (go1.22.2, -trimpath, -ldflags "-s -w") |
| lib/libsqlite3.so.0 | the runtime SQLite shared library the binary links against (plan D-1) |
| run.sh | launcher: sets LD_LIBRARY_PATH to the bundled lib dir, then execs the binary |
| SHA256SUMS | sha256 checksums of the package contents |

## Runtime dependency

The binary is dynamically linked against libsqlite3.so.0 (the cgo driver in
internal/sqlite uses the system SQLite). Two ways to satisfy it:

1. Use ./run.sh - it sets LD_LIBRARY_PATH to the bundled ./lib directory,
   so the package is self-contained even on a host without the system library.
2. Or install the system package (Debian/Ubuntu: libsqlite3-0) and run
   ./chronicle directly.

To verify which copy the binary resolves: LD_LIBRARY_PATH=./lib ldd ./chronicle | grep sqlite

## Usage

    ./run.sh -addr 127.0.0.1:8765 -db /path/to/chronicle.db -actor analyst

The server refuses to bind any address that is not loopback (127.0.0.0/8,
::1). Flags: -addr (default 127.0.0.1:8765), -db (default chronicle.db),
-actor (default analyst), -read-only, -airlock-manifest, -airlock-root.
See docs/training-guide.md for the full tour (cases, imports, timeline,
findings, charts, notes, export).

## Verify the package

    sha256sum -c SHA256SUMS
    ../scripts/standalone_smoke.sh . 38411
