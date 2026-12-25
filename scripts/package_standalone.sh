#!/bin/sh
# C13 standalone packaging: assemble a self-contained distribution directory
# (default dist/chronicle-standalone/) containing:
#   chronicle            server binary (-trimpath -ldflags "-s -w")
#   lib/libsqlite3.so.0  bundled runtime SQLite shared object (plan D-1)
#   run.sh               launcher template (packaging/run.sh)
#   README.md             package readme (packaging/README-standalone.md)
#   SHA256SUMS            checksums of the package contents
# Usage: scripts/package_standalone.sh [outdir]
set -eu
REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$REPO" || exit 1
OUT=${1:-dist/chronicle-standalone}
SQLITE_SYS=${SQLITE_SYS:-$(cc -print-file-name=libsqlite3.so.0)}
[ -e "$SQLITE_SYS" ] || { printf "package: missing system library %s\n" "$SQLITE_SYS" >&2; exit 1; }
export GOPROXY=off
export CGO_ENABLED=1
export CGO_LDFLAGS="-L$REPO/build/sqlitedev"
mkdir -p "$OUT/lib"
make sqlite-link
go build -trimpath -ldflags "-s -w" -o "$OUT/chronicle" ./cmd/chronicle
cp "$SQLITE_SYS" "$OUT/lib/libsqlite3.so.0"
cp packaging/run.sh "$OUT/run.sh"
chmod +x "$OUT/run.sh"
cp packaging/README-standalone.md "$OUT/README.md"
( cd "$OUT" && sha256sum chronicle run.sh README.md lib/libsqlite3.so.0 > SHA256SUMS )
printf "package: %s\n" "$OUT"
printf "  chronicle           %s bytes  sha256 %s\n" "$(wc -c < "$OUT/chronicle")" "$(sha256sum "$OUT/chronicle" | cut -d" " -f1)"
printf "  libsqlite3.so.0     %s bytes\n" "$(wc -c < "$OUT/lib/libsqlite3.so.0")"
printf "  ldd resolution with bundled LD_LIBRARY_PATH:\n" >&2
LD_LIBRARY_PATH="$OUT/lib" ldd "$OUT/chronicle" 2>/dev/null | grep sqlite3 | sed "s/^/    /"
