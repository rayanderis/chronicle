#!/bin/sh
# Chronicle standalone launcher (C13). Points LD_LIBRARY_PATH at the bundled
# lib/ directory so the binary runs even where the system libsqlite3 is
# absent, then execs the server. All arguments pass through unchanged.
# Example: ./run.sh -addr 127.0.0.1:8765 -db /data/chronicle.db
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LD_LIBRARY_PATH="$DIR/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export LD_LIBRARY_PATH
exec "$DIR/chronicle" "$@"
