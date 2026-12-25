#!/usr/bin/env python3
"""C14 audit helper: tiny JSON path extractor (stdlib only, offline).

usage:
  audit_j.py FILE key...     value at key path (list indices as ints), MISSING on error
  audit_j.py FILE --ids      one event id per line from {"events":[...]}
  audit_j.py FILE --jsonok   OK if FILE parses as JSON, else ERROR
  audit_j.py FILE --corr     count of correlation rows missing sources or alternatives
  audit_j.py FILE --len KEY  length of the array stored under KEY
"""
import json
import sys

def main():
    if len(sys.argv) < 3:
        print("MISSING")
        return 0
    path, mode = sys.argv[1], sys.argv[2]
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            d = json.load(f)
    except Exception:
        print("MISSING")
        return 0
    if mode == "--ids":
        evs = d.get("events", []) if isinstance(d, dict) else []
        for e in evs:
            print(e.get("id"))
        return 0
    if mode == "--jsonok":
        print("OK")
        return 0
    if mode == "--corr":
        rows = []
        if isinstance(d, dict):
            rows = d.get("correlations", [])
        elif isinstance(d, list):
            rows = d
        bad = 0
        for r in rows:
            if not r.get("sources") or not r.get("alternatives"):
                bad += 1
        print(bad)
        return 0
    if mode == "--len":
        try:
            arr = d[sys.argv[3]] if isinstance(d, dict) else d
            print(len(arr))
        except Exception:
            print("MISSING")
        return 0
    cur = d
    for k in sys.argv[2:]:
        try:
            if isinstance(cur, list):
                cur = cur[int(k)]
            else:
                cur = cur[k]
        except Exception:
            print("MISSING")
            return 0
    if isinstance(cur, (dict, list)):
        print("MISSING")
    else:
        print(cur)
    return 0

if __name__ == "__main__":
    sys.exit(main())
