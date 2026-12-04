#!/usr/bin/env python3
"""Merge several `parole pq scan --json` passes into one result per host.
Post-quantum in every answering pass -> post_quantum; classical in every pass -> classical; otherwise
partial (some servers behind the name do, some don't). Errors only count when every pass failed."""
import json, sys
by = {}
for path in sys.argv[1:]:
    for r in json.load(open(path)):
        by.setdefault(r["host"], []).append(r)
out = []
for host, rs in by.items():
    ok = [r for r in rs if not r.get("error")]
    if not ok:
        out.append(rs[-1]); continue
    pqs = {bool(r["post_quantum"]) for r in ok}
    base = dict(ok[-1])
    base["samples"] = [r.get("group") for r in ok]
    base["partial"] = len(pqs) > 1
    base["post_quantum"] = pqs == {True}
    out.append(base)
print(json.dumps(out))
