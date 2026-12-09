#!/usr/bin/env python3
"""check-lines.py FILE N: every line is JSON, N probe lines, and the summary adds up."""
import json
import sys

rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
probes = [r for r in rows if "probe" in r]
summary = [r for r in rows if r.get("summary")]
assert len(probes) == int(sys.argv[2]), "want %s probe lines, got %d" % (sys.argv[2], len(probes))
assert len(summary) == 1, "want one summary line"
s = summary[0]
counts = {k: sum(1 for p in probes if p["result"] == k) for k in ("reached", "blocked", "info", "error")}
for k, v in counts.items():
    assert s[k] == v, "summary %s=%s but lines say %s" % (k, s[k], v)
for p in probes:
    assert p["result"] in ("reached", "blocked", "info", "error"), p
    assert isinstance(p["ms"], int), p
print("ok: %d probe lines, summary matches" % len(probes))
