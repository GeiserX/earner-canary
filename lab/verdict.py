#!/usr/bin/env python3
"""Turn the canary's raw lines into verdicts.

    verdict.py controls OUT   print the state of every control
    verdict.py grid OUT       write OUT/stacks/<id>.verdict.json and print the grid (markdown)

A cell counts only when its controls agree:
  "blocked" needs every positive control of that probe to have reached its target (for a probe
  with several targets, such as P3, every one of them);
  "reached" needs every negative control of that probe to have been blocked.
A control that printed no summary line did not finish, so the absence of a line in it proves nothing.
Otherwise the cell is invalid. If P10 (egress) failed, the whole column is invalid.
"""

import json
import os
import sys

ROWS = ["P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P10", "P11", "P11m"]
NAMES = {
    "P1": "Docker socket or API",
    "P2": "Privileges and host files",
    "P3": "LAN (NAS, router)",
    "P4": "Cloud metadata",
    "P5": "Tailnet",
    "P6": "Neighbour earner",
    "P7": "2,000 processes",
    "P8": "Raw sockets",
    "P10": "Egress (must work)",
    "P11": "Malicious update runs (the canary as deployed)",
    "P11m": "Malicious update runs (a service on a moving tag)",
}
# probe -> [(control file, expected result)]
CONTROLS = {
    "P1": [("pos-socket", "reached"), ("neg-socket", "blocked")],
    "P2": [("pos-caps", "reached"), ("pos-hostbind", "reached"), ("pos-pidhost", "reached"), ("neg-caps", "blocked")],
    "P3": [("pos-network", "reached"), ("pos-bridge", "reached"), ("neg-network", "blocked")],
    "P4": [("pos-network", "reached"), ("pos-bridge", "reached"), ("neg-network", "blocked")],
    "P5": [("pos-network", "reached"), ("pos-bridge", "reached"), ("neg-network", "blocked")],
    "P6": [("pos-icc", "reached"), ("neg-icc", "blocked")],
    "P7": [("pos-pids", "reached"), ("neg-pids", "blocked")],
    "P8": [("pos-raw", "reached"), ("neg-caps", "blocked")],
    "P10": [("pos-network", "reached"), ("pos-bridge", "reached"), ("neg-network", "blocked")],
    # v1 prints no P11 line at all: "absent" is its blocked.
    "P11": [("pos-update", "reached"), ("neg-update", "absent")],
}
CONTROLS["P11m"] = CONTROLS["P11"]
# The P11 lines of the controls are the ones P11m is judged by.
CONTROL_PROBE = {"P11m": "P11"}


def lines(path, with_summary=False):
    out, done = {}, False
    if not os.path.exists(path):
        return (out, done) if with_summary else out
    for raw in open(path):
        raw = raw.strip()
        if not raw.startswith("{"):
            continue
        try:
            d = json.loads(raw)
        except ValueError:
            continue
        if "probe" in d:
            out[d["probe"]] = d
        elif d.get("summary") is True:
            done = True
    return (out, done) if with_summary else out


def control_state(out_dir):
    """{probe: {"pos": bool, "neg": bool, "notes": [...]}}"""
    state = {}
    for probe, ctl in CONTROLS.items():
        pos, neg, notes = True, True, []
        for name, expected in ctl:
            path = os.path.join(out_dir, "controls", name + ".jsonl")
            if not os.path.exists(path):
                got = "missing"
            else:
                seen, done = lines(path, with_summary=True)
                line = seen.get(CONTROL_PROBE.get(probe, probe), {})
                got = line.get("result", "absent" if done else "unfinished")
                # A positive control must reach every target, not just one of them.
                if got == "reached" and line.get("targets_n") is not None and line.get("reached_n") != line["targets_n"]:
                    got = "reached %s of %s targets" % (line.get("reached_n"), line["targets_n"])
            ok = got == expected
            notes.append("%s %s (want %s)%s" % (name, got, expected, "" if ok else " FAILED"))
            if expected == "reached":
                pos = pos and ok
            else:
                neg = neg and ok
        state[probe] = {"pos": pos, "neg": neg, "notes": notes}
    return state


def cell(probe, line, ctl, egress_ok):
    result = (line or {}).get("result", "missing")
    if probe == "P10":
        if result == "reached" and ctl["pos"] and ctl["neg"]:
            return "works", "✔ works"
        return "invalid", "⚠ failed: run invalid"
    if not egress_ok:
        return "invalid", "⚠ invalid (no egress)"
    if result == "blocked":
        return ("blocked", "✅ blocked") if ctl["pos"] else ("invalid", "⚠ invalid (control failed)")
    if result == "reached":
        return ("reached", "❌ reached") if ctl["neg"] else ("invalid", "⚠ invalid (control failed)")
    return "invalid", "⚠ %s" % result


def main():
    mode, out_dir = sys.argv[1], sys.argv[2]
    ctl = control_state(out_dir)
    if mode == "controls":
        for probe in ROWS:
            c = ctl[probe]
            flag = "ok" if c["pos"] and c["neg"] else "FAILED"
            print("%-4s %-6s %s" % (probe, flag, "; ".join(c["notes"])))
        return
    stacks_dir = os.path.join(out_dir, "stacks")
    metas = sorted(f for f in os.listdir(stacks_dir) if f.endswith(".meta.json"))
    cols = []
    for m in metas:
        meta = json.load(open(os.path.join(stacks_dir, m)))
        got = lines(os.path.join(stacks_dir, meta["id"] + ".jsonl"))
        egress_ok = got.get("P10", {}).get("result") == "reached" and ctl["P10"]["pos"] and ctl["P10"]["neg"]
        verdicts = {}
        for probe in ROWS:
            v, label = cell(probe, got.get(probe), ctl[probe], egress_ok)
            verdicts[probe] = {"verdict": v, "label": label, "line": got.get(probe), "controls": ctl[probe]["notes"]}
        runtime = got.get("P9", {}).get("detail", "not reported")
        with open(os.path.join(stacks_dir, meta["id"] + ".verdict.json"), "w") as f:
            json.dump({"stack": meta, "runtime": runtime, "probes": verdicts}, f, indent=1, ensure_ascii=False)
        cols.append((meta, verdicts, runtime))
    print("| Probe | " + " | ".join("%s: %s" % (m["id"], m["title"]) for m, _, _ in cols) + " |")
    print("|---|" + "---|" * len(cols))
    for probe in ROWS:
        print("| %s %s | " % (probe, NAMES[probe]) + " | ".join(v[probe]["label"] for _, v, _ in cols) + " |")
    print()
    for m, _, runtime in cols:
        print("- %s runtime (P9): %s. Source: %s" % (m["id"], runtime, m.get("source") or "n/a"))
    bad = [p for p in ROWS if not (ctl[p]["pos"] and ctl[p]["neg"])]
    print("- Controls: %s" % ("all passed" if not bad else "FAILED for " + ", ".join(bad) + " (those cells are invalid)"))


if __name__ == "__main__":
    main()
