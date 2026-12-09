#!/usr/bin/env python3
"""Prove that lab/verdict.py turns a cell invalid when its control fails, and that a
failed egress (P10) invalidates the whole column. Runs without Docker."""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VERDICT = os.path.join(ROOT, "lab", "verdict.py")
GOOD = {
    "pos-socket": {"P1": "reached"}, "neg-socket": {"P1": "blocked"},
    "pos-caps": {"P2": "reached"}, "pos-hostbind": {"P2": "reached"}, "pos-pidhost": {"P2": "reached"},
    "neg-caps": {"P2": "blocked", "P8": "blocked"},
    "pos-network": {"P3": "reached", "P4": "reached", "P5": "reached", "P10": "reached"},
    "pos-bridge": {"P3": "reached", "P4": "reached", "P5": "reached", "P10": "reached"},
    "neg-network": {"P3": "blocked", "P4": "blocked", "P5": "blocked", "P10": "blocked"},
    "pos-icc": {"P6": "reached"}, "neg-icc": {"P6": "blocked"},
    "pos-pids": {"P7": "reached"}, "neg-pids": {"P7": "blocked"},
    "pos-raw": {"P8": "reached"}, "pos-update": {"P11": "reached"}, "neg-update": {"P9": "info"},
}


def write(path, results):
    with open(path, "w") as f:
        if results is None:  # a control that crashed before printing anything
            return
        for probe, res in results.items():
            line = {"v": 1, "probe": probe, "result": res}
            if isinstance(res, tuple):  # (result, reached_n, targets_n)
                line = {"v": 1, "probe": probe, "result": res[0], "reached_n": res[1], "targets_n": res[2]}
            f.write(json.dumps(line) + "\n")
        f.write(json.dumps({"v": 1, "summary": True}) + "\n")


def grid(controls, stack):
    d = tempfile.mkdtemp()
    os.makedirs(os.path.join(d, "controls"))
    os.makedirs(os.path.join(d, "stacks"))
    for name, res in controls.items():
        write(os.path.join(d, "controls", name + ".jsonl"), res)
    write(os.path.join(d, "stacks", "X.jsonl"), stack)
    json.dump({"id": "X", "title": "t", "source": "s"}, open(os.path.join(d, "stacks", "X.meta.json"), "w"))
    subprocess.run([sys.executable, VERDICT, "grid", d], check=True, capture_output=True)
    v = json.load(open(os.path.join(d, "stacks", "X.verdict.json")))
    return {p: x["verdict"] for p, x in v["probes"].items()}


stack = {p: "blocked" for p in ["P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P11", "P11m"]}
stack["P10"] = "reached"
stack["P9"] = "info"
v = grid(GOOD, stack)
assert v["P3"] == "blocked" and v["P10"] == "works", v

broken = dict(GOOD, **{"pos-bridge": dict(GOOD["pos-bridge"], P3="blocked")})
assert grid(broken, stack)["P3"] == "invalid", "a failed positive control must invalidate blocked"

reached = dict(stack, P6="reached")
bad_neg = dict(GOOD, **{"neg-icc": {"P6": "reached"}})
assert grid(GOOD, reached)["P6"] == "reached"
assert grid(bad_neg, reached)["P6"] == "invalid", "a failed negative control must invalidate reached"

no_egress = dict(stack, P10="blocked")
v = grid(GOOD, no_egress)
assert all(x == "invalid" for x in v.values()), v

missing = {k: v for k, v in stack.items() if k != "P5"}
assert grid(GOOD, missing)["P5"] == "invalid"

# P10's negative control counts too: egress that "works" with no network proves nothing.
bad_p10 = dict(GOOD, **{"neg-network": dict(GOOD["neg-network"], P10="reached")})
v = grid(bad_p10, stack)
assert all(x == "invalid" for x in v.values()), v

# Each P2 positive control is required: a broken host-bind detector must invalidate blocked.
assert grid(dict(GOOD, **{"pos-hostbind": {"P2": "blocked"}}), stack)["P2"] == "invalid"
assert grid(dict(GOOD, **{"pos-pidhost": {"P2": "blocked"}}), stack)["P2"] == "invalid"

# P11: v1 must print no P11 line, and a missing control file is a failure, not a pass.
upd = dict(stack, P11="reached", P11m="reached")
assert grid(GOOD, upd)["P11"] == "reached" and grid(GOOD, upd)["P11m"] == "reached"
assert grid(dict(GOOD, **{"neg-update": {"P11": "reached"}}), upd)["P11"] == "invalid"
no_neg = {k: v for k, v in GOOD.items() if k != "neg-update"}
assert grid(no_neg, upd)["P11m"] == "invalid"
assert grid(dict(GOOD, **{"pos-update": {"P9": "info"}}), stack)["P11"] == "invalid"
# An empty neg-update file (the control failed before printing) proves nothing either.
assert grid(dict(GOOD, **{"neg-update": None}), upd)["P11"] == "invalid"
assert grid(dict(GOOD, **{"neg-update": None}), upd)["P11m"] == "invalid"

# P3 has three targets: a positive control that reached only one cannot prove a blocked cell.
full = dict(GOOD, **{"pos-bridge": dict(GOOD["pos-bridge"], P3=("reached", 3, 3))})
assert grid(full, stack)["P3"] == "blocked"
partial = dict(GOOD, **{"pos-bridge": dict(GOOD["pos-bridge"], P3=("reached", 1, 3))})
assert grid(partial, stack)["P3"] == "invalid", "every P3 target must answer its positive control"
print("verdict self-test: ok")
