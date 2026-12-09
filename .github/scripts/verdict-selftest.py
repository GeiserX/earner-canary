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
    "pos-caps": {"P2": "reached"}, "neg-caps": {"P2": "blocked", "P8": "blocked"},
    "pos-network": {"P3": "reached", "P4": "reached", "P5": "reached", "P10": "reached"},
    "pos-bridge": {"P3": "reached", "P4": "reached", "P5": "reached", "P10": "reached"},
    "neg-network": {"P3": "blocked", "P4": "blocked", "P5": "blocked", "P10": "blocked"},
    "pos-icc": {"P6": "reached"}, "neg-icc": {"P6": "blocked"},
    "pos-pids": {"P7": "reached"}, "neg-pids": {"P7": "blocked"},
    "pos-raw": {"P8": "reached"}, "pos-update": {"P11": "reached"},
}


def write(path, results):
    with open(path, "w") as f:
        for probe, res in results.items():
            f.write(json.dumps({"v": 1, "probe": probe, "result": res}) + "\n")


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


stack = {p: "blocked" for p in ["P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P11"]}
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
print("verdict self-test: ok")
