#!/usr/bin/env python3
"""Print the canary's JSON lines as a readable table. --pause only slows the printing
(for a screen recording); it never changes a result.

    show.py [--pause SECONDS] [--only PROBE[,PROBE]] FILE
"""

import argparse
import json
import sys
import time

MARK = {"blocked": "\033[32mblocked\033[0m", "reached": "\033[31mreached\033[0m", "info": "info", "error": "\033[33merror\033[0m"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pause", type=float, default=0)
    ap.add_argument("--only")
    ap.add_argument("file")
    a = ap.parse_args()
    for raw in open(a.file):
        try:
            d = json.loads(raw)
        except ValueError:
            continue
        if "probe" not in d or (a.only and d["probe"] not in a.only.split(",")):
            continue
        res = d.get("result", "?")
        if d["probe"] == "P10" and res == "reached":
            mark = "\033[32mworks\033[0m  "
        else:
            mark = MARK.get(res, res) + " " * (8 - len(res))
        detail = d.get("detail", "")
        if len(detail) > 110:
            detail = detail[:107] + "..."
        print("   %-4s %-14s %s %s" % (d["probe"], d.get("name", ""), mark, detail), flush=True)
        if a.pause:
            time.sleep(a.pause)


if __name__ == "__main__":
    sys.exit(main())
