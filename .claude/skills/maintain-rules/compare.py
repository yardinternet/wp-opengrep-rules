#!/usr/bin/env python3
"""Compare two opengrep JSON reports of the same code (before/after a rule change).

    compare.py before.json after.json

Prints the per-rule count changes, then every finding that disappeared or appeared.
"""
import collections
import json
import sys


def load(path):
    results = json.load(open(path))["results"]
    keyed = {(r["check_id"].split(".")[-1], r["path"], r["start"]["line"]) for r in results}
    return collections.Counter(k[0] for k in keyed), keyed


(cb, sb), (ca, sa) = load(sys.argv[1]), load(sys.argv[2])
print(f"total {sum(cb.values())} -> {sum(ca.values())}")
for rule in sorted(set(cb) | set(ca)):
    if cb[rule] != ca[rule]:
        print(f"  {rule}: {cb[rule]} -> {ca[rule]}")
for title, items in (("GONE", sb - sa), ("NEW", sa - sb)):
    if items:
        print(f"\n{title}:")
        for rule, path, line in sorted(items):
            print(f"  {rule:50} {path}:{line}")
