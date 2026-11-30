#!/usr/bin/env python3
"""Interleaved A/B benchmark of two `see` builds (best of N runs per binary).

usage: Scripts/bench-ab.py BASELINE_SEE [RUNS] [DECOMPILE_LIMIT] [BINARY ...]
Compares BASELINE_SEE against .build/release/see using `see bench --json`. Build the baseline
from another checkout (e.g. `git archive main | tar -x -C /tmp/base`, add Command+Bench.swift)."""
import json, subprocess, sys, collections
baseline = sys.argv[1]
runs = int(sys.argv[2]) if len(sys.argv) > 2 else 3
limit = sys.argv[3] if len(sys.argv) > 3 else "2000"
files = sys.argv[4:] or ["/System/Applications/Calculator.app/Contents/MacOS/Calculator", "/usr/lib/dyld",
                         "/System/Applications/Music.app/Contents/MacOS/Music"]
bins = {"baseline": baseline, "after": ".build/release/see"}
res = collections.defaultdict(list)
for r in range(runs):
    for f in files:
        for name, b in bins.items():
            out = subprocess.run([b, "bench", f, f"--decompile-limit={limit}", "--json"], capture_output=True, text=True).stdout
            for line in out.splitlines():
                if line.startswith("{"): res[(f, name)].append(json.loads(line))
def stage(d, prefix):
    for s in d["stages"]:
        if s["stage"].startswith(prefix): return s
    return None
keys = [("load", "load"), ("analysis", "analysis (total)"),
        ("  functions", "analysis.functions"), ("  references", "analysis.references"), ("  strings", "analysis.strings"),
        ("decompile", "decompile"), ("total", "total")]
cores = None
for f in files:
    print(f)
    fps = {n: {d["fingerprint"] for d in res[(f, n)]} for n in bins}
    print("  fingerprints:", fps)
    for label, prefix in keys:
        row = []
        for n in bins:
            ss = [stage(d, prefix) for d in res[(f, n)]]
            ss = [s for s in ss if s]
            if not ss: row.append(None); continue
            best = min(ss, key=lambda s: s["wall"])
            cores = res[(f, n)][0]["cores"]
            row.append(best)
        def fmt(s):
            if not s: return "        -"
            par = s["cpu"] / s["wall"] if s["wall"] > 0 else 0
            return f"{s['wall']:8.3f}s {s['cpu']:8.3f}s {par:5.1f}x {100*par/cores:4.0f}%"
        speed = (row[0]["wall"] / row[1]["wall"]) if row[0] and row[1] and row[1]["wall"] > 0 else 0
        print(f"  {label:14s} | {fmt(row[0])} | {fmt(row[1])} | {speed:5.2f}x")
    for n in bins:
        d = min(res[(f, n)], key=lambda d: stage(d, "decompile")["wall"] if stage(d, "decompile") else 0)
        print(f"  {n}: median decompile {d['median_decompile_ms']:.1f} ms, p99 {d['p99_decompile_ms']:.1f} ms, failures {d['decompile_failures']}")
