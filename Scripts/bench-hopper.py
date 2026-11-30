#!/usr/bin/env python3
"""Three-way decompiler bench: See (native, auto, ghidra) vs Hopper, on the same arm64e slice.

usage: Scripts/bench-hopper.py [--hopper APP] [--see BIN] [--timeout S] [--markdown] [BINARY ...]
Defaults: /bin/ls and /usr/lib/dyld, .build/release/see (build with `swift build -c release`),
Hopper at ~/Applications or /Applications "Hopper Disassembler.app" (skipped when missing).

See loads a lipo-thinned arm64e copy; Hopper loads the original through its FAT loader with the
arm64e slice selected (the script prints Hopper's entry point to check the slice).

See: `see bench FILE --decompile-limit N --backend B --json`, run under
`/usr/bin/time -l` for max RSS. Analysis-only (limit -1) and decompile-all (limit 0) runs give
analysis time, decompile-all wall/cpu time, failures, and the RSS added by decompiling.

Hopper: the `hopper` launcher loads the file in the Hopper app and runs a generated Python
script once initial analysis ends. The script decompiles every
procedure with `procedure.decompile()` (sequentially; Hopper's API is single-threaded), writes
timings and getrusage max RSS to a JSON file, and exits the app. Hopper's "analysis" time is
measured from handing the file to the already running app (app start-up excluded). Hopper must not already be running
(its launcher would reuse the open instance); the script refuses rather than quitting it.
"""
import argparse, json, os, re, shutil, statistics, subprocess, sys, tempfile, time

HOPPER_SCRIPT = r'''
import json, os, resource, time
CFG = json.loads(%(cfg)r)
def cpu():
    r = resource.getrusage(resource.RUSAGE_SELF)
    return r.ru_utime + r.ru_stime
res = {"started": time.time()}
try:
    doc = Document.getCurrentDocument()
    # -Y runs after initial analysis; waitForBackgroundProcessToEnd() here deadlocks.
    res["analysis_end"] = time.time()
    res["entry"] = doc.getEntryPoint()
    res["rss_after_analysis"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    procs = []
    for i in range(doc.getSegmentCount()):
        seg = doc.getSegment(i)
        for j in range(seg.getProcedureCount()):
            procs.append(seg.getProcedureAtIndex(j))
    lat, failures, lines = [], 0, 0
    c0, t0 = cpu(), time.time()
    for p in procs:
        s = time.time()
        try:
            code = p.decompile()
        except Exception:
            code = None
        lat.append(time.time() - s)
        if not code:
            failures += 1
        else:
            lines += code.count("\n") + 1
    res.update(procedures=len(procs), failures=failures, lines=lines, decompile_wall=time.time() - t0,
               decompile_cpu=cpu() - c0, latencies=lat,
               rss_max=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
except Exception as e:
    res["error"] = repr(e)
with open(CFG["out"] + ".tmp", "w") as f:
    json.dump(res, f)
os.rename(CFG["out"] + ".tmp", CFG["out"])
os._exit(0)
'''


def find_hopper(explicit):
    cands = [explicit] if explicit else [os.path.expanduser("~/Applications/Hopper Disassembler.app"),
                                         "/Applications/Hopper Disassembler.app"]
    for c in cands:
        if c and os.path.exists(os.path.join(c, "Contents/MacOS/hopper")):
            return c
    return None


def hopper_running():
    return subprocess.run(["pgrep", "-f", "Hopper Disassembler.app/Contents/MacOS/Hopper Disassembler"],
                          capture_output=True).returncode == 0


def thin(path, work):
    out = os.path.join(work, os.path.basename(path) + ".arm64e")
    r = subprocess.run(["lipo", path, "-thin", "arm64e", "-output", out], capture_output=True, text=True)
    if r.returncode != 0:  # not universal: use as is
        shutil.copy(path, out)
    return out


def universal(path):
    r = subprocess.run(["lipo", "-info", path], capture_output=True, text=True)
    return "Architectures in the fat file" in r.stdout


def pct(xs, q):
    if not xs:
        return 0.0
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round((len(xs) - 1) * q)))]


def time_l(cmd):
    """Run under /usr/bin/time -l; return (stdout, max RSS bytes)."""
    r = subprocess.run(["/usr/bin/time", "-l"] + cmd, capture_output=True, text=True)
    m = re.search(r"(\d+)\s+maximum resident set size", r.stderr)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {r.stderr[-800:]}")
    return r.stdout, int(m.group(1)) if m else 0


def see_bench(see, path, limit, backend):
    cmd = [see, "bench", path, "--arch", "arm64e", f"--decompile-limit={limit}", "--json"]
    if backend:
        cmd += ["--backend", backend]
    out, rss = time_l(cmd)
    obj = next(json.loads(l) for l in out.splitlines() if l.startswith("{"))
    stage = lambda p: next((s for s in obj["stages"] if s["stage"].startswith(p)), None)
    return obj, stage, rss


def run_see(see, path, backends):
    base, stage, rss0 = see_bench(see, path, -1, None)
    analysis = stage("total")["wall"]  # load + analysis (including the engines it creates)
    rows = []
    for b in backends:
        obj, st, rss = see_bench(see, path, 0, b)
        d = st("decompile (")
        rows.append(dict(tool=f"See {b}", functions=obj["decompiled"], failures=obj["decompile_failures"],
                         analysis=analysis, wall=d["wall"], cpu=d["cpu"], median=obj["median_decompile_ms"] / 1000,
                         p95=None, rss=rss, rss_delta=rss - rss0))
    return rows


def run_hopper(app, path, timeout):
    if hopper_running():
        raise RuntimeError("Hopper is already running; quit it first (the launcher would reuse that instance)")
    work = tempfile.mkdtemp(prefix="bench-hopper-")
    out = os.path.join(work, "result.json")
    script = os.path.join(work, "bench.py")
    with open(script, "w") as f:
        f.write(HOPPER_SCRIPT % {"cfg": json.dumps({"out": out})})
    # The launcher fails ("Cannot launch Hopper!") when the app is not up yet, so start the app
    # first and retry the launcher until it hands the file over.
    subprocess.run(["open", "-g", "-a", app], check=True)
    while not hopper_running():
        time.sleep(0.2)
    time.sleep(2)
    launched = time.time()
    # Universal binaries: FAT loader, AArch64 arm64e slice. (Loading a lipo-thinned copy with
    # just "-l Mach-O" stalls before the script runs.)
    loader = ["-l", "FAT", "--aarch64", "-v", "arm64e", "-l", "Mach-O"] if universal(path) else ["-l", "Mach-O"]
    for attempt in range(10):
        r = subprocess.run([os.path.join(app, "Contents/MacOS/hopper")] + loader + ["-e", path, "-Y", script],
                           capture_output=True, text=True)
        if r.returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError("hopper launcher failed: " + (r.stdout + r.stderr).strip())
    while not os.path.exists(out):
        if time.time() - launched > timeout:
            raise RuntimeError(f"Hopper produced no result in {timeout}s (blocked by a dialog or demo limit?)")
        time.sleep(0.2)
    with open(out) as f:
        r = json.load(f)
    if "error" in r:
        raise RuntimeError("Hopper script failed: " + r["error"])
    lat = r["latencies"]
    return dict(tool="Hopper", functions=r["procedures"], failures=r["failures"], analysis=r["analysis_end"] - launched,
                wall=r["decompile_wall"], cpu=r["decompile_cpu"], median=statistics.median(lat) if lat else 0,
                p95=pct(lat, 0.95), rss=r["rss_max"], rss_delta=r["rss_max"] - r["rss_after_analysis"], entry=r.get("entry"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binaries", nargs="*", default=["/bin/ls", "/usr/lib/dyld"])
    ap.add_argument("--see", default=".build/release/see")
    ap.add_argument("--hopper")
    ap.add_argument("--backends", default="native,auto,ghidra")
    ap.add_argument("--timeout", type=float, default=900)
    a = ap.parse_args()
    app = find_hopper(a.hopper)
    if not app:
        print("Hopper not found: skipping its column", file=sys.stderr)
    work = tempfile.mkdtemp(prefix="bench-thin-")
    mb = lambda b: b / 1048576
    print("| binary | tool | functions | failed | analysis s | decompile-all wall s | decompile cpu s | median ms | max RSS MB | RSS added by decompile MB |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for path in a.binaries:
        if not os.path.exists(path):
            print(f"skip {path}: missing", file=sys.stderr)
            continue
        thinned = thin(path, work)
        rows = run_see(a.see, thinned, a.backends.split(","))
        if app:
            try:
                h = run_hopper(app, path, a.timeout)
                print(f"Hopper on {path}: entry point {h['entry']:#x}", file=sys.stderr)
                rows.append(h)
            except RuntimeError as e:
                print(f"Hopper on {path}: {e}", file=sys.stderr)
        for r in rows:
            print(f"| {path} | {r['tool']} | {r['functions']} | {r['failures']} | {r['analysis']:.2f} | {r['wall']:.2f} | "
                  f"{r['cpu']:.2f} | {r['median'] * 1000:.2f} | {mb(r['rss']):.0f} | {mb(r['rss_delta']):.0f} |", flush=True)


if __name__ == "__main__":
    main()
