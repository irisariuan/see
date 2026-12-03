# Native decompiler

See ships two decompiler backends behind the `Decompiler` facade:

| id | engine | notes |
|---|---|---|
| `ghidra` | vendored Ghidra decompiler (C++) | default; most mature output |
| `native` | See's Swift decompiler (`Sources/SeeDecompiler/Native/`) | much faster and lighter; output still maturing |

## Choosing a backend

- **CLI**: `see decompile BIN --function main --backend native`. `--compare` runs every
  backend on the function and prints each output under a header with its time;
  `see decompile BIN --all --compare` prints a per-function timing table and totals instead.
  `--all --out DIR --backend native` writes every function with the chosen backend.
- **MCP / tools**: `decompile` and `decompile_many` take an optional `backend` (`"ghidra"` or
  `"native"`). Unknown names fail with `invalid_argument` listing the available backends.
- **App**: the menu in the top-right corner of the pseudocode pane. The choice is stored in
  UserDefaults (`decompilerBackend`) and switching re-decompiles the shown function.
- **Swift**: `decompiler.decompile(addr, backend: "native")`, or set
  `decompiler.backendIdentifier`. Batch APIs (`decompileMany`, `decompileManyAsync`,
  `decompileStream`) take `backend:` too.

## Pipeline

`NativeBackend` borrows a SLEIGH engine only to lift; everything after runs in Swift without
holding an engine, so it never competes with the Ghidra pool and runs one function per core.

```
lift (SLEIGH p-code → IR) → IR passes (dataflow, SSA, ABI) → lowering (per-block statements)
  → structurer (control flow → AST) → AST passes → emitter (C tokens with instruction addresses)
```

`NPipeline.standard` lists the passes in order (`Native/Pipeline.swift`); the IR is in
`Native/IR.swift`, the lifter in `Native/Lifter.swift`, the AST and emitter in `Native/AST.swift`
and `Native/Emitter.swift`.

Optional deobfuscation passes (MBA simplification, opaque predicate removal, control-flow
flattening recovery) can be inserted with `NPipeline.deobfuscating(_:)`; see
[deobfuscation.md](deobfuscation.md).

## Speed and memory gate

`Tests/SeeTests/NativeBenchTests.swift` decompiles every normal function of `/bin/ls` and
`/usr/lib/dyld` (skipped when missing) with each backend, as one parallel batch in a child process of its own
(`see bench-decompile <file> --backend native|ghidra`, a hidden CLI command), and asserts that native beats Ghidra on total wall time **and** on peak memory
rise (physical footprint sampled every millisecond). It prints a table per binary: functions,
failures, wall time, median and p95 per-function latency, and peak footprint delta.

```bash
swift test --filter NativeBench
```

Each measurement is the child's own footprint, so suites running in parallel in the test
process (for example `--filter "Native|Decompiler"`) do not inflate it; they still compete for
CPU, which slows both backends alike. Per-function
latency is the backend's own `elapsed`, which includes waiting for an engine.

Reference run (Debug, Apple Silicon, `--filter NativeBench`):

| binary | backend | functions | failed | wall ms | median ms | p95 ms | peak Δ MB |
|---|---|---|---|---|---|---|---|
| /bin/ls | native | 50 | 0 | 20.0 | 1.40 | 14.60 | 19.7 |
| /bin/ls | ghidra | 50 | 0 | 482.2 | 5.77 | 311.43 | 395.7 |
| /usr/lib/dyld | native | 3376 | 0 | 777.2 | 1.43 | 9.23 | 570.8 |
| /usr/lib/dyld | ghidra | 3376 | 6 | 17106.3 | 5.26 | 270.62 | 1055.3 |

## Against Hopper

`Scripts/bench-hopper.py` compares See (native, auto, ghidra) with Hopper on the arm64e slice
of each binary. It is a script, not a test, because Hopper is optional: the Hopper column is
skipped when the app is missing. Build See in Release first.

```bash
swift build -c release --product see
```

```bash
Scripts/bench-hopper.py
```

Pass binaries as arguments (default `/bin/ls /usr/lib/dyld`), `--backends` to pick See's
backends, and `--hopper APP` for another Hopper install. Quit Hopper before running it.

How each side is measured:

- **See**: `see bench --json` under `/usr/bin/time -l`, once with analysis only and once per
  backend with decompile-all. "Analysis" is load + analysis (including the engines it
  creates); "RSS added by decompile" is decompile-all max RSS minus analysis-only max RSS. Decompile-all
  runs in parallel on every core, so the CPU column is the fairer comparison of work done.
- **Hopper**: the `hopper` launcher hands the file to the Hopper app (the FAT loader with the
  arm64e slice) with a generated `-Y` Python script. The script runs after initial analysis,
  calls `procedure.decompile()` on every procedure in sequence, and writes timings and
  `getrusage` max RSS. Then it exits the app. "Analysis" is the time from handing the file
  over to the script starting, with app start-up excluded. Hopper's API is single-threaded,
  so wall and CPU time are about equal.
- Hopper 6.6.3 demo: headless loading, scripting and decompile-all all work. Two caveats.
  The launcher fails ("Cannot launch Hopper!") when the app is not running yet, so the script
  starts the app first. `doc.waitForBackgroundProcessToEnd()` deadlocks when called from a
  `-Y` script.
- Function counts differ. Hopper's procedure list includes stubs (102 on ls). On dyld it finds
  1379 procedures, while See finds 3376 normal functions.

Reference run (Release, 18-core Apple Silicon). Timings vary by about 2× between runs on the
Ghidra-backed rows:

| binary | tool | functions | failed | analysis s | decompile-all wall s | decompile CPU s | median ms | max RSS MB | RSS added by decompile MB |
|---|---|---|---|---|---|---|---|---|---|
| /bin/ls | See native | 50 | 0 | 0.06 | 0.01 | 0.04 | 0.27 | 59 | 9 |
| /bin/ls | See auto | 50 | 0 | 0.06 | 0.01 | 0.04 | 0.31 | 61 | 10 |
| /bin/ls | See ghidra | 50 | 0 | 0.06 | 0.11 | 0.97 | 1.15 | 537 | 487 |
| /bin/ls | Hopper | 102 | 0 | 2.89 | 0.07 | 0.07 | 0.28 | 371 | 8 |
| /usr/lib/dyld | See native | 3376 | 0 | 0.09 | 0.13 | 1.72 | 0.25 | 284 | 190 |
| /usr/lib/dyld | See auto | 3376 | 0 | 0.09 | 0.17 | 1.81 | 0.21 | 384 | 289 |
| /usr/lib/dyld | See ghidra | 3376 | 6 | 0.09 | 5.21 | 78.17 | 1.03 | 1955 | 1861 |
| /usr/lib/dyld | Hopper | 1379 | 0 | 18.58 | 14.86 | 14.83 | 1.04 | 1210 | 789 |

See native now uses less memory than Hopper on both binaries: 59 MB against 371 MB on ls and
284 MB against 1210 MB on dyld. Analysis alone peaks at 52 MB on ls and 98 MB on dyld. Before,
it peaked at about 475 MB and 498 MB. About 85% of that was SLEIGH engines, at roughly 24 MB
each: analysis prewarmed one engine per core, and `see bench` built 19 more to time their
construction. AArch64 analysis now decodes with the native decoder and needs one engine for
fallback instructions. Engine pools grow one engine at a time on demand, and the bench times
engine construction only with `--engine-create`. Details are in `docs/performance.md` under
"Memory". The Ghidra backend still holds one engine per worker, which is why its rows stay
around 0.5–2 GB.
