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
