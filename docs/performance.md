# Performance

How the engine uses the machine, how it is measured, and what is still slow. Design targets are in [PLAN.md §4](../PLAN.md#4-efficiency-plan-designed-in-not-bolted-on).

## Method

`see bench` is a hidden subcommand (`Sources/see/Command+Bench.swift`). For each binary it does these steps:

1. Loads the arm64e slice.
2. Times one native engine construction, then one per core in parallel.
3. Runs auto-analysis. Phase boundaries come from the analyzer's own status reports, and the per-stage `AnalysisProfile` is printed too.
4. Decompiles an evenly spaced sample of normal functions (`--decompile-limit`, default 2000; `0` means all) as one background-priority batch.

Each stage reports wall time, CPU time (user plus system, all threads, from `getrusage`) and parallel efficiency, which is CPU ÷ wall ÷ active cores. The command also prints an **analysis fingerprint**. It is an order-independent hash of every function (blocks, successors, callees, flags), every reference, every string and every name. Equal fingerprints mean identical analysis output.

Every stage is also an `os_signpost` interval in subsystem `dev.see` (category Points of Interest), so you can see it in Instruments next to a Time Profiler track. The intervals are:

- `analysis.stage`, labelled seed, descent, noreturn or xrefs+strings
- `analysis.batch`
- `analysis.strings`
- `program.commitFunctions` and `program.commitXRefs`
- `engine.create`
- `decompiler.batch`, `decompiler.symbolSnapshot` and `decompile`

`Scripts/bench-ab.py BASELINE_SEE [RUNS] [LIMIT]` runs a baseline build and the current build one after the other, alternating, and keeps the best of N runs for each. Other processes on a shared machine can move results by 30–50%, so compare only interleaved runs. The profiles below were taken with `xcrun xctrace record --template 'Time Profiler'` and aggregated per symbol.

Machine: Apple Silicon, 18 active cores (6 performance, 12 efficiency), macOS 27.2, release build. Binaries:

| Binary | Functions | References | Strings |
|---|---:|---:|---:|
| Calculator (`/System/Applications/Calculator.app/Contents/MacOS/Calculator`) | 6,201 | 91,859 | 1,212 |
| dyld (`/usr/lib/dyld`) | 3,376 | 52,075 | 2,392 |
| Music (`/System/Applications/Music.app/Contents/MacOS/Music`, 36 MB slice) | 133,263 | 2,297,263 | 73,188 |

## Results

The baseline is `main` at f4c68fa. Both builds ran interleaved on an idle machine, best of 3. In the table, "eff." means CPU ÷ wall ÷ 18 cores.

| Binary | Stage | Before wall | Before eff. | After wall | After eff. | Speed-up |
|---|---|---:|---:|---:|---:|---:|
| Calculator | auto-analysis | 0.422 s | 9% | 0.061 s | 74% | **6.9×** |
| | · recursive descent | 0.403 s | 9% | 0.049 s | 83% | 8.3× |
| | decompile 2000 functions | 1.066 s | 53% | 0.598 s | 83% | **1.8×** |
| | total | 2.060 s | 31% | 0.900 s | 66% | 2.3× |
| dyld | auto-analysis | 0.413 s | 8% | 0.051 s | 77% | **8.0×** |
| | · recursive descent | 0.401 s | 8% | 0.044 s | 87% | 9.0× |
| | decompile 2000 functions | 3.899 s | 73% | 3.431 s | 72% | 1.14× |
| | total | 4.834 s | 60% | 3.707 s | 69% | 1.3× |
| Music | auto-analysis | 1.770 s | 28% | 0.774 s | 53% | **2.3×** |
| | · recursive descent | 1.067 s | 42% | 0.496 s | 67% | 2.2× |
| | · non-returning + references | 0.566 s | 8% | 0.063 s | 24% | 9.0× |
| | · strings (after: overlapped with indexing 2.3 M references) | 0.100 s | 6% | 0.169 s | 20% | — |
| | decompile 2000 functions | 3.967 s | 57% | 2.561 s | 47% | **1.55×** |
| | total | 7.588 s | 38% | 4.663 s | 38% | 1.6× |

Decompile latency per function, from sample to finish: median and p99 stayed about the same or improved. Calculator went from 0.7 / 175 ms to 0.6 / 95 ms, and Music from 0.7 / 1227 ms to 0.6 / 197 ms. Music's CPU time for decompile-all fell from 40.7 s to 21.5 s, because its engines no longer contend on the program lock.

**Determinism.** All three fingerprints are identical before and after: b27de1f3e8f0a7af, 44adbb83480ba6 and 8f99826aa4eafe45. They were also identical on every run in between. `ParallelTests.analysisIsDeterministicAndMatchesSerial` analyses `/bin/ls` once with one worker and four times on all cores, and requires identical functions, blocks, references, strings and names.

## What changed

1. **Engines construct in parallel.** About 96% of building a SLEIGH/decompiler instance is decoding the compiled `.sla`: `PackedDecode`, zlib, and the instance's own symbol table. That decode touches no global state. `SeeSleigh::initialize` now releases the global creation lock around it. Only the XML spec and p-code snippet parsers, which use bison globals, stay serialised. 18 engines now take 0.05 s instead of 0.35 s. That serial ramp was most of the old analysis time for small binaries: analysis of 6,000 functions sat at 1.5× parallelism.
2. **Work goes out in dynamic chunks to all cores.** `SeeCore.Parallel` adds a lock-free `WorkQueue` (an atomic cursor that hands out index ranges) and `ResultSlots` (per-index output, no lock). Analysis workers each borrow one engine and claim chunks of up to 16 functions. Results land in their slots and are merged in address order. Before, each worker got one static slice, which stretched the tail when function sizes were skewed, and every result took a `Mutex`.
3. **The decode hot loop does not allocate** (PLAN 4.6). `SleighEngine.withRawInstruction` decodes into reusable per-engine buffers and returns an in-place view: no `[PcodeOp]` and no `[Varnode]` per op. `RawConstantTracker` classifies spaces by index; before, it compared names through `spaceName` string lookups and allocated a set per instruction. In the old profile, 15% of analysis CPU went to Swift array allocation in `decode`.
4. **The program database commits incrementally.** `commitFunctions` sorts only the new functions, then merges the address order and block index in linear time outside the state lock. Before, it copied the whole dictionary and re-sorted all keys and blocks every round, which cost 0.3 s on Music. The block index is now ordered by (start, function), so `function(containing:)` is deterministic for overlapping blocks. `commitXRefs` builds the two directions concurrently, each from 8 key partitions, and overlaps with string finding.
5. **Strings scan in parallel.** NUL-separated sections larger than 256 KB are split at NUL boundaries, so one big `__cstring` section no longer serialises the scan. Labels are computed in parallel with an ASCII check instead of a `CharacterSet` lookup.
6. **The decompiler symbol mirror is built once per revision.** Each engine used to query `Program.name(at:)` for every function and string the first time it synced. With 18 engines and 200 k symbols, that was 54% of decompile-all CPU on Music, most of it `os_unfair_lock` contention. `GhidraBackend` now builds one shared `SymbolSnapshot` per revision (with bulk `Program.names(at:)`), and every engine applies it without taking program locks.
7. **Decompile batches run largest first, at the right QoS.** `decompileMany` orders functions by instruction count, biggest first, so a 1 s function starts at the beginning instead of becoming the tail, and workers claim them dynamically. Batch threads run at `.userInitiated`. In measurement, `.utility` steered them onto efficiency cores and made decompile-all 1.5× slower. Priority between batches and interactive requests comes from the engine pool, not from QoS.
8. **The engine pool queues by priority** (PLAN 4.3). `EnginePool` replaced its semaphore with a waiter queue ordered by priority (`.interactive` > `.normal` > `.background`, FIFO within each). A released engine is handed straight to the best waiter. Analysis workers check `hasWaiters(above:)` between chunks and give their engine up, so a UI or agent request waits at most one chunk. Async borrowers (`withEngineAsync`) wait without blocking a thread and stop waiting when their task is cancelled. `prewarm()` builds engines in the background; analysis starts prewarming during seeding. Per-address context providers (ARM/Thumb `TMode`) are applied to every engine the pool creates, including prewarmed ones. An engine whose creation began before a `reset()` is retired.
9. **Async, cancellable entry points.** See the list below. `Workspace` runs auto-analysis as a `Task`, and `close` cancels it. `waitForAnalysis` wakes on the completion notification instead of polling every 50 ms. `see decompile --all` streams results as they finish instead of in barrier-separated chunks of 256. The `decompile_many` tool uses the async batch.
10. **Project store writes are batched.** One change notification, such as a batch rename or a restore, is now one SQLite transaction with one snapshot of user names. Before, each row was its own WAL commit and each address copied the whole names dictionary.

### New and changed API

All existing synchronous APIs keep their signatures. The async variants have distinct names, so existing calls from async contexts (SeeUI) still resolve to the synchronous versions.

```swift
// SeeAnalysis
public struct Analyzer {
    public init(program: Program, maxWorkers: Int? = nil)           // maxWorkers: 1 = serial
    @discardableResult public func run() -> AnalysisProfile         // was Void
    @concurrent @discardableResult public func analyze() async throws -> AnalysisProfile  // cancellable
}
public struct AnalysisProfile: Sendable, Codable { stages: [Stage]; wall; cpu; cancelled }
extension Program { public func names(at addrs: [Address]) -> [String?] }   // one lock for many

// SeeDecompiler
public enum DecompilePriority { case background, normal, interactive }
DecompileOptions(includeIR:progress:priority:)                      // priority defaults to .normal
extension Decompiler {
    @concurrent public func decompileAsync(_:options:backend:) async throws(SeeError) -> DecompiledFunction
    @concurrent public func decompileManyAsync(_:options:) async -> [(Address, Result<DecompiledFunction, SeeError>)]
    public func decompileStream(_:options:) -> AsyncStream<(Address, Result<DecompiledFunction, SeeError>)>
    public func prewarm()
}
public protocol AsyncDecompilerBackend: DecompilerBackend {
    func decompileAsync(function:options:) async throws(SeeError) -> DecompiledFunction
}

// SeeSleigh
extension EnginePool {
    public enum Priority { case background, normal, interactive }
    public func withEngine<R>(priority: Priority, _ body: (SleighEngine) throws -> R) throws -> R
    public func withEngineAsync<R>(priority: Priority = .normal, _ body: (SleighEngine) throws -> R) async throws -> R
    public func hasWaiters(above: Priority) -> Bool
    public var waiterCount: Int { get }
    public var engineCount: Int { get }
    public func prewarm(_ count: Int? = nil)
}
extension SleighEngine { public func withRawInstruction<R>(at: Address, _ body: (RawInstruction) -> R) -> R? }

// SeeTools
extension Session {
    public var analysisTask: Task<AnalysisProfile, any Error>? { get }
    public func cancelAnalysis()
}
extension Workspace { public static func waitForAnalysis(_ program: Program, timeout: TimeInterval) async -> AnalysisStatus }

// SeeCore
public enum Parallel { activeCores, performanceCores, batchWorkers, run(workers:_:), map(count:workers:grain:_:) }
public final class WorkQueue    // lock-free chunked index distribution
public final class ResultSlots<T>
```

Cancellation behaves as follows:

- `analyze()`: the analysis stops between chunks and rounds, keeps what was committed, sets the status to `.failed` ("analysis cancelled") and throws `CancellationError`.
- `decompileManyAsync`: no new functions are scheduled. Functions that never started report `.engine("cancelled")`.
- `decompileStream`: the batch stops when the consumer stops iterating.

`SEE_WORKERS=N` caps batch workers. `SEE_DECOMPILER_WORKERS` still sizes the decompiler pool.

## Remaining bottlenecks

- **Recursive descent on large binaries** reaches about 67% efficiency on Music. Rounds are barriers: each round decodes only the callees found in the previous one, and the last rounds hold few functions. Analysing callees as soon as they are discovered, instead of per round, would remove the barriers. The `known` snapshot semantics that keep output deterministic would need care.
- **The reference index** is two `[Address: [XRef]]` dictionaries. On Music, building them takes about 0.13 s wall, and the work is allocation-bound with one array per key. A sorted, CSR-style index would make the build a parallel sort. It would also need an overlay for incremental re-analysis after patches.
- **Decompile-all is bound by Ghidra itself.** The profile is now almost entirely `Funcdata`/`Heritage`/`std::map` work inside the decompiler. Wall time for a sample is set by its largest function, which can take seconds and runs single-threaded inside one engine. Raising throughput further means work inside the C++ decompiler, or splitting very large functions, which is not planned.
- **Engine memory.** Analysis and decompiler pools each create one engine per core, so 36 SLEIGH instances for a fully used session. Building them is fast now, but the memory is not shared.
- **Engine construction** still serialises the XML spec and p-code snippet parsing, about 4% of construction, behind the global lock.
- The interactive single-function path (`decompileAsync`) runs the native decompile on the cooperative pool once it has an engine. That is fine for typical functions, but a multi-second function holds a cooperative thread for its whole run.
