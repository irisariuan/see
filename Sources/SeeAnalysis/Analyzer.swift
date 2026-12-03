public import SeeCore
import SeeLoaders
import SeeSleigh
public import Foundation
import Synchronization
import os

/// Auto-analysis, ported in spirit from Ghidra's analyzer set (entry/symbol seeding, function
/// starts, recursive descent, non-returning propagation, operand/constant references, strings)
/// but restructured for parallelism: each round decodes many functions concurrently, one native
/// engine per worker, work handed out in small dynamic chunks, results written to per-index
/// slots (no locks on the hot path) and merged in address order, so output is deterministic.
public struct Analyzer: Sendable {
    public let program: Program
    /// Upper bound on analysis workers (nil = every core). 1 runs the same pipeline serially;
    /// output is identical either way.
    public var maxWorkers: Int?
    /// Which analyzers run and with which option values.
    public var options: AnalysisOptions
    /// What the run covers. Scoped runs only execute analyzers with `supportsScope`.
    public var scope: AnalysisScope
    /// One-shot: run exactly these analyzers (enabled or not), starting from the program's
    /// current results. Nil runs every enabled analyzer.
    public var only: Set<String>?

    public init(program: Program, maxWorkers: Int? = nil, options: AnalysisOptions = .defaults,
                scope: AnalysisScope = .program, only: Set<String>? = nil) {
        self.program = program
        self.maxWorkers = maxWorkers
        self.options = options
        self.scope = scope
        self.only = only
    }

    /// The whole pipeline from scratch (open, Re-analyze Program), as opposed to a one-shot or
    /// scoped run that starts from the current results.
    public var isFullRun: Bool { scope.isProgram && only == nil }

    /// The analyzers this run executes, in order.
    public var plan: [AnalyzerDescriptor] {
        AnalyzerRegistry.plan(for: program.image, options: options, only: only).filter { scope.isProgram || $0.supportsScope }
    }

    /// Known non-returning imports (subset of Ghidra's noReturnFunctionConstraints for Mach-O).
    static let noReturnImports: Set<String> = [
        "exit", "_exit", "_Exit", "abort", "__assert_rtn", "__stack_chk_fail", "__cxa_throw", "__cxa_rethrow",
        "__cxa_bad_cast", "__cxa_bad_typeid", "__cxa_pure_virtual", "__cxa_call_unexpected", "std::terminate()",
        "objc_exception_throw", "objc_exception_rethrow", "objc_terminate", "pthread_exit", "longjmp", "_longjmp",
        "siglongjmp", "err", "errx", "verr", "verrx", "__builtin_trap", "swift_unexpectedError",
        "_os_crash", "os_crash", "__os_crash", "abort_with_reason", "abort_with_payload", "__libcpp_verbose_abort",
        "_ZSt9terminatev", "__ZSt9terminatev", "_swift_stdlib_reportFatalError", "swift_deletedMethodError",
        "_os_assumes_log", "dispatch_main", "xpc_main", "NSApplicationMain", "UIApplicationMain", "__chk_fail",
        "__chk_fail_overflow", "_dyld_fatal_error", "$ss17_assertionFailure__4file4line5flagss5NeverOs12StaticStringV_SSAESus6UInt32VtF",
        "$ss17_assertionFailure__4file4line5flagss5NeverOs12StaticStringV_A2HSus6UInt32VtF",
        "$ss18_fatalErrorMessage__4file4line5flagss5NeverOs12StaticStringV_A2HSus6UInt32VtF",
        // glibc / Linux
        "__assert_fail", "__assert_perror_fail", "__fortify_fail", "__libc_start_main", "quick_exit", "__stack_chk_fail_local",
        "__cxa_throw_bad_array_new_length", "_Unwind_Resume",
        // Windows CRT
        "ExitProcess", "TerminateProcess", "_invalid_parameter_noinfo_noreturn", "__report_gsfailure", "_CxxThrowException",
        "ExitThread", "FreeLibraryAndExitThread", "FatalExit", "FatalAppExitA", "FatalAppExitW", "RaiseFailFastException",
        "RtlExitUserProcess", "RtlExitUserThread", "RtlRaiseStatus", "NtTerminateProcess", "__fastfail", "__std_terminate",
        "terminate", "std::terminate", "_amsg_exit", "__crtExitProcess", "_invoke_watson",
        "__scrt_fastfail",
    ]

    static func isNoReturn(importName original: String) -> Bool {
        let importName = ELFSymbolVersion.baseName(original)
        let n = Demangler.stripUnderscore(importName)
        if noReturnImports.contains(n) || noReturnImports.contains(importName) { return true }
        let bare = windowsBaseName(original)
        guard bare != original else { return false }
        if noReturnImports.contains(bare) { return true }
        // stdcall/fastcall decoration adds one leading `_` or `@`.
        if let c = bare.first, c == "_" || c == "@" { return noReturnImports.contains(String(bare.dropFirst())) }
        return false
    }

    /// A Windows import or symbol name without its DLL, `__imp_` prefix, `@N` stdcall/fastcall
    /// suffix and MSVC C++ decoration: `KERNEL32.dll!ExitProcess` → `ExitProcess`,
    /// `_ExitProcess@4` → `_ExitProcess`, `?terminate@std@@YAXXZ` → `std::terminate`.
    static func windowsBaseName(_ name: String) -> String {
        var s = Substring(name)
        if let bang = s.lastIndex(of: "!") { s = s[s.index(after: bang)...] }
        for p in ["__imp_", "_imp_", "__imp__"] where s.hasPrefix(p) { s = s.dropFirst(p.count); break }
        if s.hasPrefix("?") {
            // ?name@@<type>: a global function; ?name@ns@@…: keep `ns::name` (e.g. std::terminate).
            let body = s.dropFirst()
            guard let end = body.range(of: "@@") else { return String(s) }
            let parts = body[..<end.lowerBound].split(separator: "@").map(String.init)
            return parts.count == 1 ? parts[0] : parts.reversed().joined(separator: "::")
        }
        if let at = s.lastIndex(of: "@"), at != s.startIndex, s[s.index(after: at)...].allSatisfy(\.isNumber), s.index(after: at) != s.endIndex {
            s = s[..<at]
        }
        return String(s)
    }

    // MARK: Pipeline

    /// A step that runs at the end of auto-analysis, before the status turns complete (other
    /// modules add them, e.g. SeeTypes applies type libraries to import stubs).
    public struct PostAnalysisPass: Sendable {
        public var name: String
        public var message: String
        public var body: @Sendable (Program) -> Void
    }
    static let postAnalysisPasses = Locked<[PostAnalysisPass]>([])

    /// Register a post-analysis pass once per process (a later registration with the same name
    /// replaces the earlier one).
    public static func registerPostAnalysisPass(name: String, message: String, _ body: @escaping @Sendable (Program) -> Void) {
        postAnalysisPasses.withLock { passes in
            passes.removeAll { $0.name == name }
            passes.append(PostAnalysisPass(name: name, message: message, body: body))
        }
    }

    /// Run auto-analysis to completion on the calling thread (work fans out to all cores).
    /// Prefer `analyze()` from async code: it is cancellable.
    @discardableResult
    public func run() -> AnalysisProfile {
        run(cancel: CancellationFlag())
    }

    /// Run analysis off the caller's executor. Cancelling the task stops the analysis
    /// between work chunks (the program keeps what was committed; status becomes `.failed`
    /// with a "cancelled" message) and throws `CancellationError`.
    @concurrent
    @discardableResult
    public func analyze() async throws -> AnalysisProfile {
        let flag = CancellationFlag()
        let profile = await withTaskCancellationHandler { run(cancel: flag) } onCancel: { flag.cancel() }
        if profile.cancelled { throw CancellationError() }
        return profile
    }

    func run(cancel: CancellationFlag) -> AnalysisProfile {
        program.beginAnalysis()
        defer { program.endAnalysis() }
        return runReporting(cancel: cancel).profile
    }

    /// Runs the registry's analyzers stage by stage (see `AnalysisStage`), committing between
    /// stages. A full run reproduces the original fixed pipeline exactly when every built-in
    /// analyzer is enabled with default options.
    func runReporting(cancel: CancellationFlag) -> (context: AnalysisContext, profile: AnalysisProfile) {
        var clock = PhaseClock()
        let plan = self.plan
        let full = isFullRun
        let ctx = AnalysisContext(analyzer: self, cancel: cancel, plannedIDs: Set(plan.map(\.id)), isFullRun: full)
        func finish(cancelled: Bool) -> (context: AnalysisContext, profile: AnalysisProfile) {
            (ctx, clock.finish(cancelled: cancelled))
        }
        func cancelled() -> (context: AnalysisContext, profile: AnalysisProfile) {
            ctx.status(.failed, 1, "analysis cancelled: \(program.functionCount) functions so far")
            return finish(cancelled: true)
        }
        func runStage(_ stage: AnalysisStage) { Self.runStage(stage, plan: plan, ctx: ctx, detail: nil) }
        // AArch64 decodes natively (one engine, created here, serves the register table and the
        // rare instructions the native decoder leaves to SLEIGH). Other architectures decode
        // with one engine per worker, built in parallel in the background while seeding runs.
        program.engines.prewarm(program.decodesAArch64Natively ? 1 : maxWorkers ?? Parallel.batchWorkers)
        let previousFunctions = full ? Set(program.functionAddresses()) : []
        if !full {
            ctx.names = program.autoNamesSnapshot()
            ctx.existing = Set(program.functionAddresses())
            ctx.known = ctx.existing
            ctx.noReturn = Set(program.functions().filter(\.isNoReturn).map(\.address))
        }

        // Seeding: names and entry points from symbols and metadata.
        ctx.status(.seeding, 0.02, "seeding from symbols, function starts and metadata")
        runStage(.seeding)
        if full || ctx.seedingRan {
            program.commitAutoNames(ctx.names)
            ctx.commit(ctx.stubFunctions)
        }
        ctx.functionSeeds.subtract(ctx.stubAddresses)
        if !full { ctx.functionSeeds.subtract(ctx.existing) }
        let definedData = program.definedData
        if !definedData.isEmpty { ctx.functionSeeds = ctx.functionSeeds.filter { !definedData.contains($0) } }
        clock.mark("seed")
        if cancel.isCancelled { return cancelled() }

        // Disassembly: recursive descent turns seeds into functions.
        ctx.noReturn.formUnion(ctx.stubFunctions.filter(\.isNoReturn).map(\.address))
        if full { ctx.status(.functions, 0.05, "disassembling \(ctx.functionSeeds.count) seed functions") }
        runStage(.disassembly)
        // A one-shot seeding analyzer's new entry points are descended even when the
        // disassembly analyzer itself does not run (they would be useless otherwise).
        if !ctx.descended, !full, !ctx.functionSeeds.isEmpty { descend(ctx, seeds: ctx.functionSeeds.sorted()) }
        clock.mark("descent")
        if cancel.isCancelled { return cancelled() }

        // Whole-function passes over descent results.
        if full || plan.contains(where: { $0.stage == .functions }) { ctx.status(.references, 0.65, "propagating non-returning functions") }
        runStage(.functions)
        if cancel.isCancelled { return cancelled() }
        clock.mark("noreturn")

        // References and data passes are independent: index the references while data passes run.
        ctx.status(.strings, 0.8, "indexing references and finding strings")
        var refs: [XRef] = []
        if ctx.descended {
            let order = ctx.results.keys.sorted()
            var refCount = ctx.extraReferences.count
            for a in order { refCount += ctx.results[a]!.refs.count }
            refs.reserveCapacity(refCount)
            for a in order { refs.append(contentsOf: ctx.results[a]!.refs) }
            refs.append(contentsOf: ctx.extraReferences)
        } else {
            refs = ctx.extraReferences
        }
        ctx.referenceCount = refs.count
        ctx.references = refs
        let detail = Locked<[String: Double]>([:])
        let sharedRefs = refs
        let prog = self.program
        let replaceAll = full || (scope.isProgram && ctx.descended && ctx.results.count >= ctx.existing.count)
        let replaced = ctx.replacedFunctions
        let newResults = ctx.descended ? Array(ctx.results.values.map(\.function)) : []
        let commitRefs = full || ctx.descended || !refs.isEmpty
        Parallel.run(workers: 2) { task in
            let t0 = DispatchTime.now().uptimeNanoseconds
            if task == 0 {
                guard commitRefs else { return }
                if replaceAll {
                    prog.commitXRefs(sharedRefs)
                } else {
                    var sites = Set<Address>()
                    for f in replaced.values { for b in f.blocks { sites.formUnion(b.instructionAddresses) } }
                    for f in newResults { for b in f.blocks { sites.formUnion(b.instructionAddresses) } }
                    prog.replaceXRefs(from: sites, with: sharedRefs)
                }
                detail.withLock { $0["xrefs"] = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1e9 }
            } else {
                Self.runStage(.data, plan: plan, ctx: ctx, detail: detail)
            }
        }
        // A full re-run clears what a disabled analyzer left behind.
        if full, !ctx.runs("strings"), program.stringCount > 0 { program.commitStrings([]) }
        clock.mark("xrefs+strings", detail: detail.withLock { $0 })
        if cancel.isCancelled { return cancelled() }

        // Late analyzers see everything committed.
        if plan.contains(where: { $0.stage == .late }) {
            ctx.status(.finalizing, 0.9, "running \(plan.filter { $0.stage == .late }.map(\.name).joined(separator: ", "))")
            runStage(.late)
            clock.mark("late")
            if cancel.isCancelled { return cancelled() }
        }

        // Functions the user undefined stay undefined; on a re-run, functions no analyzer
        // produced any more go away unless the user defined them.
        let userFunctions = program.userFunctionEdits()
        var drop = userFunctions.undefined.filter { program.function(at: $0) != nil }
        if full, !previousFunctions.isEmpty {
            drop.formUnion(previousFunctions.subtracting(ctx.committed).subtracting(userFunctions.defined))
        }
        if !drop.isEmpty { program.removeFunctions(drop) }

        // Post-analysis passes (other modules register them, e.g. type libraries) run after full runs.
        if full {
            for pass in Self.postAnalysisPasses.withLock({ $0 }) {
                if cancel.isCancelled { return cancelled() }
                ctx.status(.finalizing, 0.95, pass.message)
                pass.body(program)
                clock.mark(pass.name)
            }
        }

        if full {
            ctx.status(.complete, 1, "analysis complete: \(program.functionCount) functions, \(ctx.referenceCount) references, \(program.stringCount) strings")
        } else {
            ctx.status(.complete, 1, "analysis complete: ran \(plan.map(\.id).joined(separator: ", ")); \(program.functionCount) functions")
        }
        return finish(cancelled: false)
    }

    static func runStage(_ stage: AnalysisStage, plan: [AnalyzerDescriptor], ctx: AnalysisContext, detail: Locked<[String: Double]>?) {
        ctx.currentStage = stage
        for d in plan where d.stage == stage {
            if ctx.isCancelled { return }
            ctx.analyzerID = d.id
            let t0 = DispatchTime.now().uptimeNanoseconds
            Trace.interval("analysis.analyzer") { d.run(ctx) }
            if let detail { detail.withLock { $0[d.id] = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1e9 } }
        }
        ctx.analyzerID = ""
    }

    // MARK: Recursive descent (the `disassembly` analyzer)

    /// Full runs: descend the seeds in parallel rounds. Inputs are sorted and results merged in
    /// address order, so every run produces the same functions, references and commit sequence.
    /// Partial runs: descend `seeds` plus the existing functions in scope.
    func descend(_ ctx: AnalysisContext, seeds: [Address]) {
        let image = program.image
        let cancel = ctx.cancel
        let config = ctx.descentConfig
        let stubAddrs = ctx.stubAddresses
        let existing = ctx.existing
        var pending = seeds
        if !ctx.isFullRun {
            for f in program.functions() where f.kind == .normal && scope.overlaps(f) && ctx.plannedIDs.contains("disassembly") {
                ctx.replacedFunctions[f.address] = f
                pending.append(f.address)
            }
            pending = Array(Set(pending)).sorted()
        }
        ctx.known.formUnion(pending)
        ctx.known.formUnion(stubAddrs)
        ctx.descended = true
        // Publish a small, navigable batch before a large first pass monopolizes the workers.
        if ctx.isFullRun, pending.count > 4096 {
            let functionSeeds = Set(seeds)
            let entries = image.entryPoints.map(\.address) + image.functionStarts.prefix(64)
            let first = Set(entries.filter(functionSeeds.contains))
            if !first.isEmpty {
                let results = analyzeBatch(first.sorted(), known: ctx.known, noReturn: ctx.noReturn, cancel: cancel, config: config)
                let calls = Set(results.flatMap { $0.function.callees })
                    .filter { image.isExecutable($0) && !stubAddrs.contains($0) }
                ctx.known.formUnion(calls)
                for r in results { ctx.results[r.function.address] = r }
                for t in applyModeSwitches(results) { ctx.results[t] = nil }
                ctx.commit(results.map(\.function))
                pending = functionSeeds.union(calls).subtracting(ctx.results.keys).sorted()
            }
        }
        var round = 0
        var settled = false
        let maxRounds = config.maxRounds
        while !pending.isEmpty, round < maxRounds {
            if cancel.isCancelled { return }
            round += 1
            let results = analyzeBatch(pending, known: ctx.known, noReturn: ctx.noReturn, cancel: cancel, config: config)
            var next = Set<Address>()
            for r in results {
                ctx.results[r.function.address] = r
                for c in r.function.callees where image.isExecutable(c) && ctx.results[c] == nil && !stubAddrs.contains(c) && !existing.contains(c) {
                    next.insert(c)
                }
            }
            // Targets of BLX run in the other instruction set: decode them again in that mode.
            for t in applyModeSwitches(results) where !stubAddrs.contains(t) {
                ctx.results[t] = nil
                next.insert(t)
            }
            next.subtract(ctx.results.keys)
            ctx.known.formUnion(next)
            ctx.commit(results.map(\.function))
            pending = next.sorted()
            // Once descent settles, analyzers that seed from descent results get one more round.
            if pending.isEmpty, !settled {
                settled = true
                var more = Set<Address>()
                for hook in ctx.onDescentSettled { more.formUnion(hook(ctx)) }
                pending = more.filter { ctx.results[$0] == nil && !stubAddrs.contains($0) && !existing.contains($0) }.sorted()
                ctx.known.formUnion(pending)
            }
            if ctx.isFullRun { ctx.status(.functions, min(0.6, 0.05 + 0.08 * Double(round)), "round \(round): \(ctx.results.count) functions") }
        }
        for hook in ctx.onDescentFinished { hook(ctx) }
    }

    /// Re-descend the existing normal functions in scope without seeds (one-shot runs of
    /// analyzers that need descent results).
    func redescendExisting(_ ctx: AnalysisContext) {
        let fns = program.functions().filter { $0.kind == .normal && scope.overlaps($0) }
        for f in fns { ctx.replacedFunctions[f.address] = f }
        if ctx.known.isEmpty { ctx.known = Set(program.functionAddresses()) }
        let out = analyzeBatch(fns.map(\.address), known: ctx.known, noReturn: ctx.noReturn, cancel: ctx.cancel, config: ctx.descentConfig)
        var committed: [FunctionInfo] = []
        for (old, r) in zip(fns, out) {
            var r = r
            r.function.isNoReturn = old.isNoReturn
            ctx.results[r.function.address] = r
            committed.append(r.function)
        }
        ctx.commit(committed)
        ctx.descended = true
    }

    /// Non-returning propagation: a function with no reachable return or tail exit is noreturn.
    func propagateNoReturn(_ ctx: AnalysisContext, iterations: Int) {
        ctx.ensureResults()
        for _ in 0..<iterations {
            var newly: [Address] = []
            for (a, r) in ctx.results where !ctx.noReturn.contains(a) && !r.reachesExit { newly.append(a) }
            guard !newly.isEmpty else { break }
            newly.sort()
            ctx.noReturn.formUnion(newly)
            let newlySet = Set(newly)
            let affected = ctx.results.values.filter { r in r.function.callees.contains(where: newlySet.contains) }.map(\.function.address).sorted()
            let redo = analyzeBatch(affected, known: ctx.known, noReturn: ctx.noReturn, cancel: ctx.cancel, config: ctx.descentConfig)
            if ctx.isCancelled { return }
            for r in redo { ctx.results[r.function.address] = r }
            var fns = redo.map(\.function)
            for a in newly { if var f = ctx.results[a]?.function { f.isNoReturn = true; ctx.results[a]?.function = f; fns.append(f) } }
            ctx.commit(fns)
        }
    }

    func lengthsForStub(_ len: Int) -> [UInt8] {
        let n = max(1, len)
        let insn = program.image.architecture == .x86_64 || program.image.architecture == .x86 ? n : 4
        return Array(repeating: UInt8(insn), count: max(1, n / insn))
    }

    /// Analyse a function added by the user (Edit.defineFunction).
    func analyzeAdditionalFunction(at addr: Address) {
        let fns = program.functions()
        let known = Set(fns.map { $0.address }).union([addr])
        let nr = Set(fns.filter { $0.isNoReturn }.map { $0.address })
        let res = analyzeBatch([addr], known: known, noReturn: nr, cancel: CancellationFlag(), priority: .normal)
        program.commitFunctions(res.map(\.function))
    }

    // MARK: Per-function recursive descent

    /// Recursive-descent settings (the `disassembly` and `constant-references` analyzers).
    struct DescentConfig: Sendable {
        var maxInstructions = 100_000
        var maxRounds = 64
        /// Record references found by constant propagation over operands.
        var constantReferences = true
    }

    struct FunctionResult: Sendable {
        var function: FunctionInfo
        var refs: [XRef]
        var reachesExit: Bool
        /// 32-bit ARM: call targets reached through a mode-switching call (BLX), with the
        /// `TMode` value the target runs in.
        var modeSwitches: [(target: Address, mode: UInt32)] = []
    }

    /// Records mode switches found by a round in the image's context map. Returns the targets
    /// whose mode changed (engine pools are reset so new engines decode them in the new mode).
    func applyModeSwitches(_ results: [FunctionResult]) -> Set<Address> {
        let image = program.image
        guard image.architecture == .arm else { return [] }
        var changed = Set<Address>()
        for r in results {
            for s in r.modeSwitches where image.processorContext.set("TMode", s.mode, from: s.target) { changed.insert(s.target) }
        }
        if !changed.isEmpty { EnginePool.resetPools(owner: image) }
        return changed
    }

    /// Analyse `addrs` on all workers. Workers claim small chunks from a shared cursor
    /// (function sizes are heavily skewed) and write results into their own slots. Results come
    /// back in `addrs` order.
    ///
    /// AArch64 workers decode natively and hold no engine; an instruction the native decoder
    /// does not cover borrows a pooled engine for that one instruction. Other architectures:
    /// each worker borrows one engine and hands it back early when a higher-priority borrower
    /// (the UI, a tool) is waiting, then re-borrows.
    func analyzeBatch(_ addrs: [Address], known: Set<Address>, noReturn: Set<Address>,
                      cancel: CancellationFlag, priority: EnginePool.Priority = .background,
                      config: DescentConfig = DescentConfig()) -> [FunctionResult] {
        guard !addrs.isEmpty else { return [] }
        let image = program.image
        let pool = program.engines
        let data = program.definedData
        let slots = ResultSlots<FunctionResult>(count: addrs.count)
        // Small chunks balance skew; a floor keeps the shared cursor off the hot path.
        let grain = max(1, min(16, addrs.count / (Parallel.batchWorkers * 8)))
        let queue = WorkQueue(count: addrs.count, grain: grain)
        if let registers = program.nativeAArch64Registers {
            let workers = max(1, min(maxWorkers ?? Parallel.batchWorkers, (addrs.count + grain - 1) / grain))
            Trace.interval("analysis.batch") {
                Parallel.run(workers: workers) { _ in
                    var decoder = NativeAnalysisDecoder(native: AArch64RawDecoder(registers: AArch64Registers(copying: registers)), image: image,
                                                        pool: pool, priority: priority)
                    var tracker = RawConstantTracker(arch: registers.arch, image: image)
                    while !cancel.isCancelled, let r = queue.claim() {
                        for i in r {
                            slots[i] = Analyzer.analyzeFunction(addrs[i], decoder: &decoder, image: image, known: known,
                                                                noReturn: noReturn, data: data, tracker: &tracker, config: config)
                        }
                    }
                }
            }
            return slots.collect()
        }
        let workers = max(1, min(maxWorkers ?? Parallel.batchWorkers, pool.maxEngines, (addrs.count + grain - 1) / grain))
        Trace.interval("analysis.batch") {
            Parallel.run(workers: workers) { _ in
                while !queue.isExhausted, !cancel.isCancelled {
                    // An engine that cannot be created (bad spec) fails every retry: stop.
                    guard (try? pool.withEngine(priority: priority, { (engine: SleighEngine) -> Void in
                        var tracker = RawConstantTracker(engine: engine, image: image)
                        var decoder = SleighAnalysisDecoder(engine: engine, image: image)
                        while let r = queue.claim() {
                            for i in r {
                                slots[i] = Analyzer.analyzeFunction(addrs[i], decoder: &decoder, image: image, known: known,
                                                                    noReturn: noReturn, data: data, tracker: &tracker, config: config)
                            }
                            if cancel.isCancelled || pool.hasWaiters(above: priority) { break }
                        }
                    })) != nil else { break }
                }
            }
        }
        return slots.collect()
    }

    static func analyzeFunction(_ entry: Address, engine: SleighEngine, image: LoadedImage, known: Set<Address>, noReturn: Set<Address>,
                                data: DefinedDataIndex = .empty) -> FunctionResult {
        var tracker = RawConstantTracker(engine: engine, image: image)
        var decoder = SleighAnalysisDecoder(engine: engine, image: image)
        return analyzeFunction(entry, decoder: &decoder, image: image, known: known, noReturn: noReturn, data: data, tracker: &tracker)
    }

    static func analyzeFunction<D: AnalysisDecoder>(_ entry: Address, decoder: inout D, image: LoadedImage, known: Set<Address>,
                                                    noReturn: Set<Address>, data: DefinedDataIndex = .empty,
                                                    tracker cp: inout RawConstantTracker,
                                                    config: DescentConfig = DescentConfig()) -> FunctionResult {
        // Code never runs through defined data (`DefinedData.swift`): a branch into it is not
        // followed and descent stops where data begins.
        func isCode(_ a: Address) -> Bool { image.isExecutable(a) && !data.contains(a) }
        var blocks: [Address: BasicBlock] = [:]
        var visited = Set<Address>()
        var work: [Address] = [entry]
        var blockStarts = Set<Address>([entry])
        // Native exception handlers (landing pads, `__except` bodies) are reached only through
        // the unwinder: descend them as extra roots of the function that owns them.
        if let pads = image.exceptionTables.descentRoots[entry] {
            for p in pads.reversed() where isCode(p) && blockStarts.insert(p).inserted { work.insert(p, at: 0) }
        }
        var callees = Set<Address>()
        var refs: [XRef] = []
        var reachesExit = false
        var hasIndirect = false
        var total = 0
        let maxInstructions = config.maxInstructions
        let constantReferences = config.constantReferences
        // 32-bit ARM: BLX sets the Thumb state (TB / ISAModeSwitch) before the call; its target
        // runs in the other mode.
        let modeSwitchRegisters = decoder.modeSwitchRegisters
        var modeSwitches: [(target: Address, mode: UInt32)] = []

        while let start = work.popLast() {
            if visited.contains(start) { continue }
            var lengths: [UInt8] = []
            var succ: [Address] = []
            var a = start
            cp.reset()
            blockLoop: while total < maxInstructions {
                if a != start && (blockStarts.contains(a) || visited.contains(a)) { succ.append(a); break }
                if a != entry && a != start && known.contains(a) { succ.append(a); reachesExit = true; break } // fell into next function
                guard isCode(a) else { break }
                // Decode in place (no allocation); the closure returns the flow facts we need.
                let constSpace = decoder.constSpace
                guard let (length, flow, target, switchMode, indirect) = decoder.withRawInstruction(at: a, { insn -> (Int, FlowKind, Address?, UInt32?, (Address, UInt32)?) in
                    if constantReferences { cp.process(insn, refs: &refs) }
                    let m = insn.flow == .call && !modeSwitchRegisters.isEmpty
                        ? Self.modeSwitch(insn, registers: modeSwitchRegisters, constSpace: constSpace) : nil
                    // `bx rN` / `blx rN` with a tracked constant: the Thumb bit of rN picks the
                    // target's mode (BXWritePC copies it into TB / ISAModeSwitch).
                    var ind: (Address, UInt32)?
                    if !modeSwitchRegisters.isEmpty, insn.flow == .indirectCall || insn.flow == .indirectJump, let t = cp.indirectTarget {
                        for r in modeSwitchRegisters { if let mode = cp.values[r] { ind = (t, UInt32(truncatingIfNeeded: mode & 1)); break } }
                    }
                    return (insn.length, insn.flow, insn.target, m, ind)
                }) else { break }
                if let (t, mode) = indirect, isCode(t) {
                    callees.insert(t)
                    if image.processorContext.value("TMode", at: t) != mode { modeSwitches.append((t, mode)) }
                }
                visited.insert(a)
                lengths.append(UInt8(clamping: length))
                total += 1
                let next = a + UInt64(length)
                // Flow the loader knows and SLEIGH cannot see: managed switch tables and
                // exception handlers (ManagedImage.swift).
                if let extra = image.managed?.extraFlow[a] {
                    for t in extra.targets where isCode(t) {
                        if extra.isBranch { succ.append(t); refs.append(XRef(from: a, to: t, kind: .jump)) }
                        if !blockStarts.contains(t) { blockStarts.insert(t); work.append(t) }
                    }
                }
                switch flow {
                case .fallthrough:
                    a = next
                case .call:
                    if let t = target {
                        refs.append(XRef(from: a, to: t, kind: .call))
                        if isCode(t) { callees.insert(t) }
                        if let mode = switchMode,
                           let here = image.processorContext.value("TMode", at: a), here != mode {
                            modeSwitches.append((t, mode))
                        }
                        if noReturn.contains(t) { break blockLoop }
                    }
                    a = next
                case .indirectCall:
                    a = next
                case .jump:
                    if let t = target {
                        if t != entry && known.contains(t) {
                            refs.append(XRef(from: a, to: t, kind: .jump))
                            callees.insert(t)
                            if !noReturn.contains(t) { reachesExit = true }
                        } else if isCode(t) {
                            refs.append(XRef(from: a, to: t, kind: .jump))
                            succ.append(t)
                            if !blockStarts.contains(t) { blockStarts.insert(t); work.append(t) }
                        }
                    }
                    break blockLoop
                case .conditionalJump:
                    if let t = target, isCode(t) {
                        refs.append(XRef(from: a, to: t, kind: .jump))
                        succ.append(t)
                        if t != entry && known.contains(t) { callees.insert(t); reachesExit = true }
                        else if !blockStarts.contains(t) { blockStarts.insert(t); work.append(t) }
                    }
                    succ.append(next)
                    if !blockStarts.contains(next) { blockStarts.insert(next); work.append(next) }
                    break blockLoop
                case .indirectJump:
                    hasIndirect = true
                    reachesExit = true // switch tables / tail calls through registers: assume they can exit
                    break blockLoop
                case .return:
                    reachesExit = true
                    break blockLoop
                case .conditionalReturn:
                    reachesExit = true
                    a = next
                case .invalid:
                    break blockLoop
                }
            }
            if !lengths.isEmpty {
                blocks[start] = BasicBlock(start: start, lengths: lengths, successors: succ)
            }
        }
        // Split blocks that were entered mid-way (a jump into an already decoded block).
        let sortedStarts = blockStarts.sorted()
        var final: [BasicBlock] = []
        final.reserveCapacity(blocks.count)
        for b in blocks.values.sorted(by: { $0.start < $1.start }) {
            var cur = BasicBlock(start: b.start, lengths: [], successors: [])
            var addr = b.start
            for l in b.lengths {
                if addr != cur.start, sortedStarts.binarySearchContains(addr) {
                    cur.successors = [addr]
                    final.append(cur)
                    cur = BasicBlock(start: addr, lengths: [], successors: [])
                }
                cur.lengths.append(l)
                addr += UInt64(l)
            }
            cur.successors = b.successors
            final.append(cur)
        }
        let fn = FunctionInfo(address: entry, kind: .normal, blocks: final, callees: callees.sorted(),
                              isNoReturn: false, hasIndirectJumps: hasIndirect, importName: nil)
        return FunctionResult(function: fn, refs: refs, reachesExit: reachesExit || final.isEmpty, modeSwitches: modeSwitches)
    }

    /// The constant a call instruction copies into the Thumb-state register before calling
    /// (ARM `blx label` → 1, Thumb `blx label` → 0), if any.
    static func modeSwitch(_ insn: Instruction, registers: [Varnode], engine: SleighEngine) -> UInt32? {
        for op in insn.pcode where op.opcode == .copy {
            guard let out = op.output, registers.contains(where: { $0.space == out.space && $0.offset == out.offset }),
                  let src = op.inputs.first, engine.isConstSpace(src.space) else { continue }
            return UInt32(truncatingIfNeeded: src.offset & 1)
        }
        return nil
    }

    /// `modeSwitch` over a raw (in-place) instruction.
    static func modeSwitch(_ insn: RawInstruction, registers: [Varnode], constSpace: Int32) -> UInt32? {
        for op in insn.ops where op.opcode == .copy {
            guard op.hasOutput, registers.contains(where: { $0.space == op.output.space && $0.offset == op.output.offset }),
                  op.inputCount > 0 else { continue }
            let src = insn.input(op, 0)
            guard src.space == constSpace else { continue }
            return UInt32(truncatingIfNeeded: src.offset & 1)
        }
        return nil
    }
}

/// Wall and CPU time of each analysis stage (also emitted as signpost intervals).
public struct AnalysisProfile: Sendable, Codable {
    public struct Stage: Sendable, Codable {
        public var name: String
        public var wall: Double
        public var cpu: Double
        /// Wall time of sub-stages that ran concurrently inside this stage.
        public var detail: [String: Double]
    }
    public var stages: [Stage]
    public var wall: Double
    public var cpu: Double
    public var cancelled: Bool
}

/// Cooperative cancellation shared with worker threads (which have no current `Task`).
final class CancellationFlag: Sendable {
    private let flag = Atomic<Bool>(false)
    func cancel() { flag.store(true, ordering: .relaxed) }
    var isCancelled: Bool { flag.load(ordering: .relaxed) }
}

struct PhaseClock {
    private var stages: [AnalysisProfile.Stage] = []
    private let start: (wall: Double, cpu: Double)
    private var last: (wall: Double, cpu: Double)
    private var signpost: OSSignpostIntervalState

    init() {
        start = PhaseClock.now()
        last = start
        signpost = Trace.signposter.beginInterval("analysis.stage")
    }

    static func now() -> (wall: Double, cpu: Double) {
        var ru = rusage()
        getrusage(RUSAGE_SELF, &ru)
        let cpu = Double(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) + Double(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1e6
        return (Double(DispatchTime.now().uptimeNanoseconds) / 1e9, cpu)
    }

    mutating func mark(_ name: String, detail: [String: Double] = [:]) {
        let t = PhaseClock.now()
        stages.append(.init(name: name, wall: t.wall - last.wall, cpu: t.cpu - last.cpu, detail: detail))
        Trace.signposter.endInterval("analysis.stage", signpost, "\(name, privacy: .public)")
        signpost = Trace.signposter.beginInterval("analysis.stage")
        last = t
    }

    func finish(cancelled: Bool) -> AnalysisProfile {
        Trace.signposter.endInterval("analysis.stage", signpost)
        let t = PhaseClock.now()
        return AnalysisProfile(stages: stages, wall: t.wall - start.wall, cpu: t.cpu - start.cpu, cancelled: cancelled)
    }
}

extension Array where Element == Address {
    func binarySearchContains(_ v: Address) -> Bool {
        var lo = 0, hi = count
        while lo < hi {
            let mid = (lo + hi) / 2
            if self[mid] < v { lo = mid + 1 } else { hi = mid }
        }
        return lo < count && self[lo] == v
    }
}

// MARK: Instruction decoding for analysis

/// Where recursive descent gets its instructions: a borrowed SLEIGH engine, or the native
/// AArch64 decoder with per-instruction SLEIGH fallback. Not shared between threads.
protocol AnalysisDecoder {
    /// Decode the instruction at `address` in place and pass it to `body`; nil when unmapped or
    /// undecodable.
    mutating func withRawInstruction<R>(at address: Address, _ body: (RawInstruction) -> R) -> R?
    /// 32-bit ARM with a Thumb context map: the registers BLX writes the target mode into.
    var modeSwitchRegisters: [Varnode] { get }
    var constSpace: Int32 { get }
}

struct SleighAnalysisDecoder: AnalysisDecoder {
    let engine: SleighEngine
    let modeSwitchRegisters: [Varnode]
    let constSpace: Int32

    init(engine: SleighEngine, image: LoadedImage) {
        self.engine = engine
        modeSwitchRegisters = image.architecture == .arm && !image.processorContext.isEmpty
            ? ["TB", "ISAModeSwitch"].compactMap { engine.registerVarnode(named: $0) } : []
        constSpace = engine.spaces.first { $0.kind == .constant }?.index ?? Int32.min
    }

    @inline(__always)
    mutating func withRawInstruction<R>(at address: Address, _ body: (RawInstruction) -> R) -> R? {
        engine.withRawInstruction(at: address, body)
    }
}

/// Native AArch64 decoding; an instruction it does not cover borrows a pooled SLEIGH engine for
/// that instruction alone, so analysis needs one engine instead of one per worker.
struct NativeAnalysisDecoder: AnalysisDecoder {
    let native: AArch64RawDecoder
    let image: LoadedImage
    let pool: EnginePool
    let priority: EnginePool.Priority
    var modeSwitchRegisters: [Varnode] { [] }
    var constSpace: Int32 { native.registers.constSpace }

    @inline(__always)
    mutating func withRawInstruction<R>(at address: Address, _ body: (RawInstruction) -> R) -> R? {
        if address & 3 == 0, let b = image.bytes(at: address, count: 4),
           let r = native.withRawInstruction(word: UInt32(littleEndian: b.loadUnaligned(as: UInt32.self)), at: address, body) {
            return r
        }
        // Unmapped, misaligned or not covered natively: SLEIGH decides (same result as before).
        return (try? pool.withEngine(priority: priority) { $0.withRawInstruction(at: address, body) }) ?? nil
    }
}
