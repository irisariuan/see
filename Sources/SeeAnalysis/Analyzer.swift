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

    public init(program: Program, maxWorkers: Int? = nil) {
        self.program = program
        self.maxWorkers = maxWorkers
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
    ]

    static func isNoReturn(importName: String) -> Bool {
        let n = Demangler.stripUnderscore(importName)
        return noReturnImports.contains(n) || noReturnImports.contains(importName)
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

    /// Run auto-analysis off the caller's executor. Cancelling the task stops the analysis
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
        var clock = PhaseClock()
        let start = Date()
        func status(_ phase: AnalysisPhase, _ fraction: Double, _ msg: String) {
            program.setStatus(AnalysisStatus(phase: phase, fraction: fraction, message: msg,
                                             functionCount: program.functionCount, elapsed: Date().timeIntervalSince(start)))
        }
        func cancelled() -> AnalysisProfile {
            status(.failed, 1, "analysis cancelled: \(program.functionCount) functions so far")
            return clock.finish(cancelled: true)
        }
        // AArch64 decodes natively (one engine, created here, serves the register table and the
        // rare instructions the native decoder leaves to SLEIGH). Other architectures decode
        // with one engine per worker, built in parallel in the background while seeding runs.
        program.engines.prewarm(program.decodesAArch64Natively ? 1 : maxWorkers ?? Parallel.batchWorkers)
        status(.seeding, 0.02, "seeding from symbols, function starts and metadata")
        let image = program.image

        // Names from metadata and symbols
        var names: [Address: NamedAddress] = [:]
        var functionSeeds = Set<Address>()
        for s in image.symbols {
            let isCode = image.section(containing: s.address)?.kind == .code
            names[s.address] = NamedAddress(address: s.address, name: s.name, displayName: Demangler.displayName(s.name),
                                            source: .symbolTable, isFunction: isCode)
            if isCode { functionSeeds.insert(s.address) }
        }
        for c in image.objc.classes {
            for m in c.methods where image.isExecutable(m.implementation) {
                let n = c.displayName(m)
                if names[m.implementation]?.source != .symbolTable {
                    names[m.implementation] = NamedAddress(address: m.implementation, name: n, displayName: n, source: .objc, isFunction: true)
                }
                functionSeeds.insert(m.implementation)
            }
        }
        MetadataNaming.seed(image: image, names: &names, functionSeeds: &functionSeeds)
        for e in image.entryPoints {
            if names[e.address] == nil { names[e.address] = NamedAddress(address: e.address, name: e.name, displayName: e.name, source: .entry, isFunction: true) }
            functionSeeds.insert(e.address)
        }
        functionSeeds.formUnion(image.functionStarts.filter { image.isExecutable($0) })
        let blockLiterals = Blocks.seed(image: image, functionSeeds: &functionSeeds)

        // Import stubs become pseudo-functions; pointer slots become data names.
        var stubFunctions: [FunctionInfo] = []
        var stubAddrs = Set<Address>()
        for imp in image.imports {
            let display = Demangler.displayName(imp.name)
            switch imp.site {
            case .stub:
                names[imp.address] = NamedAddress(address: imp.address, name: imp.name, displayName: display, source: .importStub, isFunction: true)
                stubAddrs.insert(imp.address)
                let len = image.sections.first { $0.range.contains(imp.address) }.map { Int($0.reserved2) } ?? 4
                stubFunctions.append(FunctionInfo(address: imp.address, kind: .importStub,
                                                  blocks: [BasicBlock(start: imp.address, lengths: lengthsForStub(len), successors: [])],
                                                  callees: [], isNoReturn: Analyzer.isNoReturn(importName: imp.name),
                                                  hasIndirectJumps: true, importName: imp.name))
            case .pointer:
                if names[imp.address] == nil {
                    names[imp.address] = NamedAddress(address: imp.address, name: "ptr_" + imp.name, displayName: "→" + display,
                                                      source: .importStub, isFunction: false)
                }
            }
        }
        // Selector stubs: "objc_msgSend$sel" (the linker's own name) unless the symbol table has one.
        for stub in ObjCStubs.scan(image) {
            if names[stub.address] == nil {
                names[stub.address] = NamedAddress(address: stub.address, name: stub.name, displayName: stub.name, source: .objc, isFunction: true)
            }
            functionSeeds.insert(stub.address)
        }
        for (slot, sel) in image.objc.selectorRefs where names[slot] == nil {
            names[slot] = NamedAddress(address: slot, name: "selRef_" + sel, displayName: "@selector(\(sel))", source: .objc, isFunction: false)
        }
        for (slot, cls) in image.objc.classRefs where names[slot] == nil {
            names[slot] = NamedAddress(address: slot, name: "classRef_" + cls, displayName: "&OBJC_CLASS_\(cls)", source: .objc, isFunction: false)
        }
        program.commitAutoNames(names)
        program.commitFunctions(stubFunctions)
        functionSeeds.subtract(stubAddrs)
        clock.mark("seed")
        if cancel.isCancelled { return cancelled() }

        // Recursive descent in parallel rounds. Inputs are sorted and results merged in address
        // order, so every run produces the same functions, references and commit sequence.
        status(.functions, 0.05, "disassembling \(functionSeeds.count) seed functions")
        var noReturn = Set(stubFunctions.filter { $0.isNoReturn }.map { $0.address })
        var known = functionSeeds.union(stubAddrs)
        var pending = functionSeeds.sorted()
        var all: [Address: FunctionResult] = [:]
        all.reserveCapacity(functionSeeds.count * 2)
        // Publish a small, navigable batch before a large first pass monopolizes the workers.
        if pending.count > 4096 {
            let entries = image.entryPoints.map(\.address) + image.functionStarts.prefix(64)
            let first = Set(entries.filter(functionSeeds.contains))
            if !first.isEmpty {
                let results = analyzeBatch(first.sorted(), known: known, noReturn: noReturn, cancel: cancel)
                let calls = Set(results.flatMap { $0.function.callees })
                    .filter { image.isExecutable($0) && !stubAddrs.contains($0) }
                known.formUnion(calls)
                for r in results { all[r.function.address] = r }
                for t in applyModeSwitches(results) { all[t] = nil }
                program.commitFunctions(results.map(\.function))
                pending = functionSeeds.union(calls).subtracting(all.keys).sorted()
            }
        }
        var round = 0
        var blocksScanned = false
        while !pending.isEmpty, round < 64 {
            if cancel.isCancelled { return cancelled() }
            round += 1
            let results = analyzeBatch(pending, known: known, noReturn: noReturn, cancel: cancel)
            var next = Set<Address>()
            for r in results {
                all[r.function.address] = r
                for c in r.function.callees where image.isExecutable(c) && all[c] == nil && !stubAddrs.contains(c) { next.insert(c) }
            }
            // Targets of BLX run in the other instruction set: decode them again in that mode.
            for t in applyModeSwitches(results) where !stubAddrs.contains(t) {
                all[t] = nil
                next.insert(t)
            }
            next.subtract(all.keys)
            known.formUnion(next)
            program.commitFunctions(results.map(\.function))
            pending = next.sorted()
            // Once descent settles, invoke functions of stack blocks seed one more round.
            if pending.isEmpty, !blocksScanned {
                blocksScanned = true
                pending = Blocks.stackBlockInvokes(image: image, results: all.values).filter { all[$0] == nil && !stubAddrs.contains($0) }.sorted()
                known.formUnion(pending)
            }
            status(.functions, min(0.6, 0.05 + 0.08 * Double(round)), "round \(round): \(all.count) functions")
        }
        Blocks.name(program: program, globals: blockLiterals, results: all)
        clock.mark("descent")
        if cancel.isCancelled { return cancelled() }

        // Non-returning propagation: a function with no reachable return or tail exit is noreturn.
        status(.references, 0.65, "propagating non-returning functions")
        for _ in 0..<4 {
            var newly: [Address] = []
            for (a, r) in all where !noReturn.contains(a) && !r.reachesExit { newly.append(a) }
            guard !newly.isEmpty else { break }
            newly.sort()
            noReturn.formUnion(newly)
            let newlySet = Set(newly)
            let affected = all.values.filter { r in r.function.callees.contains(where: newlySet.contains) }.map(\.function.address).sorted()
            let redo = analyzeBatch(affected, known: known, noReturn: noReturn, cancel: cancel)
            if cancel.isCancelled { return cancelled() }
            for r in redo { all[r.function.address] = r }
            var fns = redo.map(\.function)
            for a in newly { if var f = all[a]?.function { f.isNoReturn = true; all[a]?.function = f; fns.append(f) } }
            program.commitFunctions(fns)
        }
        clock.mark("noreturn")

        // References and strings are independent: index the references while strings are found.
        status(.strings, 0.8, "indexing references and finding strings")
        let order = all.keys.sorted()
        var refCount = 0
        for a in order { refCount += all[a]!.refs.count }
        var refs: [XRef] = []
        refs.reserveCapacity(refCount)
        for a in order { refs.append(contentsOf: all[a]!.refs) }
        let prog = self.program
        let strs = Locked<[StringLiteral]>([])
        let strNames = Locked<[NamedAddress]>([])
        let stageTimes = Locked<[String: Double]>([:])
        let sharedRefs = refs
        Parallel.run(workers: 2) { task in
            let t0 = DispatchTime.now().uptimeNanoseconds
            if task == 0 {
                prog.commitXRefs(sharedRefs)
                stageTimes.withLock { $0["xrefs"] = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1e9 }
            } else {
                let found = Trace.interval("analysis.strings") { StringFinder.find(in: image) }
                let labels = StringFinder.labels(for: found)
                var named: [NamedAddress] = []
                named.reserveCapacity(found.count)
                for (s, l) in zip(found, labels) { named.append(NamedAddress(address: s.address, name: l, displayName: l, source: .auto, isFunction: false)) }
                strs.withLock { $0 = found }
                strNames.withLock { $0 = named }
                stageTimes.withLock { $0["strings"] = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1e9 }
            }
        }
        let found = strs.withLock { $0 }
        program.commitStrings(found)
        program.addAutoNames(strNames.withLock { $0 })
        clock.mark("xrefs+strings", detail: stageTimes.withLock { $0 })

        for pass in Self.postAnalysisPasses.withLock({ $0 }) {
            if cancel.isCancelled { return cancelled() }
            status(.strings, 0.95, pass.message)
            pass.body(program)
            clock.mark(pass.name)
        }

        status(.complete, 1, "analysis complete: \(program.functionCount) functions, \(refs.count) references, \(found.count) strings")
        return clock.finish(cancelled: false)
    }

    private func lengthsForStub(_ len: Int) -> [UInt8] {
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
    private func applyModeSwitches(_ results: [FunctionResult]) -> Set<Address> {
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
    private func analyzeBatch(_ addrs: [Address], known: Set<Address>, noReturn: Set<Address>,
                              cancel: CancellationFlag, priority: EnginePool.Priority = .background) -> [FunctionResult] {
        guard !addrs.isEmpty else { return [] }
        let image = program.image
        let pool = program.engines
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
                                                                noReturn: noReturn, tracker: &tracker)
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
                    _ = try? pool.withEngine(priority: priority) { engine in
                        var tracker = RawConstantTracker(engine: engine, image: image)
                        var decoder = SleighAnalysisDecoder(engine: engine, image: image)
                        while let r = queue.claim() {
                            for i in r {
                                slots[i] = Analyzer.analyzeFunction(addrs[i], decoder: &decoder, image: image, known: known,
                                                                    noReturn: noReturn, tracker: &tracker)
                            }
                            if cancel.isCancelled || pool.hasWaiters(above: priority) { break }
                        }
                    }
                }
            }
        }
        return slots.collect()
    }

    static func analyzeFunction(_ entry: Address, engine: SleighEngine, image: LoadedImage, known: Set<Address>, noReturn: Set<Address>) -> FunctionResult {
        var tracker = RawConstantTracker(engine: engine, image: image)
        var decoder = SleighAnalysisDecoder(engine: engine, image: image)
        return analyzeFunction(entry, decoder: &decoder, image: image, known: known, noReturn: noReturn, tracker: &tracker)
    }

    static func analyzeFunction<D: AnalysisDecoder>(_ entry: Address, decoder: inout D, image: LoadedImage, known: Set<Address>,
                                                    noReturn: Set<Address>, tracker cp: inout RawConstantTracker) -> FunctionResult {
        var blocks: [Address: BasicBlock] = [:]
        var visited = Set<Address>()
        var work: [Address] = [entry]
        var blockStarts = Set<Address>([entry])
        var callees = Set<Address>()
        var refs: [XRef] = []
        var reachesExit = false
        var hasIndirect = false
        var total = 0
        let maxInstructions = 100_000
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
                guard image.isExecutable(a) else { break }
                // Decode in place (no allocation); the closure returns the flow facts we need.
                let constSpace = decoder.constSpace
                guard let (length, flow, target, switchMode) = decoder.withRawInstruction(at: a, { insn -> (Int, FlowKind, Address?, UInt32?) in
                    cp.process(insn, refs: &refs)
                    let m = insn.flow == .call && !modeSwitchRegisters.isEmpty
                        ? Self.modeSwitch(insn, registers: modeSwitchRegisters, constSpace: constSpace) : nil
                    return (insn.length, insn.flow, insn.target, m)
                }) else { break }
                visited.insert(a)
                lengths.append(UInt8(clamping: length))
                total += 1
                let next = a + UInt64(length)
                switch flow {
                case .fallthrough:
                    a = next
                case .call:
                    if let t = target {
                        refs.append(XRef(from: a, to: t, kind: .call))
                        if image.isExecutable(t) { callees.insert(t) }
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
                        } else if image.isExecutable(t) {
                            refs.append(XRef(from: a, to: t, kind: .jump))
                            succ.append(t)
                            if !blockStarts.contains(t) { blockStarts.insert(t); work.append(t) }
                        }
                    }
                    break blockLoop
                case .conditionalJump:
                    if let t = target, image.isExecutable(t) {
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
