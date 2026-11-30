public import SeeCore
import SeeLoaders
import SeeSleigh
import Foundation
import Synchronization

/// Auto-analysis, ported in spirit from Ghidra's analyzer set (entry/symbol seeding, function
/// starts, recursive descent, non-returning propagation, operand/constant references, strings)
/// but restructured for parallelism: each round decodes many functions concurrently, one native
/// engine per core, and only short critical sections touch shared state.
public struct Analyzer: Sendable {
    public let program: Program

    public init(program: Program) { self.program = program }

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

    public func run() {
        let start = Date()
        func status(_ phase: AnalysisPhase, _ fraction: Double, _ msg: String) {
            program.setStatus(AnalysisStatus(phase: phase, fraction: fraction, message: msg,
                                             functionCount: program.functionCount, elapsed: Date().timeIntervalSince(start)))
        }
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
        for (slot, sel) in image.objc.selectorRefs where names[slot] == nil {
            names[slot] = NamedAddress(address: slot, name: "selRef_" + sel, displayName: "@selector(\(sel))", source: .objc, isFunction: false)
        }
        for (slot, cls) in image.objc.classRefs where names[slot] == nil {
            names[slot] = NamedAddress(address: slot, name: "classRef_" + cls, displayName: "&OBJC_CLASS_\(cls)", source: .objc, isFunction: false)
        }
        program.commitAutoNames(names)
        program.commitFunctions(stubFunctions)
        functionSeeds.subtract(stubAddrs)

        // Recursive descent in parallel rounds
        status(.functions, 0.05, "disassembling \(functionSeeds.count) seed functions")
        let noReturn = Mutex(Set(stubFunctions.filter { $0.isNoReturn }.map { $0.address }))
        let known = Mutex(functionSeeds.union(stubAddrs))
        var pending = Array(functionSeeds)
        var all: [Address: FunctionResult] = [:]
        // Publish a small, navigable batch before a large first pass monopolizes the workers.
        if pending.count > 4096 {
            let entries = image.entryPoints.map(\.address) + image.functionStarts.prefix(64)
            let first = Set(entries.filter(functionSeeds.contains))
            if !first.isEmpty {
                let results = analyzeBatch(Array(first), known: known, noReturn: noReturn)
                let calls = Set(results.flatMap { $0.function.callees })
                    .filter { image.isExecutable($0) && !stubAddrs.contains($0) }
                known.withLock { $0.formUnion(calls) }
                for r in results { all[r.function.address] = r }
                for t in applyModeSwitches(results) { all[t] = nil }
                program.commitFunctions(results.map(\.function))
                pending = Array(functionSeeds.union(calls).subtracting(all.keys))
            }
        }
        var round = 0
        while !pending.isEmpty, round < 64 {
            round += 1
            let results = analyzeBatch(pending, known: known, noReturn: noReturn)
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
            known.withLock { $0.formUnion(next) }
            program.commitFunctions(results.map(\.function))
            pending = Array(next)
            status(.functions, min(0.6, 0.05 + 0.08 * Double(round)), "round \(round): \(all.count) functions")
        }

        // Non-returning propagation: a function with no reachable return or tail exit is noreturn.
        status(.references, 0.65, "propagating non-returning functions")
        for _ in 0..<4 {
            let nr = noReturn.withLock { $0 }
            var newly: [Address] = []
            for (a, r) in all where !nr.contains(a) && !r.reachesExit { newly.append(a) }
            guard !newly.isEmpty else { break }
            noReturn.withLock { $0.formUnion(newly) }
            let newlySet = Set(newly)
            let affected = all.values.filter { r in !r.function.callees.allSatisfy { !newlySet.contains($0) } }.map(\.function.address)
            let redo = analyzeBatch(affected, known: known, noReturn: noReturn)
            for r in redo { all[r.function.address] = r }
            var fns = redo.map(\.function)
            for a in newly { if var f = all[a]?.function { f.isNoReturn = true; all[a]?.function = f; fns.append(f) } }
            program.commitFunctions(fns)
        }

        // References
        var refs: [XRef] = []
        refs.reserveCapacity(all.values.reduce(0) { $0 + $1.refs.count })
        for r in all.values { refs.append(contentsOf: r.refs) }
        program.commitXRefs(refs)

        // Strings
        status(.strings, 0.8, "finding strings")
        let strs = StringFinder.find(in: image)
        program.commitStrings(strs)
        var strNames: [NamedAddress] = []
        strNames.reserveCapacity(strs.count)
        for s in strs { strNames.append(NamedAddress(address: s.address, name: StringFinder.label(for: s), displayName: StringFinder.label(for: s), source: .auto, isFunction: false)) }
        program.addAutoNames(strNames)

        status(.complete, 1, "analysis complete: \(program.functionCount) functions, \(refs.count) references, \(strs.count) strings")
    }

    private func lengthsForStub(_ len: Int) -> [UInt8] {
        let n = max(1, len)
        let insn = program.image.architecture == .x86_64 || program.image.architecture == .x86 ? n : 4
        return Array(repeating: UInt8(insn), count: max(1, n / insn))
    }

    /// Analyse a function added by the user (Edit.defineFunction).
    func analyzeAdditionalFunction(at addr: Address) {
        let known = Mutex(Set(program.functions().map { $0.address }).union([addr]))
        let nr = Mutex(Set(program.functions().filter { $0.isNoReturn }.map { $0.address }))
        let res = analyzeBatch([addr], known: known, noReturn: nr)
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

    private func analyzeBatch(_ addrs: [Address], known: borrowing Mutex<Set<Address>>, noReturn: borrowing Mutex<Set<Address>>) -> [FunctionResult] {
        guard !addrs.isEmpty else { return [] }
        let knownSnapshot = known.withLock { $0 }
        let nrSnapshot = noReturn.withLock { $0 }
        let out = Mutex([FunctionResult?](repeating: nil, count: addrs.count))
        let program = self.program
        // Chunk so each worker borrows an engine once for many functions.
        // Small batches use fewer workers: engine creation is serialised (~30 ms each).
        let workers = max(1, min((addrs.count + 31) / 32, ProcessInfo.processInfo.activeProcessorCount))
        let chunk = (addrs.count + workers - 1) / workers
        DispatchQueue.concurrentPerform(iterations: workers) { w in
            let lo = w * chunk, hi = min(addrs.count, lo + chunk)
            guard lo < hi else { return }
            _ = try? program.engines.withEngine { engine in
                for i in lo..<hi {
                    let r = Analyzer.analyzeFunction(addrs[i], engine: engine, image: program.image, known: knownSnapshot, noReturn: nrSnapshot)
                    out.withLock { $0[i] = r }
                }
            }
        }
        return out.withLock { $0.compactMap { $0 } }
    }

    static func analyzeFunction(_ entry: Address, engine: SleighEngine, image: LoadedImage, known: Set<Address>, noReturn: Set<Address>) -> FunctionResult {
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
        var cp = ConstantTracker(engine: engine, image: image)
        // 32-bit ARM: BLX sets the Thumb state (TB / ISAModeSwitch) before the call; its target
        // runs in the other mode.
        let modeSwitchRegisters = image.architecture == .arm && !image.processorContext.isEmpty
            ? ["TB", "ISAModeSwitch"].compactMap { engine.registerVarnode(named: $0) } : []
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
                guard image.isExecutable(a), let insn = engine.decode(at: a, text: false, pcode: true) else { break }
                visited.insert(a)
                lengths.append(UInt8(clamping: insn.length))
                total += 1
                cp.process(insn, refs: &refs)
                let next = a + UInt64(insn.length)
                switch insn.flow {
                case .fallthrough:
                    a = next
                case .call:
                    if let t = insn.target {
                        refs.append(XRef(from: a, to: t, kind: .call))
                        if image.isExecutable(t) { callees.insert(t) }
                        if !modeSwitchRegisters.isEmpty, let mode = Self.modeSwitch(insn, registers: modeSwitchRegisters, engine: engine),
                           let here = image.processorContext.value("TMode", at: a), here != mode {
                            modeSwitches.append((t, mode))
                        }
                        if noReturn.contains(t) { break blockLoop }
                    }
                    a = next
                case .indirectCall:
                    a = next
                case .jump:
                    if let t = insn.target {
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
                    if let t = insn.target, image.isExecutable(t) {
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
