public import SeeCore
public import SeeAnalysis
import SeeLoaders
import SeeSleigh
import Foundation
import Synchronization

/// Decompiler backend over the vendored Ghidra C++ decompiler, driven in-process.
/// Each worker thread owns a native architecture whose symbol table mirrors the program
/// database; mirrors catch up lazily when annotations change (revision check on borrow).
public final class GhidraBackend: AsyncDecompilerBackend, @unchecked Sendable {
    public let identifier = "ghidra"
    public let displayName = "Ghidra decompiler (native)"
    let program: Program
    let pool: EnginePool
    /// Per-engine synced annotation revision.
    private struct SyncState {
        var revision: Int
        var strings: Int
    }
    private let synced = Mutex<[ObjectIdentifier: SyncState]>([:])

    public init(program: Program, maxWorkers: Int? = nil) {
        self.program = program
        let regions = program.image.regions.map {
            MemoryRegion(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data, dataSize: $0.dataSize, writable: $0.writable)
        }
        // Go binaries decompile with Ghidra's golang compiler spec (register ABI).
        pool = EnginePool(languageID: program.image.decompilerLanguageID, regions: regions, owner: program.image,
                          maxEngines: maxWorkers ?? ProcessInfo.processInfo.environment["SEE_DECOMPILER_WORKERS"].flatMap(Int.init) ?? max(2, ProcessInfo.processInfo.activeProcessorCount),
                          context: program.image.engineContext)
    }

    /// Maximum concurrent decompilations (engine pool size).
    public var maxConcurrency: Int { pool.maxEngines }

    static func poolPriority(_ p: DecompilePriority) -> EnginePool.Priority {
        switch p {
        case .background: .background
        case .normal: .normal
        case .interactive: .interactive
        }
    }

    public func decompile(function address: Address, options: DecompileOptions) throws(SeeError) -> DecompiledFunction {
        let start = Date()
        options.progress?(.waitingForEngine)
        do {
            return try pool.withEngine(priority: Self.poolPriority(options.priority)) { engine in
                try self.run(engine, address: address, options: options, start: start)
            }
        } catch let e as SeeError {
            throw e
        } catch {
            throw .engine("\(error)")
        }
    }

    /// Async variant: waits for an engine without blocking a thread; cancelling the task while
    /// it waits throws `.engine("cancelled")`.
    public func decompileAsync(function address: Address, options: DecompileOptions) async throws(SeeError) -> DecompiledFunction {
        let start = Date()
        options.progress?(.waitingForEngine)
        do {
            return try await pool.withEngineAsync(priority: Self.poolPriority(options.priority)) { engine in
                try self.run(engine, address: address, options: options, start: start)
            }
        } catch let e as SeeError {
            throw e
        } catch is CancellationError {
            throw .engine("cancelled")
        } catch {
            throw .engine("\(error)")
        }
    }

    private func run(_ engine: SleighEngine, address: Address, options: DecompileOptions, start: Date) throws(SeeError) -> DecompiledFunction {
        let report = options.progress
        report?(.syncingSymbols)
        sync(engine)
        let f = program.function(at: address)
        if let f { markTailCalls(f, in: engine) }
        report?(.decompiling(instructions: f?.instructionCount ?? 0, blocks: f?.blocks.count ?? 0))
        let raw = try Trace.interval("decompile") { () throws(SeeError) in
            try engine.decompile(address, includeHighPcode: options.includeIR, includeDataFlow: options.includeDataFlow)
        }
        report?(.building)
        return Self.convert(raw, address: address, name: program.name(at: address) ?? address.hex,
                            elapsed: Date().timeIntervalSince(start))
    }

    /// Ghidra follows every unconditional branch, so a tail call (`b other_function`) would pull
    /// the callee's body into this function. Mark the branches the analysis found leaving the
    /// function for another function's entry as call + return instead.
    private func markTailCalls(_ f: FunctionInfo, in engine: SleighEngine) {
        for a in Self.tailCallSites(f, program: program) { engine.setTailCall(function: f.address, at: a) }
        // Exception edges (docs/exceptions.md): landing pads and handler blocks become reachable.
        for e in program.exceptionEdgeSites(of: f) { engine.setExceptionEdge(function: f.address, at: e.site, handler: e.handler) }
    }

    /// Last instructions of exit blocks that jump to another function's entry.
    static func tailCallSites(_ f: FunctionInfo, program: Program) -> [Address] {
        f.blocks.compactMap { b -> Address? in
            guard b.successors.isEmpty, let last = b.instructionAddresses.last else { return nil }
            let leaves = program.xrefs(from: last).contains {
                $0.kind == .jump && $0.to != f.address && program.function(at: $0.to) != nil
            }
            return leaves ? last : nil
        }
    }

    /// Build every engine of the pool in the background (e.g. once analysis finishes) so the
    /// first decompile-all does not pay construction cost.
    public func prewarm() { pool.prewarm() }

    /// What every engine mirrors for one program revision. Built once per revision and shared
    /// by all engines (each engine used to query the program per symbol, which serialised the
    /// whole pool on the program's state lock).
    private struct SymbolSnapshot: Sendable {
        var revision: Int
        var strings: [(address: Address, length: Int, name: String)]
        var functions: [(address: Address, name: String, noReturn: Bool)]
        var comments: [(function: Address, address: Address, text: String)]
        var equates: [(function: Address, address: Address, value: UInt64, name: String)] = []
    }
    private let snapshotLock = NSLock()
    private nonisolated(unsafe) var snapshotCache: SymbolSnapshot?

    private func snapshot(revision rev: Int) -> SymbolSnapshot {
        snapshotLock.withLock {
            if let s = snapshotCache, s.revision == rev { return s }
            let s = Trace.interval("decompiler.symbolSnapshot") { buildSnapshot(revision: rev) }
            snapshotCache = s
            return s
        }
    }

    private func buildSnapshot(revision rev: Int) -> SymbolSnapshot {
        let strings = program.strings().filter { $0.encoding == .utf8 && $0.length < 4096 }
        let stringNames = program.names(at: strings.map(\.address))
        let fns = program.functions()
        let fnNames = program.names(at: fns.map(\.address))
        var comments: [(function: Address, address: Address, text: String)] = []
        for a in program.decompilerCommentAddresses().sorted() {
            if let f = program.function(containing: a), let c = program.decompilerComment(at: a) { comments.append((f.address, a, c)) }
        }
        var equates: [(function: Address, address: Address, value: UInt64, name: String)] = []
        for (r, e) in ListingAnnotations.existing(for: program)?.equates() ?? [] {
            if let f = program.function(containing: r.address) { equates.append((f.address, r.address, e.value, e.name)) }
        }
        return SymbolSnapshot(
            revision: rev,
            strings: zip(strings, stringNames).map { s, n in (s.address, s.length, n ?? "s_\(String(s.address, radix: 16))") },
            functions: zip(fns, fnNames).map { f, n in (f.address, cIdentifier(n ?? "sub_\(String(f.address, radix: 16))"), f.isNoReturn) },
            comments: comments, equates: equates)
    }

    /// Mirror program names into the engine's symbol table.
    private func sync(_ engine: SleighEngine) {
        let key = ObjectIdentifier(engine)
        let types = DecompilerTypeHooks.provider(for: program)
        // Revisions only grow, so the sum changes whenever any of them does.
        let overrides = DecompilerOverrideHooks.provider(for: program)
        let rev = program.annotationRevision &+ program.revision &+ ((types?.typeRevision ?? 0) << 32)
            &+ ((overrides?.overrideRevision ?? 0) << 48)
        let last = synced.withLock { $0[key] }
        if last?.revision == rev { return }
        let snap = snapshot(revision: rev)
        if last?.strings != snap.strings.count {
            for s in snap.strings { engine.setString(s.address, length: s.length, name: s.name) }
        }
        if last == nil {
            engine.setLimits(maxInstructions: 200_000, maxJumpTableSize: 1024)
            for (slot, sel) in program.image.objc.selectorRefs { engine.setPointer(slot, name: "sel_" + sanitize(sel)) }
            for imp in program.image.imports where imp.site == .pointer {
                engine.setPointer(imp.address, name: "PTR_" + Demangler.stripUnderscore(imp.name))
            }
        }
        for f in snap.functions {
            engine.setFunction(f.address, name: f.name)
            if f.noReturn { engine.setNoReturn(f.address, true) }
        }
        engine.clearComments()
        for c in snap.comments { engine.setComment(function: c.function, at: c.address, text: c.text) }
        engine.clearEquates()
        for e in snap.equates { engine.addEquate(function: e.function, at: e.address, value: e.value, name: e.name) }
        types?.syncTypes(into: engine)
        overrides?.syncOverrides(into: engine)
        synced.withLock { $0[key] = SyncState(revision: rev, strings: snap.strings.count) }
    }

    /// Borrow a pooled engine with names and types synced (a `SeeSleigh.SleighEngine`), e.g. for
    /// type tools that run their own analysis on decompiler state.
    public func withSyncedEngine<R>(_ body: (AnyObject) throws -> R) throws -> R {
        try pool.withEngine { engine in
            self.sync(engine)
            return try body(engine)
        }
    }

    private func sanitize(_ s: String) -> String { s.replacingOccurrences(of: ":", with: "_") }

    /// Keep names readable but parseable: ObjC "-[Cls sel:]" and demangled Swift names stay
    /// as-is except whitespace, which Ghidra's printer would split.
    private func cIdentifier(_ s: String) -> String {
        if s.count > 200 { return String(s.prefix(200)) }
        return s
    }

    static func convert(_ raw: SleighEngine.RawDecompilation, address: Address, name: String, elapsed: Double) -> DecompiledFunction {
        var lines: [CodeLine] = []
        var current = CodeLine(indent: 0, tokens: [])
        var deps = Set<Address>([address])
        for t in raw.tokens {
            if t.kind == 10 { // newline
                if !current.tokens.isEmpty || !lines.isEmpty { lines.append(current) }
                current = CodeLine(indent: Int(t.indent), tokens: [])
                continue
            }
            let kind: CodeTokenKind
            switch t.kind {
            case 1: kind = .keyword
            case 2:
                switch t.color {
                case 6: kind = .parameter
                case 7: kind = .global
                default: kind = .variable
                }
            case 3: kind = t.color == 0 ? .keyword : .text
            case 4: kind = .function
            case 5: kind = .type
            case 6: kind = .field
            case 7: kind = .comment
            case 8: kind = .label
            case 9: kind = .constant
            default: kind = t.color == 9 ? .error : .text
            }
            if let tg = t.target { deps.insert(tg) }
            var text = t.text
            // Ghidra prints a symbol's address as one token ("&local_70"); split the operator off so
            // the name matches its other occurrences, renames and slices.
            if [.variable, .parameter, .global].contains(kind), text.count > 1, text.hasPrefix("&") {
                current.tokens.append(CodeToken(kind: .text, text: "&", address: t.address))
                text.removeFirst()
            }
            var token = CodeToken(kind: kind, text: text, address: t.address, target: t.target)
            if raw.dataFlow != nil {
                if t.varnode >= 0 { token.dataFlowVarnode = t.varnode }
                if t.op >= 0 { token.dataFlowOp = t.op }
            }
            current.tokens.append(token)
        }
        if !current.tokens.isEmpty { lines.append(current) }
        // Trim leading/trailing blank lines.
        while let f = lines.first, f.tokens.allSatisfy({ $0.text.trimmingCharacters(in: .whitespaces).isEmpty }) { lines.removeFirst() }
        while let l = lines.last, l.tokens.allSatisfy({ $0.text.trimmingCharacters(in: .whitespaces).isEmpty }) { lines.removeLast() }
        let warnings = raw.warnings.map { $0.split(separator: "\n").map(String.init) } ?? []
        var result = DecompiledFunction(address: address, name: name, backend: "ghidra", lines: lines, ir: raw.pcode,
                                        warnings: warnings, dependencies: deps.sorted(), elapsed: elapsed)
        result.dataFlow = raw.dataFlow.map(DataFlowGraph.init)
        return result
    }
}
