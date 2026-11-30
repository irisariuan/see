public import SeeCore
public import SeeAnalysis
import SeeLoaders
import SeeSleigh
import Foundation
import Synchronization

/// Decompiler backend over the vendored Ghidra C++ decompiler, driven in-process.
/// Each worker thread owns a native architecture whose symbol table mirrors the program
/// database; mirrors catch up lazily when annotations change (revision check on borrow).
public final class GhidraBackend: DecompilerBackend, @unchecked Sendable {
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
        pool = EnginePool(languageID: program.image.languageID, regions: regions, owner: program.image,
                          maxEngines: maxWorkers ?? ProcessInfo.processInfo.environment["SEE_DECOMPILER_WORKERS"].flatMap(Int.init) ?? max(2, ProcessInfo.processInfo.activeProcessorCount),
                          context: program.image.engineContext)
    }

    public func decompile(function address: Address, options: DecompileOptions) throws(SeeError) -> DecompiledFunction {
        let start = Date()
        let program = self.program
        let report = options.progress
        report?(.waitingForEngine)
        do {
            return try pool.withEngine { engine in
                report?(.syncingSymbols)
                self.sync(engine)
                let f = program.function(at: address)
                report?(.decompiling(instructions: f?.instructionCount ?? 0, blocks: f?.blocks.count ?? 0))
                let raw = try Trace.interval("decompile") { () throws(SeeError) in
                    try engine.decompile(address, includeHighPcode: options.includeIR)
                }
                report?(.building)
                return Self.convert(raw, address: address, name: program.name(at: address) ?? address.hex,
                                    elapsed: Date().timeIntervalSince(start))
            }
        } catch let e as SeeError {
            throw e
        } catch {
            throw .engine("\(error)")
        }
    }

    /// Mirror program names into the engine's symbol table.
    private func sync(_ engine: SleighEngine) {
        let key = ObjectIdentifier(engine)
        let types = DecompilerTypeHooks.provider(for: program)
        // Revisions only grow, so the sum changes whenever any of them does.
        let rev = program.annotationRevision &+ program.revision &+ ((types?.typeRevision ?? 0) << 32)
        let last = synced.withLock { $0[key] }
        if last?.revision == rev { return }
        let strings = program.strings()
        if last?.strings != strings.count {
            for s in strings where s.encoding == .utf8 && s.length < 4096 {
                engine.setString(s.address, length: s.length, name: StringFinder_label(s))
            }
        }
        if last == nil {
            engine.setLimits(maxInstructions: 200_000, maxJumpTableSize: 1024)
            for (slot, sel) in program.image.objc.selectorRefs { engine.setPointer(slot, name: "sel_" + sanitize(sel)) }
            for imp in program.image.imports where imp.site == .pointer {
                engine.setPointer(imp.address, name: "PTR_" + Demangler.stripUnderscore(imp.name))
            }
        }
        for f in program.functions() {
            let name = program.name(at: f.address) ?? "sub_\(String(f.address, radix: 16))"
            engine.setFunction(f.address, name: cIdentifier(name))
            if f.isNoReturn { engine.setNoReturn(f.address, true) }
        }
        engine.clearComments()
        for (a, c) in program.comments() {
            if let f = program.function(containing: a) { engine.setComment(function: f.address, at: a, text: c) }
        }
        types?.syncTypes(into: engine)
        synced.withLock { $0[key] = SyncState(revision: rev, strings: strings.count) }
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

    private func StringFinder_label(_ s: StringLiteral) -> String {
        program.name(at: s.address) ?? "s_\(String(s.address, radix: 16))"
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
            current.tokens.append(CodeToken(kind: kind, text: t.text, address: t.address, target: t.target))
        }
        if !current.tokens.isEmpty { lines.append(current) }
        // Trim leading/trailing blank lines.
        while let f = lines.first, f.tokens.allSatisfy({ $0.text.trimmingCharacters(in: .whitespaces).isEmpty }) { lines.removeFirst() }
        while let l = lines.last, l.tokens.allSatisfy({ $0.text.trimmingCharacters(in: .whitespaces).isEmpty }) { lines.removeLast() }
        let warnings = raw.warnings.map { $0.split(separator: "\n").map(String.init) } ?? []
        return DecompiledFunction(address: address, name: name, backend: "ghidra", lines: lines, ir: raw.pcode,
                                  warnings: warnings, dependencies: deps.sorted(), elapsed: elapsed)
    }
}
