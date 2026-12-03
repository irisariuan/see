public import SeeCore
public import SeeLoaders
import Foundation
import Synchronization
import SeeSleigh

// Native exception handling in the program database (docs/exceptions.md). The loader parses the
// tables (`LoadedImage.exceptionTables`); this file names catch types, seeds unwind-table
// function starts and handler funclets, and builds the listing annotations. Recursive descent
// follows landing pads through `ExceptionTables.descentRoots` (Analyzer.analyzeFunction).

extension BuiltinAnalyzers {
    public static let exceptionHandling = "exception-handling"

    static let exceptionTables = AnalyzerDescriptor(
        id: exceptionHandling, name: "Exception handling",
        summary: "Reads .eh_frame/LSDA, Mach-O compact unwind and Windows .pdata/SEH/C++ FuncInfo; makes unwind-table function starts and handler funclets functions. Landing pads become blocks of their function during disassembly.",
        stage: .seeding, priority: 550,
        formats: [.elf, .machO, .pe]
    ) { ctx in
        ctx.seedingRan = true
        let image = ctx.image
        let t = image.exceptionTables
        ctx.functionSeeds.formUnion(t.functionStarts.filter { image.isExecutable($0) && ctx.scope.contains($0) })
        let regions = t.functions.reduce(0) { $0 + $1.regions.count }
        if !t.functions.isEmpty {
            ctx.note("\(t.functions.count) functions with exception data, \(regions) try regions, \(t.descentRoots.values.reduce(0) { $0 + $1.count }) handler roots")
        }
        for w in t.warnings.prefix(20) { ctx.note(w) }
    }
}

/// Display text for exception-handling facts.
public enum ExceptionText {
    /// A caught type's C++ name from the loader's raw name (typeinfo symbol, `_ZTS` string, MSVC
    /// type descriptor name), or nil.
    public static func typeName(_ raw: String?) -> String? {
        guard let raw, !raw.isEmpty else { return nil }
        // Objective-C: `OBJC_EHTYPE_$_NSException` (class) and `OBJC_EHTYPE_id` (`@catch (id)`).
        if let r = raw.range(of: "OBJC_EHTYPE_$_") { return String(raw[r.upperBound...]) + " *" }
        if raw.hasSuffix("OBJC_EHTYPE_id") { return "id" }
        if raw.hasPrefix(".?A") || raw.hasPrefix(".P") || raw.hasPrefix(".H") || raw.hasPrefix(".") {
            return MSVCDemangler.typeDescriptorName(raw) ?? raw
        }
        var d = Demangler.displayName(raw)
        for p in ["typeinfo name for ", "typeinfo for "] where d.hasPrefix(p) { d.removeFirst(p.count) }
        return d
    }

    /// `catch (std::exception&)`, `catch (...)`, `cleanup`, `__except (filter)`, `__finally`.
    public static func describe(_ h: EHHandler, label: (Address) -> String = { $0.hex }) -> String {
        switch h.kind {
        case .catch:
            var t = typeName(h.typeName) ?? h.typeInfo.map { "type@\($0.hex)" } ?? "?"
            if let adj = h.adjectives {
                if adj & 1 != 0 { t = "const " + t }
                if adj & 2 != 0 { t = "volatile " + t }
                if adj & 8 != 0 { t += "&" }
            }
            return "catch (\(t))"
        case .catchAll: return "catch (...)"
        case .cleanup: return "cleanup"
        case .exceptionSpec: return "exception specification"
        case .except:
            if let f = h.filter { return "__except (\(label(f))(…))" }
            switch h.filterConstant {
            case 1: return "__except (EXCEPTION_EXECUTE_HANDLER)"
            case 0: return "__except (EXCEPTION_CONTINUE_SEARCH)"
            case -1: return "__except (EXCEPTION_CONTINUE_EXECUTION)"
            default: return "__except"
            }
        case .finally: return "__finally"
        }
    }

    /// One line for a region: `try 0x…–0x… → catch (A), cleanup`.
    public static func describe(_ r: EHTryRegion, label: (Address) -> String = { $0.hex }) -> String {
        let hs = r.handlers.map { describe($0, label: label) }
        return "try \(r.start.hex)–\(r.end.hex)" + (hs.isEmpty ? "" : " → " + hs.joined(separator: ", "))
    }
}

/// Listing annotations derived from the exception tables. Handler, funclet and filter
/// addresses print as names (`work+0x2c`, `catch_funclet`); the cache is rebuilt when the
/// program's revision changes (renames, analysis), so names follow renames.
public final class ExceptionAnnotations: @unchecked Sendable {
    /// Lines shown above an address (try starts and ends, landing pads, clauses, funclet entries).
    public let notes: [Address: [String]]
    /// The program revision the notes were built at (doubled, plus one once analysis finished:
    /// clauses resolve only then).
    public let revision: Int

    static func key(_ program: Program) -> Int { program.revision &* 2 &+ (program.status.isComplete ? 1 : 0) }

    init(program: Program) {
        revision = Self.key(program)
        let t = program.image.exceptionTables
        var notes: [Address: [String]] = [:]
        func add(_ a: Address, _ s: String) {
            if !(notes[a]?.contains(s) ?? false) { notes[a, default: []].append(s) }
        }
        let label: (Address) -> String = { program.label(for: $0) }
        for raw in t.functions {
            let f = program.resolvedExceptionInfo(raw)
            if let p = f.parent { add(f.start, "exception funclet of \(label(p))") }
            for r in f.regions {
                let hs = r.handlers.map { ExceptionText.describe($0, label: label) }.joined(separator: ", ")
                let targets = r.targets.map { label($0) }.joined(separator: ", ")
                add(r.start, "try {   // until \(r.end.hex)" + (targets.isEmpty ? "" : " → \(targets)") + (hs.isEmpty ? "" : ": \(hs)"))
                if f.range.contains(r.end) { add(r.end, "}   // end try \(r.start.hex)") }
                if let pad = r.landingPad {
                    add(pad, "landing pad for try \(r.start.hex)–\(r.end.hex)" + (hs.isEmpty ? "" : ": \(hs)"))
                    for h in r.handlers {
                        guard let c = h.clause else { continue }
                        add(c, "\(ExceptionText.describe(h, label: label)) clause of try \(r.start.hex)–\(r.end.hex) (landing pad \(label(pad)))")
                    }
                } else {
                    for h in r.handlers {
                        guard let a = h.address else { continue }
                        add(a, "\(ExceptionText.describe(h, label: label)) handler for try \(r.start.hex)–\(r.end.hex)")
                        if let flt = h.filter { add(flt, "exception filter for try \(r.start.hex)–\(r.end.hex)") }
                    }
                }
            }
        }
        self.notes = notes
    }

    private struct WeakEntry: @unchecked Sendable {
        weak var program: Program?
        let value: ExceptionAnnotations
    }
    private static let registry = Mutex<[ObjectIdentifier: WeakEntry]>([:])

    public static func forProgram(_ program: Program) -> ExceptionAnnotations {
        let rev = Self.key(program)
        if let v = registry.withLock({ r -> ExceptionAnnotations? in
            guard let e = r[ObjectIdentifier(program)], e.program === program, e.value.revision == rev else { return nil }
            return e.value
        }) { return v }
        let v = ExceptionAnnotations(program: program)
        return registry.withLock { r in
            if let e = r[ObjectIdentifier(program)], e.program === program, e.value.revision >= v.revision { return e.value }
            r = r.filter { $0.value.program != nil }
            r[ObjectIdentifier(program)] = WeakEntry(program: program, value: v)
            return v
        }
    }
}

extension Program {
    /// Exception-handling data of the function at (or containing) `address`: its own record, or
    /// for a funclet the record of the function it belongs to is in `parent`.
    public func exceptionInfo(for address: Address) -> FunctionEHInfo? {
        let t = image.exceptionTables
        if let e = t.function(at: address) { return resolvedExceptionInfo(e) }
        if let f = function(at: address) ?? function(containing: address), let e = t.function(at: f.address) { return resolvedExceptionInfo(e) }
        return t.function(containing: address).map { resolvedExceptionInfo($0) }
    }

    /// `info` with each Itanium catch clause's own handler block (`EHHandler.clause`) filled in
    /// from the landing pad's selector dispatch, when the function is analysed.
    public func resolvedExceptionInfo(_ info: FunctionEHInfo) -> FunctionEHInfo {
        // Decoding borrows SLEIGH engines: not while analysis workers run (analyzers that
        // decompile would make the pool grow), only once the function graph is final.
        guard status.isComplete, info.scheme == .itanium, info.regions.contains(where: { r in r.landingPad != nil && r.handlers.contains { $0.selector != nil } }),
              let f = function(at: info.start) ?? function(containing: info.start) else { return info }
        var out = info
        for i in out.regions.indices {
            guard let pad = out.regions[i].landingPad else { continue }
            let clauses = selectorDispatch(from: pad, in: f, selectors: Set(out.regions[i].handlers.compactMap { $0.selector }.filter { $0 > 0 }))
            for j in out.regions[i].handlers.indices {
                if let s = out.regions[i].handlers[j].selector, let c = clauses.taken[s] { out.regions[i].handlers[j].clause = c }
            }
            // The last clause of the chain is the dispatch's final fall-through (no comparison
            // left), unless a cleanup shares the pad (then that path resumes unwinding).
            let missing = out.regions[i].handlers.indices.filter {
                let h = out.regions[i].handlers[$0]
                return (h.kind == .catch || h.kind == .catchAll) && h.clause == nil
            }
            if missing.count == 1, let rest = clauses.rest, !clauses.taken.isEmpty,
               !out.regions[i].handlers.contains(where: { $0.kind == .cleanup }) {
                out.regions[i].handlers[missing[0]].clause = rest
            }
        }
        return out
    }

    /// Follows a landing pad's `cmp selector, k; b.eq/b.ne` chain (at most 16 blocks): the block
    /// each selector value `k` reaches, and where the chain goes when no comparison matches.
    func selectorDispatch(from pad: Address, in f: FunctionInfo, selectors: Set<Int64>) -> (taken: [Int64: Address], rest: Address?) {
        guard !selectors.isEmpty else { return ([:], nil) }
        let blocks = Dictionary(f.blocks.map { ($0.start, $0) }, uniquingKeysWith: { a, _ in a })
        var taken: [Int64: Address] = [:]
        var at: Address? = pad
        var visited = Set<Address>()
        var rest: Address?
        while let a = at, visited.insert(a).inserted, visited.count <= 16, let b = blocks[a] {
            at = nil
            let insns = b.instructionAddresses.compactMap { instruction(at: $0) }
            // A real two-way branch (not a predicated instruction that skips itself).
            guard let br = insns.last, br.flow == .conditionalJump, let target = br.target, target != b.end, blocks[target] != nil else {
                // Straight-line block before the first comparison: keep walking its successor.
                // After one, the chain has ended here.
                if taken.isEmpty, b.successors.count == 1, let s = b.successors.first { at = s; rest = s; continue }
                rest = a
                break
            }
            // The comparison feeding the branch: the last `cmp`/`subs` with a constant operand.
            guard let k = insns.dropLast().reversed().lazy.compactMap({ Self.comparedConstant($0) }).first, selectors.contains(k) else {
                rest = a
                break
            }
            let m = br.mnemonic.lowercased()
            let notEqual = m.contains("ne") || m.contains("nz")
            if notEqual { taken[k] = b.end; at = target } else { taken[k] = target; at = b.end }
            rest = at
            if taken.count == selectors.count { break }
        }
        return (taken, rest)
    }

    /// The constant a compare instruction tests (`cmp edx, 0x2`, `cmp w1, #0x2`, `subs wzr, w1, #2`).
    static func comparedConstant(_ insn: Instruction) -> Int64? {
        let m = insn.mnemonic.lowercased()
        guard m == "cmp" || m == "cmn" || m == "subs" || m == "test" || m.hasPrefix("cmp") else { return nil }
        guard let last = insn.operands.split(separator: ",").last else { return nil }
        var s = last.trimmingCharacters(in: .whitespaces)
        if s.hasPrefix("#") { s.removeFirst() }
        if s.hasPrefix("$") { s.removeFirst() }
        if s.lowercased().hasPrefix("0x") { return Int64(s.dropFirst(2), radix: 16) }
        return Int64(s)
    }

    /// Where the decompilers put each exception edge: (instruction, handler block) for every
    /// call inside a try region whose handler (landing pad or `__except` / `__finally` body) is a
    /// block of the same function; a region without calls (SEH: any faulting instruction) uses
    /// its first instruction.
    public func exceptionEdgeSites(of f: FunctionInfo) -> [(site: Address, handler: Address)] {
        // Raw tables and cross-references only: this runs inside the native lifter (also during
        // analysis), where decoding instructions would borrow extra SLEIGH engines.
        let t = image.exceptionTables
        guard !t.isEmpty, let info = t.function(at: f.address) ?? t.function(containing: f.address), !info.regions.isEmpty else { return [] }
        let starts = Set(f.blocks.map(\.start))
        // Instructions that end their block (branches, returns, or followed by another block).
        let blockLast = Set(f.blocks.compactMap { $0.instructionAddresses.last })
        let insns = f.blocks.flatMap(\.instructionAddresses).sorted()
        var out: [(Address, Address)] = []
        var seen = Set<[Address]>()
        for r in info.regions {
            let targets = r.targets.filter { starts.contains($0) && !r.range.contains($0) }
            guard !targets.isEmpty else { continue }
            let inside = insns.filter { r.range.contains($0) }
            // Direct calls that return (an edge after a no-return call would follow its halt).
            var calls: [Address] = []
            var sites: [Address] = []
            for a in inside {
                let callees = xrefs(from: a).filter { $0.kind == .call }.map(\.to)
                guard !callees.isEmpty else { continue }
                calls.append(a)
                if !callees.contains(where: { function(at: $0)?.isNoReturn ?? false }) { sites.append(a) }
            }
            // Otherwise (SEH: any faulting instruction) the first plain instruction mid-block.
            if sites.isEmpty, let first = inside.first(where: { !calls.contains($0) && !blockLast.contains($0) }) {
                sites = [first]
            }
            for s in sites {
                for t in targets where seen.insert([s, t]).inserted { out.append((s, t)) }
            }
        }
        return out
    }

    /// Exception-handling annotation lines shown above `address` in the listing.
    public func exceptionNotes(at address: Address) -> [String] {
        guard !image.exceptionTables.isEmpty else { return [] }
        return ExceptionAnnotations.forProgram(self).notes[address] ?? []
    }

    /// Exception edges of a function's CFG: (block, handler block) for every block that
    /// overlaps a try region whose handler is a block of the same function.
    public func exceptionEdges(of f: FunctionInfo) -> [(from: Address, to: Address)] {
        guard let info = exceptionInfo(for: f.address), !info.regions.isEmpty else { return [] }
        let starts = Set(f.blocks.map(\.start))
        var out: [(Address, Address)] = []
        var seen = Set<[Address]>()
        for b in f.blocks.sorted(by: { $0.start < $1.start }) {
            for r in info.regions where b.start < r.end && r.start < b.end {
                for t in r.targets where starts.contains(t) && seen.insert([b.start, t]).inserted { out.append((b.start, t)) }
            }
        }
        return out
    }
}
