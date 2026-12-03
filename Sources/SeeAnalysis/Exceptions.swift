public import SeeCore
public import SeeLoaders
import Foundation
import Synchronization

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

/// Listing annotations derived from the exception tables, built once per program.
public final class ExceptionAnnotations: @unchecked Sendable {
    /// Lines shown above an address (try starts and ends, landing pads, funclet entries).
    public let notes: [Address: [String]]

    init(program: Program) {
        let t = program.image.exceptionTables
        var notes: [Address: [String]] = [:]
        func add(_ a: Address, _ s: String) {
            if !(notes[a]?.contains(s) ?? false) { notes[a, default: []].append(s) }
        }
        let label: (Address) -> String = { $0.hex }
        for f in t.functions {
            if let p = f.parent { add(f.start, "exception funclet of \(label(p))") }
            for r in f.regions {
                let hs = r.handlers.map { ExceptionText.describe($0, label: label) }.joined(separator: ", ")
                let targets = r.targets.map { label($0) }.joined(separator: ", ")
                add(r.start, "try {   // until \(r.end.hex)" + (targets.isEmpty ? "" : " → \(targets)") + (hs.isEmpty ? "" : ": \(hs)"))
                if f.range.contains(r.end) { add(r.end, "}   // end try \(r.start.hex)") }
                if let pad = r.landingPad {
                    add(pad, "landing pad for try \(r.start.hex)–\(r.end.hex)" + (hs.isEmpty ? "" : ": \(hs)"))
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
        if let v = registry.withLock({ r -> ExceptionAnnotations? in
            guard let e = r[ObjectIdentifier(program)], e.program === program else { return nil }
            return e.value
        }) { return v }
        let v = ExceptionAnnotations(program: program)
        return registry.withLock { r in
            if let e = r[ObjectIdentifier(program)], e.program === program { return e.value }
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
        if let e = t.function(at: address) { return e }
        if let f = function(at: address) ?? function(containing: address), let e = t.function(at: f.address) { return e }
        return t.function(containing: address)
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
