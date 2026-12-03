public import SeeCore
public import SeeLoaders
public import SeeAnalysis
import Foundation

/// Native exception handling: try regions, landing pads / handlers, catch types and cleanups per
/// function (docs/exceptions.md). Shared by the `exception_info` tool and `see eh`.
public enum ExceptionReport {
    public static func handlerJSON(_ h: EHHandler, _ p: Program) -> JSONValue {
        var o: [String: JSONValue] = ["kind": .string(h.kind.rawValue), "text": .string(ExceptionText.describe(h, label: { p.label(for: $0) }))]
        if let a = h.address { o["address"] = .string(a.hex); o["address_name"] = p.name(at: a).map { .string($0) } ?? .null }
        if let t = ExceptionText.typeName(h.typeName) { o["type"] = .string(t) }
        if let t = h.typeName { o["type_symbol"] = .string(t) }
        if let t = h.typeInfo { o["type_info"] = .string(t.hex) }
        if let f = h.filter { o["filter"] = .string(f.hex) }
        if let c = h.filterConstant { o["filter_constant"] = .int(Int64(c)) }
        if let c = h.catchObjectOffset { o["catch_object_offset"] = .int(Int64(c)) }
        if let s = h.selector { o["selector"] = .int(s) }
        if let c = h.clause { o["clause"] = .string(c.hex); o["clause_name"] = .string(p.label(for: c)) }
        if let d = h.callee { o["destructor"] = .string(d.hex); o["destructor_name"] = .string(p.label(for: d)) }
        return .object(o)
    }

    public static func functionJSON(_ f: FunctionEHInfo, _ p: Program, detail: Bool = true) -> JSONValue {
        var o: [String: JSONValue] = [
            "function": .string(f.start.hex), "name": .string(p.label(for: f.start)), "end": .string(f.end.hex),
            "scheme": .string(f.scheme.rawValue), "source": .string(f.source), "region_count": .int(Int64(f.regions.count)),
        ]
        if let a = f.personality { o["personality"] = .string(a.hex) }
        if let n = f.personalityName { o["personality_name"] = .string(n) }
        if let l = f.lsda { o["lsda"] = .string(l.hex) }
        if let parent = f.parent { o["parent"] = .string(parent.hex); o["parent_name"] = .string(p.label(for: parent)) }
        if let l = f.language { o["language"] = .string(l) }
        if detail {
            o["regions"] = .array(f.regions.map { r in
                var ro: [String: JSONValue] = ["start": .string(r.start.hex), "end": .string(r.end.hex),
                                               "handlers": .array(r.handlers.map { handlerJSON($0, p) })]
                if let l = r.landingPad { ro["landing_pad"] = .string(l.hex) }
                if let s = r.states { ro["states"] = .string("\(s.lowerBound)...\(s.upperBound)") }
                return .object(ro)
            })
            o["handlers"] = .array(f.handlerAddresses.map { .string($0.hex) })
        }
        return .object(o)
    }

    /// Plain-text report for the CLI.
    public static func text(_ f: FunctionEHInfo, _ p: Program) -> String {
        var out = "\(p.label(for: f.start)) \(f.start.hex)–\(f.end.hex)  \(f.scheme.rawValue) via \(f.source)"
        if let n = f.personalityName ?? f.personality?.hex { out += "  personality \(n)" }
        if let l = f.lsda { out += "  data \(l.hex)" }
        if let parent = f.parent { out += "\n  funclet of \(p.label(for: parent))" }
        for r in f.regions {
            out += "\n  try \(r.start.hex)–\(r.end.hex)"
            if let l = r.landingPad { out += "  landing pad \(l.hex)" }
            if let s = r.states { out += "  states \(s.lowerBound)...\(s.upperBound)" }
            for h in r.handlers {
                out += "\n    " + ExceptionText.describe(h, label: { p.label(for: $0) })
                if r.landingPad == nil, let a = h.address { out += " → \(p.label(for: a))" }
                if let c = h.clause { out += "  clause \(p.label(for: c))" }
            }
        }
        return out
    }
}

enum ExceptionTools {
    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "exception_info", title: "Exception handling info",
            description: "Native exception handling (C++ try/catch, Windows SEH): for a function, its try regions with landing pads / handlers, catch types (C++ names from typeinfo / RTTI), cleanups, `__except` filters and `__finally` funclets, the personality routine and LSDA. Without address, lists every function that has exception data (paged). Sources: .eh_frame + LSDA (ELF/Mach-O; C++, Objective-C, Rust, C cleanup and Swift personalities), Mach-O compact unwind, ARM EHABI .ARM.exidx/.ARM.extab, the PE exception directory with __C_specific_handler scope tables and __CxxFrameHandler3/4 FuncInfo (try blocks, catch handlers, unwind maps), and 32-bit Windows SEH frames (_except_handler3/4 scope tables found from __SEH_prolog patterns). Itanium catch clauses carry the handler block their landing pad dispatches to (`clause`).",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "address": Schema.string("Function (or any address inside it). Omit to list functions with exception data."),
                "cursor": Schema.cursor,
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let t = p.image.exceptionTables
            if args.optionalString("address") != nil {
                let a = try args.address(in: s)
                guard let info = p.exceptionInfo(for: a) else {
                    throw .notFound("no exception-handling data for \(p.label(for: a)) (\(t.functions.count) functions have some)")
                }
                return ToolOutput(functionJSON(info, p), summary: "\(p.label(for: info.start)): \(info.scheme.rawValue), \(info.regions.count) try regions")
            }
            let (off, _) = try args.page()
            let rows = t.functions.map { functionJSON($0, p, detail: false) }
            let (v, next) = paginate(rows, offset: off, limit: 200, key: "functions",
                                     extra: ["warnings": .from(t.warnings), "unwind_ranges": .int(Int64(t.unwindRanges.count))])
            return ToolOutput(v, summary: "\(t.functions.count) functions with exception data", nextCursor: next)
        },
    ]

    static func functionJSON(_ f: FunctionEHInfo, _ p: Program, detail: Bool = true) -> JSONValue {
        ExceptionReport.functionJSON(f, p, detail: detail)
    }
}
