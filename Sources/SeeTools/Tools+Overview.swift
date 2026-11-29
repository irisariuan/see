import SeeCore
import SeeLoaders
import SeeAnalysis
import Foundation

enum OverviewTools {
    struct SegmentDTO: Encodable {
        var name: String; var start: String; var end: String; var size: UInt64; var protection: String
        var sections: [SectionDTO]
    }
    struct SectionDTO: Encodable { var name: String; var start: String; var size: UInt64; var kind: String }
    struct ImportDTO: Encodable { var name: String; var displayName: String; var library: String?; var address: String; var site: String }
    struct SymbolDTO: Encodable { var name: String; var displayName: String; var address: String; var kind: String; var source: String }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "binary_info", title: "Binary info",
            description: "Format, architecture, UUID, platform, entry points, linked libraries and analysis status.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let d = BinaryDTO(s)
            return ToolOutput(.from(d), summary: "\(d.architecture) \(d.fileType), \(d.analysis.functions) functions")
        },
        ToolSpec(
            name: "list_segments", title: "List segments",
            description: "Segments with protections and their sections (name, address range, kind).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let i = try args.session().image
            let segs = i.segments.map { seg in
                SegmentDTO(name: seg.name, start: seg.vmaddr.hex, end: (seg.vmaddr + seg.vmsize).hex, size: seg.vmsize,
                           protection: seg.protection.description,
                           sections: i.sections.filter { $0.segment == seg.name }.map {
                               SectionDTO(name: $0.name, start: $0.address.hex, size: $0.size, kind: $0.kind.rawValue)
                           })
            }
            return ToolOutput(["segments": .from(segs)], summary: "\(segs.count) segments")
        },
        ToolSpec(
            name: "list_imports", title: "List imports",
            description: "Imported symbols with their stub or pointer-slot address and source library. Filter with a case-insensitive substring.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "query": Schema.string("Substring filter."),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let (off, lim) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            let items = s.image.imports
                .filter { q == nil || $0.name.lowercased().contains(q!) }
                .map { ImportDTO(name: $0.name, displayName: Demangler.displayName($0.name), library: $0.library, address: $0.address.hex, site: $0.site.rawValue) }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "imports")
            return ToolOutput(v, summary: "\(items.count) imports", nextCursor: next)
        },
        ToolSpec(
            name: "list_symbols", title: "List symbols",
            description: "Named addresses (symbol table, exports, ObjC methods, import stubs, user names). Filter by substring and kind.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "query": Schema.string("Substring filter on raw or display name."),
                                        "kind": Schema.enumeration("Restrict to functions or data.", ["function", "data", "any"]),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let (off, lim) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            let kind = args.optionalString("kind") ?? "any"
            let items = s.program.allSymbols()
                .filter { kind == "any" || (kind == "function") == $0.isFunction }
                .filter { q == nil || $0.displayName.lowercased().contains(q!) || $0.name.lowercased().contains(q!) }
                .map { SymbolDTO(name: $0.name, displayName: $0.displayName, address: $0.address.hex, kind: $0.isFunction ? "function" : "data", source: $0.source.rawValue) }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "symbols")
            return ToolOutput(v, summary: "\(items.count) symbols", nextCursor: next)
        },
        ToolSpec(
            name: "entry_points", title: "Entry points",
            description: "Program entry points (LC_MAIN, start) and exported functions.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let (off, lim) = try args.page()
            var items = s.image.entryPoints.map { SymbolDTO(name: $0.name, displayName: $0.name, address: $0.address.hex, kind: "function", source: "entry") }
            items += s.image.symbols.filter { $0.isExported && $0.kind == .function }
                .map { SymbolDTO(name: $0.name, displayName: Demangler.displayName($0.name), address: $0.address.hex, kind: "function", source: "export") }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "entry_points")
            return ToolOutput(v, summary: "\(items.count) entry points", nextCursor: next)
        },
        ToolSpec(
            name: "list_functions", title: "List functions",
            description: "Functions in address order with size, instruction count and kind (normal / import_stub). Optional case-insensitive name filter; set include_stubs to list import stubs too.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "query": Schema.string("Substring filter on the function name."),
                                        "include_stubs": Schema.boolean("Include import stubs.", default: false),
                                        "sort": Schema.enumeration("Ordering.", ["address", "size", "name"]),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let (off, lim) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            let stubs = args.bool("include_stubs", default: false)
            var items = p.functions().filter { stubs || $0.kind != .importStub }.map { FunctionDTO($0, p) }
            if let q { items = items.filter { $0.name.lowercased().contains(q) } }
            switch args.optionalString("sort") {
            case "size": items.sort { $0.size > $1.size }
            case "name": items.sort { $0.name < $1.name }
            default: break
            }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "functions", extra: ["analysis_complete": .bool(p.status.isComplete)])
            return ToolOutput(v, summary: "\(items.count) functions" + (p.status.isComplete ? "" : " (analysis in progress)"), nextCursor: next)
        },
        ToolSpec(
            name: "function_info", title: "Function info",
            description: "Details of the function starting at or containing an address: bounds, blocks, callers, callees, flags.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let a = try args.address(in: s)
            guard let f = p.function(at: a) ?? p.function(containing: a) else { throw .notFound("no function contains \(a.hex)") }
            var obj = JSONValue.from(FunctionDTO(f, p, callers: true)).objectValue ?? [:]
            obj["low"] = .string(f.lowAddress.hex)
            obj["high"] = .string(f.highAddress.hex)
            obj["has_indirect_jumps"] = .bool(f.hasIndirectJumps)
            obj["callees"] = .array(f.callees.map { .object(["address": .string($0.hex), "name": .string(p.name(at: $0) ?? $0.hex)]) })
            obj["callers"] = .array(p.callers(of: f.address).map { .object(["address": .string($0.hex), "name": .string(p.name(at: $0) ?? $0.hex)]) })
            obj["comment"] = p.comment(at: f.address).map { .string($0) } ?? .null
            obj["import_name"] = f.importName.map { .string($0) } ?? .null
            return ToolOutput(.object(obj), summary: "\(p.name(at: f.address) ?? f.address.hex): \(f.instructionCount) instructions, \(f.blocks.count) blocks")
        },
    ]
}
