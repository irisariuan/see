import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeDWARF
import SeeTypes
import Foundation
import Synchronization

/// DWARF debug info: units, functions (params/locals), types, line table, and applying names.
/// Debug info comes from the binary itself or from a dSYM (found next to the binary, or
/// `dsym_path`). Parsed data is cached per open binary.
enum DWARFTools {
    // MARK: Cache

    private final class Entry: @unchecked Sendable {
        weak var program: Program?
        let dsymPath: String?
        let allowMismatch: Bool
        let info: DWARFDebugInfo
        init(program: Program, dsymPath: String?, allowMismatch: Bool, info: DWARFDebugInfo) {
            self.program = program
            self.dsymPath = dsymPath
            self.allowMismatch = allowMismatch
            self.info = info
        }
    }
    private static let cache = Mutex<[Entry]>([])

    /// Debug info for a session (cached).
    static func info(_ s: Session, dsymPath: String?, allowMismatch: Bool) throws(SeeError) -> DWARFDebugInfo {
        let program = s.program
        if let e = cache.withLock({ c -> Entry? in
            c.removeAll { $0.program == nil }
            return c.first { $0.program === program && $0.dsymPath == dsymPath && $0.allowMismatch == allowMismatch }
        }) { return e.info }
        let info = try DWARFDebugInfo.load(for: s.image, binaryURL: s.program.url, dsymPath: dsymPath, requireUUIDMatch: !allowMismatch)
        cache.withLock { $0.append(Entry(program: program, dsymPath: dsymPath, allowMismatch: allowMismatch, info: info)) }
        return info
    }

    static func info(_ args: ToolArguments) throws(SeeError) -> (Session, DWARFDebugInfo) {
        let s = try args.session()
        return (s, try info(s, dsymPath: args.optionalString("dsym_path"), allowMismatch: args.bool("allow_uuid_mismatch", default: false)))
    }

    // MARK: JSON

    static func opt(_ s: String?) -> JSONValue { s.map { .string($0) } ?? .null }
    static func opt(_ i: Int?) -> JSONValue { i.map { .int(Int64($0)) } ?? .null }
    static func hex(_ a: UInt64?) -> JSONValue { a.map { .string($0.hex) } ?? .null }

    static func location(_ l: DWARFLocation?) -> JSONValue {
        guard let l else { return .null }
        var o: [String: JSONValue] = ["text": .string(l.description)]
        switch l {
        case .frameOffset(let off): o["kind"] = "frame_offset"; o["offset"] = .int(off)
        case .register(let n, let name): o["kind"] = "register"; o["register"] = .int(Int64(n)); o["register_name"] = opt(name)
        case .registerOffset(let n, let name, let off):
            o["kind"] = "register_offset"; o["register"] = .int(Int64(n)); o["register_name"] = opt(name); o["offset"] = .int(off)
        case .address(let a): o["kind"] = "address"; o["address"] = .string(a.hex)
        case .constant(let v): o["kind"] = "constant"; o["value"] = .int(v)
        case .callFrameCFA: o["kind"] = "cfa"
        case .expression(let b): o["kind"] = "expression"; o["bytes"] = .string(b.map { String(format: "%02x", $0) }.joined())
        case .computed(let c):
            let r = c.rendered
            o["kind"] = r.isValue ? "computed_value" : "computed_address"
            o["expression"] = .string(r.text)
            o["operations"] = .string(c.assembly)
        case .pieces(let p):
            o["kind"] = "pieces"
            o["pieces"] = .array(p.map { ["size_bits": .int(Int64($0.sizeInBits)), "bit_offset": $0.bitOffset.map { .int(Int64($0)) } ?? .null,
                                          "location": location($0.location)] })
        case .implicitValue(let b): o["kind"] = "implicit_value"; o["bytes"] = .string(b.map { String(format: "%02x", $0) }.joined())
        case .optimizedOut: o["kind"] = "optimized_out"
        case .list(let entries):
            o["kind"] = "list"
            o["entries"] = .array(entries.prefix(32).map { e in
                ["low": hex(e.range?.low), "high": hex(e.range?.high), "location": location(e.location)]
            })
        }
        return .object(o)
    }

    static func variable(_ v: DWARFVariable, _ g: DWARFTypeGraph) -> JSONValue {
        ["name": opt(v.name), "type": .string(g.name(of: v.type)), "type_id": opt(v.type?.description), "location": location(v.location),
         "decl_line": opt(v.declLine), "artificial": .bool(v.isArtificial), "scope_depth": .int(Int64(v.scopeDepth))]
    }

    static func ranges(_ r: [DWARFRange]) -> JSONValue { .array(r.map { ["low": .string($0.low.hex), "high": .string($0.high.hex)] }) }

    static func function(_ f: DWARFFunction, _ g: DWARFTypeGraph, details: Bool) -> JSONValue {
        var o: [String: JSONValue] = [
            "name": opt(f.name), "linkage_name": opt(f.linkageName), "qualified_name": opt(f.qualifiedName),
            "entry": hex(f.entry), "low_pc": hex(f.lowPC), "high_pc": hex(f.highPC), "ranges": ranges(f.ranges),
            "decl_file": opt(f.declFile), "decl_line": opt(f.declLine), "return_type": .string(g.name(of: f.returnType)),
            "external": .bool(f.isExternal), "die_offset": .string(f.dieOffset.hex),
            "parameter_count": .int(Int64(f.parameters.count)), "local_count": .int(Int64(f.locals.count)),
            "inlined_call_count": .int(Int64(f.inlinedCalls.count)),
        ]
        o["signature"] = .string(g.name(of: f.returnType) + " " + (f.displayName ?? "?") + "("
                                 + f.parameters.map { g.declaration(of: $0.type, named: $0.name ?? "") }.joined(separator: ", ") + ")")
        if details {
            o["parameters"] = .array(f.parameters.map { variable($0, g) })
            o["locals"] = .array(f.locals.map { variable($0, g) })
            o["frame_base"] = location(f.frameBase)
            o["inlined_calls"] = .array(f.inlinedCalls.prefix(50).map {
                ["name": opt($0.name), "ranges": ranges($0.ranges), "entry": hex($0.entry), "call_file": opt($0.callFile),
                 "call_line": opt($0.callLine), "call_column": opt($0.callColumn), "depth": .int(Int64($0.depth)),
                 "parameters": .array($0.parameters.map { variable($0, g) }), "locals": .array($0.locals.map { variable($0, g) })]
            })
        }
        return .object(o)
    }

    static func typeSummary(_ t: DWARFType, _ g: DWARFTypeGraph) -> JSONValue {
        ["id": .string(t.id.description), "kind": .string(t.kind.rawValue), "name": opt(t.qualifiedName ?? t.name),
         "spelling": .string(g.name(of: t.id)), "byte_size": t.byteSize.map { .int(Int64($0)) } ?? .null,
         "declaration": .bool(t.isDeclaration), "members": .int(Int64(t.members.count)), "enumerators": .int(Int64(t.enumerators.count)),
         "decl_file": opt(t.declFile), "decl_line": opt(t.declLine), "target": opt(t.target?.description)]
    }

    static func typeDetail(_ t: DWARFType, _ g: DWARFTypeGraph) -> JSONValue {
        var o = typeSummary(t, g).objectValue ?? [:]
        o["layout"] = .string(g.layout(of: t.id))
        o["fields"] = .array(t.members.map { m in
            ["name": opt(m.name), "type": .string(g.name(of: m.type)), "type_id": opt(m.type?.description),
             "byte_offset": m.byteOffset.map { .int(Int64($0)) } ?? .null, "bit_size": m.bitSize.map { .int(Int64($0)) } ?? .null,
             "bit_offset": m.bitOffset.map { .int(Int64($0)) } ?? .null, "size": g.size(of: m.type).map { .int(Int64($0)) } ?? .null,
             "base_class": .bool(m.isBaseClass), "static": .bool(m.isStatic)]
        })
        if !t.enumerators.isEmpty { o["values"] = .array(t.enumerators.map { ["name": .string($0.name), "value": .int($0.value)] }) }
        if !t.dimensions.isEmpty { o["dimensions"] = .array(t.dimensions.map { $0.count.map { .int(Int64($0)) } ?? .null }) }
        return .object(o)
    }

    static let dsymProps: [String: JSONValue] = [
        "dsym_path": Schema.string("dSYM bundle or DWARF file to use instead of embedded DWARF / the dSYM found next to the binary."),
        "allow_uuid_mismatch": Schema.boolean("Use a dSYM whose UUID differs from the binary's (results may be wrong).", default: false),
    ]

    static func props(_ p: [String: JSONValue]) -> [String: JSONValue] { p.merging(dsymProps) { a, _ in a } }

    // MARK: Specs

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "dwarf_info", title: "DWARF info",
            description: "Summarise the DWARF debug info of a binary: where it came from (embedded, or a dSYM with its UUID and whether it matches the binary), debug sections and sizes, and compile units with producer, language and DWARF version. With counts=true (default) also parses all DIEs and reports function/global/type counts and parse time. Names and paths come from the target binary.",
            inputSchema: Schema.object(props(["binary_id": Schema.binaryID,
                                              "counts": Schema.boolean("Parse all DIEs and report counts.", default: true),
                                              "limit": Schema.integer("Maximum units to list.", min: 0, max: 5000, default: 100)]),
                                       required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, info) = try info(args)
            let limit = try args.int("limit", default: 100, min: 0, max: 5000)
            let units = info.units
            var o: [String: JSONValue] = [
                "source": .string(info.origin.kind.rawValue), "path": .string(info.origin.path), "uuid": opt(info.origin.uuid),
                "binary_uuid": opt(info.origin.binaryUUID), "uuid_match": info.origin.uuidMatch.map { .bool($0) } ?? .null,
                "sections": .object(Dictionary(uniqueKeysWithValues: DWARFSectionKind.allCases.filter { info.sectionNames.contains($0.rawValue) }
                    .map { ($0.rawValue, JSONValue.int(Int64(info.sectionSize($0)))) })),
                "unit_count": .int(Int64(units.count)),
                "versions": .array(Array(Set(units.map(\.version))).sorted().map { .int(Int64($0)) }),
                "languages": .array(Array(Set(units.compactMap(\.language))).sorted().map { .string($0) }),
                "units": .array(units.prefix(limit).map { u in
                    ["offset": .string(u.offset.hex), "kind": .string(u.kind), "version": .int(Int64(u.version)), "name": opt(u.name),
                     "producer": opt(u.producer), "language": opt(u.language), "comp_dir": opt(u.compDir), "low_pc": hex(u.lowPC),
                     "dwarf64": .bool(u.is64BitFormat)]
                }),
            ]
            if args.bool("counts", default: true) {
                o["functions"] = .int(Int64(info.functions.count))
                o["globals"] = .int(Int64(info.globals.count))
                let g = info.typeGraph
                o["types"] = .int(Int64(g.count))
                o["canonical_types"] = .int(Int64(g.ids.filter(g.isCanonical).count))
                o["parse_seconds"] = .double((info.parseSeconds * 1000).rounded() / 1000)
            }
            let diags = info.diagnostics
            o["diagnostics"] = .array(diags.prefix(20).map { ["unit_offset": .string($0.unitOffset.hex), "message": .string($0.message)] })
            return ToolOutput(.object(o), summary: "\(info.origin.kind.rawValue) DWARF, \(units.count) units" + (info.origin.uuidMatch == false ? " (UUID MISMATCH)" : ""))
        },
        ToolSpec(
            name: "dwarf_functions", title: "DWARF functions",
            description: "Functions from DWARF (subprograms with code), sorted by address: name, linkage name, entry and ranges, declaration file:line, return type, and (details=true) parameters and locals with types and locations (frame offset / register / location list), plus inlined-call summaries. Filter by name substring or by an address inside the function. Paged. Strings come from the target binary.",
            inputSchema: Schema.object(props(["binary_id": Schema.binaryID,
                                              "filter": Schema.string("Case-insensitive substring of the name, qualified or linkage name."),
                                              "address": Schema.string("Only the function containing this address (hex)."),
                                              "details": Schema.boolean("Include parameters, locals and inlined calls.", default: true),
                                              "limit": Schema.limit, "cursor": Schema.cursor]),
                                       required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, info) = try info(args)
            let (offset, limit) = try args.page(defaultLimit: 50, maxLimit: 1000)
            let details = args.bool("details", default: true)
            var fns: [DWARFFunction]
            if let a = args.optionalString("address") {
                guard let addr = AddressParser.parse(a) else { throw .invalidArgument(field: "address", message: "expected hex address") }
                fns = info.function(containing: addr).map { [$0] } ?? []
            } else {
                fns = info.functions
            }
            if let f = args.optionalString("filter")?.lowercased() {
                fns = fns.filter { [$0.name, $0.qualifiedName, $0.linkageName].contains { $0?.lowercased().contains(f) == true } }
            }
            let g = info.typeGraph
            let page = offset < fns.count ? Array(fns[offset..<min(fns.count, offset + limit)]) : []
            let next = offset + page.count < fns.count ? String(offset + page.count) : nil
            return ToolOutput(["functions": .array(page.map { function($0, g, details: details) }), "total": .int(Int64(fns.count)),
                               "offset": .int(Int64(offset)), "returned": .int(Int64(page.count)), "next_cursor": opt(next)],
                              summary: "\(page.count) of \(fns.count) DWARF functions", nextCursor: next)
        },
        ToolSpec(
            name: "dwarf_types", title: "DWARF types",
            description: "Types from DWARF: base, pointer, qualifiers, typedefs, struct/class/union with member offsets and bitfields, enums, arrays, subroutine types. List with a name filter and kind filter (paged; duplicates across compile units collapsed unless all=true), or pass `name` or `id` for one type's full layout dump (offsets, sizes, bitfields). IDs are stable per file (\"t0x…\" DIE offsets). Strings come from the target binary.",
            inputSchema: Schema.object(props(["binary_id": Schema.binaryID,
                                              "filter": Schema.string("Case-insensitive substring of the type name."),
                                              "kind": Schema.enumeration("Only this kind.", DWARFTypeKind.allCases.map(\.rawValue)),
                                              "name": Schema.string("Exact type name (\"point\", \"ns::Widget\"): return its layout."),
                                              "id": Schema.string("Type id from a previous result (\"t0x1a2b\"): return its layout."),
                                              "all": Schema.boolean("Include per-unit duplicates and forward declarations.", default: false),
                                              "limit": Schema.limit, "cursor": Schema.cursor]),
                                       required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, info) = try info(args)
            let g = info.typeGraph
            if let idText = args.optionalString("id") {
                guard let id = DWARFTypeID(string: idText), let t = g[id] else { throw .notFound("no DWARF type \(idText)") }
                return ToolOutput(["type": typeDetail(t, g)], summary: g.name(of: id))
            }
            if let name = args.optionalString("name") {
                let candidates = g.lookup(name: name).compactMap { g[$0] }
                guard let t = g.definition(named: name) ?? candidates.first else {
                    throw .notFound("no DWARF type named '\(name)'; use dwarf_types with filter to search")
                }
                return ToolOutput(["type": typeDetail(t, g), "matches": .int(Int64(candidates.count))], summary: g.layout(of: t.id).components(separatedBy: "\n").first ?? name)
            }
            let (offset, limit) = try args.page(defaultLimit: 100, maxLimit: 1000)
            let all = args.bool("all", default: false)
            let kind = args.optionalString("kind").flatMap(DWARFTypeKind.init(rawValue:))
            let filter = args.optionalString("filter")?.lowercased()
            var list: [DWARFType] = []
            for id in g.ids {
                guard let t = g[id] else { continue }
                if !all && (!g.isCanonical(id) || t.isDeclaration) { continue }
                if let kind, t.kind != kind { continue }
                if let filter {
                    guard let n = (t.qualifiedName ?? t.name)?.lowercased(), n.contains(filter) else { continue }
                } else if !all && t.name == nil && t.kind != .structure && t.kind != .union && t.kind != .enumeration {
                    continue // unnamed pointers/qualifiers/arrays are noise in a listing
                }
                list.append(t)
            }
            let page = offset < list.count ? Array(list[offset..<min(list.count, offset + limit)]) : []
            let next = offset + page.count < list.count ? String(offset + page.count) : nil
            return ToolOutput(["types": .array(page.map { typeSummary($0, g) }), "total": .int(Int64(list.count)), "offset": .int(Int64(offset)),
                               "returned": .int(Int64(page.count)), "next_cursor": opt(next)],
                              summary: "\(page.count) of \(list.count) types", nextCursor: next)
        },
        ToolSpec(
            name: "dwarf_import_type", title: "Import DWARF type",
            description: "Import a type by its DWARF ID and bring its referenced layouts into the type archive as one undoable edit. Existing definitions with the same name must match.",
            inputSchema: Schema.object(props(["binary_id": Schema.binaryID,
                                              "id": Schema.string("Type ID returned by dwarf_types.")]),
                                       required: ["binary_id", "id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (s, info) = try info(args)
            let text = try args.string("id")
            let graph = info.typeGraph
            guard let id = DWARFTypeID(string: text), let type = graph[id] else {
                throw .notFound("no DWARF type \(text)")
            }
            var importer = DWARFTypeImport(graph: graph, archive: TypeArchive.forProgram(s.program))
            let names = try importer.apply(type).map(\.name)
            return ToolOutput(["types": .array(names.map(JSONValue.string))], summary: "\(names.count) DWARF type definitions")
        },
        ToolSpec(
            name: "source_line", title: "Source line",
            description: "DWARF line table lookups. With `address`: the file:line:column covering it (and the DWARF function containing it). With `file` and `line`: every statement address for that line (`file` may be a path suffix such as \"main.c\"). File paths come from the target binary.",
            inputSchema: Schema.object(props(["binary_id": Schema.binaryID, "address": Schema.address,
                                              "file": Schema.string("Source file path or suffix (with `line`)."),
                                              "line": Schema.integer("Line number (with `file`).", min: 1)]),
                                       required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (s, info) = try info(args)
            if let file = args.optionalString("file") {
                let line = try args.int("line", default: 0, min: 1)
                let addrs = info.addresses(file: file, line: line)
                let files = info.lineTable.matchingFiles(file).map { info.lineTable.files[$0] }
                if files.isEmpty { throw .notFound("no file matching '\(file)' in the line table") }
                return ToolOutput(["file": .string(file), "line": .int(Int64(line)), "matched_files": .array(files.map { .string($0) }),
                                   "addresses": .array(addrs.map { a in
                                       ["address": .string(a.hex), "function": opt(info.function(containing: a)?.displayName), "label": .string(s.program.label(for: a))]
                                   })],
                                  summary: "\(file):\(line) → \(addrs.count) addresses")
            }
            guard args.optionalString("address") != nil else { throw .invalidArgument(field: "address", message: "pass address, or file and line") }
            let a = try args.address(in: s)
            let fn = info.function(containing: a)
            guard let loc = info.sourceLocation(for: a) else {
                return ToolOutput(["address": .string(a.hex), "found": false, "function": opt(fn?.displayName)], summary: "\(a.hex): no line info")
            }
            return ToolOutput(["address": .string(a.hex), "found": true, "file": .string(loc.file), "line": .int(Int64(loc.line)),
                               "column": .int(Int64(loc.column)), "row_address": .string(loc.address.hex), "is_statement": .bool(loc.isStatement),
                               "function": opt(fn?.displayName), "function_entry": hex(fn?.entry)],
                              summary: "\(a.hex) → \((loc.file as NSString).lastPathComponent):\(loc.line)")
        },
        ToolSpec(
            name: "dwarf_apply", title: "Apply DWARF names",
            description: "Name unnamed functions (sub_*) and globals from DWARF debug info (embedded, the dSYM next to the binary, or dsym_path; the dSYM UUID must match the binary unless allow_uuid_mismatch). Addresses that already have a real name are kept; a DWARF name that already names another address is skipped. Each rename is one undoable edit. dry_run reports without changing anything. Optionally adds file:line comments at function entries and defines functions the analysis missed. Wait for analysis first for best results.",
            inputSchema: Schema.object(props(["binary_id": Schema.binaryID,
                                              "dry_run": Schema.boolean("Report only.", default: false),
                                              "functions": Schema.boolean("Rename functions.", default: true),
                                              "globals": Schema.boolean("Rename globals.", default: true),
                                              "line_comments": Schema.boolean("Add file:line comments at function entries without a comment.", default: false),
                                              "define_functions": Schema.boolean("Define functions at DWARF entries the analysis did not find.", default: false),
                                              "limit": Schema.integer("Maximum per-address items to return.", min: 0, max: 5000, default: 200)]),
                                       required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (s, info) = try info(args)
            let opts = DWARFApplyOptions(dryRun: args.bool("dry_run", default: false), renameFunctions: args.bool("functions", default: true),
                                         renameGlobals: args.bool("globals", default: true), lineComments: args.bool("line_comments", default: false),
                                         defineFunctions: args.bool("define_functions", default: false),
                                         maxItems: try args.int("limit", default: 200, min: 0, max: 5000))
            let r = DWARFImporter(info: info).apply(to: s.program, options: opts)
            var o = JSONValue.from(r).objectValue ?? [:]
            o["items"] = .array(r.items.map { ["address": .string($0.address.hex), "kind": .string($0.kind), "name": .string($0.name),
                                               "previous_name": opt($0.previousName), "status": .string($0.status.rawValue)] })
            o["source"] = .string(info.origin.kind.rawValue)
            o["dwarf_path"] = .string(info.origin.path)
            o["uuid_match"] = info.origin.uuidMatch.map { .bool($0) } ?? .null
            let verb = r.dryRun ? "would rename" : "renamed"
            return ToolOutput(.object(o), summary: "\(verb) \(r.functionsRenamed) functions and \(r.globalsRenamed) globals (\(r.functionsAlreadyNamed + r.globalsAlreadyNamed) already named, \(r.functionsNameTaken + r.globalsNameTaken) name taken)")
        },
    ]
}
