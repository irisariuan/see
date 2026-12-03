import SeeCore
import SeeLoaders
import SeeAnalysis
import SeePDB
import SeeTypes
import Foundation
import Synchronization

/// PDB debug info for PE binaries: streams and modules, procedures, data and publics, TPI
/// types, applying names and importing types. The PDB is found next to the binary (CodeView
/// file name, `<binary>.pdb`, symbol-store layout) or given as `pdb_path`, and must match the
/// binary's RSDS GUID and age. Parsed PDBs are cached per open binary.
enum PDBTools {
    // MARK: Cache

    private final class Entry: @unchecked Sendable {
        weak var program: Program?
        let pdbPath: String?
        let allowMismatch: Bool
        let info: PDBDebugInfo
        init(program: Program, pdbPath: String?, allowMismatch: Bool, info: PDBDebugInfo) {
            self.program = program
            self.pdbPath = pdbPath
            self.allowMismatch = allowMismatch
            self.info = info
        }
    }
    private static let cache = Mutex<[Entry]>([])

    private struct WeakProgram: @unchecked Sendable { weak var program: Program? }
    private static let autoApplyPrograms = Mutex<[WeakProgram]>([])

    /// Names a PE program from its PDB after auto-analysis, when a matching one (same GUID and
    /// age) is found next to the binary or where the CodeView record points. `Workspace` marks
    /// the programs it opens (`Workspace.applyPDB`).
    static func enableAutoApply(_ program: Program) {
        _ = autoApplyInstalled
        autoApplyPrograms.withLock { list in
            list.removeAll { $0.program == nil }
            list.append(WeakProgram(program: program))
        }
    }

    private static let autoApplyInstalled: Void = {
        Analyzer.registerPostAnalysisPass(name: "pdb-auto-apply", message: "applying PDB names") { program in
            guard program.image.format == .pe, autoApplyPrograms.withLock({ $0.contains { $0.program === program } }),
                  let info = try? PDBDebugInfo.load(for: program.image, binaryURL: program.url, requireMatch: true) else { return }
            _ = PDBImporter(info: info).apply(to: program, options: .init(maxItems: 0))
        }
    }()

    static func info(_ s: Session, pdbPath: String?, allowMismatch: Bool) throws(SeeError) -> PDBDebugInfo {
        let program = s.program
        if let e = cache.withLock({ c -> Entry? in
            c.removeAll { $0.program == nil }
            return c.first { $0.program === program && $0.pdbPath == pdbPath && $0.allowMismatch == allowMismatch }
        }) { return e.info }
        let info = try PDBDebugInfo.load(for: s.image, binaryURL: s.program.url, pdbPath: pdbPath, requireMatch: !allowMismatch)
        cache.withLock { $0.append(Entry(program: program, pdbPath: pdbPath, allowMismatch: allowMismatch, info: info)) }
        return info
    }

    static func info(_ args: ToolArguments) throws(SeeError) -> (Session, PDBDebugInfo) {
        let s = try args.session()
        return (s, try info(s, pdbPath: args.optionalString("pdb_path"), allowMismatch: args.bool("allow_mismatch", default: false)))
    }

    // MARK: JSON

    static func opt(_ s: String?) -> JSONValue { s.map { .string($0) } ?? .null }
    static func tid(_ t: UInt32) -> String { String(format: "0x%x", t) }

    static func parseTypeID(_ text: String) -> UInt32? {
        let t = text.lowercased().hasPrefix("0x") ? String(text.dropFirst(2)) : text
        return UInt32(t, radix: 16)
    }

    static func origin(_ info: PDBDebugInfo) -> [String: JSONValue] {
        let o = info.origin
        return ["pdb_path": .string(o.path), "guid": .string(o.guid), "age": .int(Int64(o.age)), "dbi_age": o.dbiAge.map { .int(Int64($0)) } ?? .null,
                "binary_guid": opt(o.binaryGUID), "binary_age": o.binaryAge.map { .int(Int64($0)) } ?? .null,
                "binary_pdb_path": opt(o.binaryPDBPath), "matches": o.matches.map { .bool($0) } ?? .null]
    }

    static func typeSummary(_ t: PDBType, _ g: PDBTypeTable) -> JSONValue {
        ["id": .string(tid(t.index)), "kind": .string(t.kind.rawValue), "name": opt(t.name), "unique_name": opt(t.uniqueName),
         "spelling": .string(g.name(of: t.index)), "byte_size": g.size(of: t.index).map { .int(Int64($0)) } ?? .null,
         "forward_reference": .bool(t.isForwardReference), "members": .int(Int64(t.members.count)),
         "enumerators": .int(Int64(t.enumerators.count))]
    }

    static func typeDetail(_ t: PDBType, _ g: PDBTypeTable) -> JSONValue {
        let d = g[g.definition(of: t.index)] ?? t
        var o = typeSummary(d, g).objectValue ?? [:]
        o["layout"] = .string(g.layout(of: d.index))
        o["fields"] = .array(d.members.map { m in
            ["name": .string(m.name), "kind": .string(m.kind.rawValue), "type": .string(g.name(of: m.type)), "type_id": .string(tid(m.type)),
             "byte_offset": .int(Int64(m.offset)), "bit_offset": m.bitOffset.map { .int(Int64($0)) } ?? .null,
             "bit_size": m.bitSize.map { .int(Int64($0)) } ?? .null, "size": g.size(of: m.type).map { .int(Int64($0)) } ?? .null]
        })
        if !d.enumerators.isEmpty { o["values"] = .array(d.enumerators.map { ["name": .string($0.name), "value": .int($0.value)] }) }
        if !d.virtualBases.isEmpty {
            o["virtual_bases"] = .array(d.virtualBases.map { v in
                ["type": .string(g.name(of: v.type)), "type_id": .string(tid(v.type)), "indirect": .bool(v.isIndirect),
                 "vbptr_offset": .int(v.vbptrOffset), "vbtable_index": .int(v.vbtableIndex), "access": .string(v.access.rawValue)]
            })
        }
        if !d.methods.isEmpty {
            o["methods"] = .array(d.methods.map { m in
                ["name": .string(m.name), "signature": .string(g.signature(of: m.type, named: m.name)), "type_id": .string(tid(m.type)),
                 "kind": .string(m.kind.rawValue), "access": .string(m.access.rawValue),
                 "vtable_offset": m.vtableOffset.map { .int(Int64($0)) } ?? .null]
            })
        }
        if !d.nestedTypes.isEmpty {
            o["nested_types"] = .array(d.nestedTypes.map { ["name": .string($0.name), "type": .string(g.name(of: $0.type)), "type_id": .string(tid($0.type))] })
        }
        if d.vfptrType != 0 { o["has_vfptr"] = .bool(true) }
        return .object(o)
    }

    static func variable(_ v: PDBVariable, _ g: PDBTypeTable) -> JSONValue {
        ["name": .string(v.name), "type": .string(g.name(of: v.typeIndex)), "type_id": .string(tid(v.typeIndex)),
         "location": .string(v.location.description), "location_detail": location(v.location)]
    }

    static func location(_ l: PDBLocation) -> JSONValue {
        switch l {
        case .registerRelative(let r, let n, let o): ["kind": "register_relative", "register": opt(n), "register_number": .int(Int64(r)), "offset": .int(Int64(o))]
        case .framePointerRelative(let o): ["kind": "frame_relative", "offset": .int(Int64(o))]
        case .register(let r, let n): ["kind": "register", "register": opt(n), "register_number": .int(Int64(r))]
        case .subfieldRegister(let r, let n, let p): ["kind": "subfield_register", "register": opt(n), "register_number": .int(Int64(r)), "parent_offset": .int(Int64(p))]
        case .optimizedOut: ["kind": "optimized_out"]
        case .ranges(let rs):
            ["kind": "ranges", "ranges": .array(rs.map { r in
                ["start": .string(r.start.hex), "end": .string((r.start &+ UInt64(r.length)).hex), "location": location(r.location),
                 "gaps": .array(r.gaps.map { ["offset": .int(Int64($0.offset)), "length": .int(Int64($0.length))] })]
            })]
        }
    }

    /// Variables, blocks and inline sites of a procedure.
    static func functionDetail(_ f: PDBFunction, _ g: PDBTypeTable) -> [String: JSONValue] {
        var o: [String: JSONValue] = ["parameters": .array(f.parameters.map { variable($0, g) }), "locals": .array(f.locals.map { variable($0, g) })]
        o["blocks"] = .array(f.blocks.map { b in
            ["name": opt(b.name), "address": .string(b.address.hex), "size": .int(Int64(b.size)), "depth": .int(Int64(b.depth)),
             "locals": .array(b.locals.map { variable($0, g) })]
        })
        o["inline_sites"] = .array(f.inlineSites.map { i in
            ["name": .string(i.name), "depth": .int(Int64(i.depth)), "file": opt(i.file), "line": i.line.map { .int(Int64($0)) } ?? .null,
             "ranges": .array(i.ranges.map { ["address": .string($0.address.hex), "size": .int(Int64($0.size))] }),
             "parameters": .array(i.parameters.map { variable($0, g) }), "locals": .array(i.locals.map { variable($0, g) })]
        })
        if let fs = f.frameSize { o["frame_size"] = .int(Int64(fs)) }
        o["local_base"] = opt(f.localBase)
        o["parameter_base"] = opt(f.parameterBase)
        return o
    }

    static let pdbProps: [String: JSONValue] = [
        "pdb_path": Schema.string("PDB file to use instead of the one found next to the binary (CodeView file name, <binary>.pdb, or a symbol-store layout)."),
        "allow_mismatch": Schema.boolean("Use a PDB whose GUID/age differs from the binary's CodeView record (results may be wrong).", default: false),
    ]

    static func props(_ p: [String: JSONValue]) -> [String: JSONValue] { p.merging(pdbProps) { a, _ in a } }

    // MARK: Specs

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "pdb_info", title: "PDB info",
            description: "Summarise the PDB of a PE binary: where it was found, its GUID and age and whether they match the binary's CodeView (RSDS) record, MSF block size and stream count, DBI machine, counts of procedures, data symbols, publics and types, and the modules (compilands) with their object files. Names and paths come from the target's PDB.",
            inputSchema: Schema.object(props(["binary_id": Schema.binaryID,
                                              "limit": Schema.integer("Maximum modules to list.", min: 0, max: 5000, default: 100)]),
                                       required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, info) = try info(args)
            let limit = try args.int("limit", default: 100, min: 0, max: 5000)
            var o = origin(info)
            o["block_size"] = .int(Int64(info.msf.blockSize))
            o["streams"] = .int(Int64(info.msf.streamCount))
            o["machine"] = .string(String(format: "0x%04x", info.machine))
            o["functions"] = .int(Int64(info.functions.count))
            o["globals"] = .int(Int64(info.globals.count))
            o["publics"] = .int(Int64(info.publics.count))
            o["types"] = .int(Int64(info.types.count))
            o["thunks"] = .int(Int64(info.thunks.count))
            o["constants"] = .int(Int64(info.constants.count))
            o["user_types"] = .int(Int64(info.userTypes.count))
            o["line_rows"] = .int(Int64(info.lines.rows.count))
            o["source_files"] = .int(Int64(info.lines.files.count))
            o["global_hash"] = info.globalHash.map { .int(Int64($0.count)) } ?? .null
            o["public_hash"] = info.publicHash.map { .int(Int64($0.count)) } ?? .null
            o["fastlink"] = .bool(info.isFastLink)
            o["section_contributions"] = .int(Int64(info.contributions.count))
            o["module_count"] = .int(Int64(info.modules.count))
            o["modules"] = .array(info.modules.prefix(limit).map { m in
                ["index": .int(Int64(m.index)), "name": .string(m.name), "object_file": .string(m.objectFile),
                 "symbol_bytes": .int(Int64(m.symbolBytes)), "source_files": .int(Int64(m.sourceFileCount))]
            })
            o["parse_seconds"] = .double((info.parseSeconds * 1000).rounded() / 1000)
            o["diagnostics"] = .array(info.diagnostics.prefix(20).map { .string($0) })
            let match = info.origin.matches.map { $0 ? "" : " (MISMATCH)" } ?? ""
            return ToolOutput(.object(o), summary: "PDB \((info.origin.path as NSString).lastPathComponent): \(info.functions.count) procedures, \(info.publics.count) publics, \(info.types.count) types\(match)")
        },
        ToolSpec(
            name: "pdb_symbols", title: "PDB symbols",
            description: "Symbols from the PDB, sorted by address: procedures (S_GPROC32/S_LPROC32 with size, module and signature; details adds parameters, locals, blocks and inline sites with their locations), data (S_GDATA32/S_LDATA32 and thread-local S_GTHREAD32/S_LTHREAD32 with type), publics (S_PUB32 decorated names with their undecorated form), thunks (S_THUNK32), constants (S_CONSTANT) and user types (S_UDT). Filter by kind, name substring, or an address inside a procedure; `name` finds an exact name through the PDB's hash tables. Paged. Names come from the target's PDB.",
            inputSchema: Schema.object(props(["binary_id": Schema.binaryID,
                                              "kind": Schema.enumeration("Which symbols.", ["function", "global", "public", "thunk", "constant", "udt"]),
                                              "filter": Schema.string("Case-insensitive substring of the name."),
                                              "name": Schema.string("Exact name, looked up in the global and publics hash tables (any kind)."),
                                              "details": Schema.boolean("Functions: add parameters, locals, blocks and inline sites.", default: false),
                                              "address": Schema.string("Only the procedure containing this address (hex)."),
                                              "limit": Schema.limit, "cursor": Schema.cursor]),
                                       required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, info) = try info(args)
            let (offset, limit) = try args.page(defaultLimit: 100, maxLimit: 2000)
            let kind = args.optionalString("kind") ?? "function"
            let g = info.types
            let details = args.bool("details", default: false)
            func module(_ i: Int?) -> JSONValue { i.flatMap { $0 < info.modules.count ? .string(info.modules[$0].name) : nil } ?? .null }
            func functionJSON(_ f: PDBFunction) -> JSONValue {
                let mt = info.moduleTypes(f.module)
                let tg = mt?.types ?? g
                let ti = mt?.functionType(f) ?? f.typeIndex
                var o: [String: JSONValue] = ["name": .string(f.name), "address": .string(f.address.hex), "rva": .string(UInt64(f.rva).hex),
                                              "size": .int(Int64(f.size)), "global": .bool(f.isGlobal), "type_id": .string(tid(ti)),
                                              "signature": .string(tg.signature(of: ti, named: f.name)), "module": module(f.module)]
                if details { o.merge(functionDetail(f, tg)) { a, _ in a } }
                return .object(o)
            }
            func globalJSON(_ v: PDBGlobal) -> JSONValue {
                let tg = v.module.flatMap { info.moduleTypes($0)?.types } ?? g
                return ["name": .string(v.name), "address": .string(v.address.hex), "rva": .string(UInt64(v.rva).hex), "global": .bool(v.isGlobal),
                        "thread_local": .bool(v.isThreadLocal), "type": .string(tg.name(of: v.typeIndex)), "type_id": .string(tid(v.typeIndex)),
                        "module": module(v.module)]
            }
            if let name = args.optionalString("name") {
                let found = info.symbols(named: name)
                let list: [JSONValue] = found.map { s in
                    switch s {
                    case .public(let p): ["kind": "public", "name": .string(p.name), "undecorated": .string(PDBNames.undecorate(p.name)), "address": .string(p.address.hex)]
                    case .global(let v): ["kind": "global", "symbol": globalJSON(v)]
                    case .constant(let c): ["kind": "constant", "name": .string(c.name), "value": .int(c.value), "type": .string(g.name(of: c.typeIndex))]
                    case .userType(let u): ["kind": "udt", "name": .string(u.name), "type": .string(g.name(of: u.typeIndex)), "type_id": .string(tid(u.typeIndex))]
                    case .function(let f): ["kind": "function", "symbol": functionJSON(f)]
                    }
                }
                return ToolOutput(["name": .string(name), "symbols": .array(list), "total": .int(Int64(list.count))],
                                  summary: "\(list.count) PDB symbols named \(name)")
            }
            var items: [(String, JSONValue)] = []
            switch kind {
            case "function":
                var fns = info.functions
                if let a = args.optionalString("address") {
                    guard let addr = AddressParser.parse(a) else { throw .invalidArgument(field: "address", message: "expected hex address") }
                    fns = info.function(containing: addr).map { [$0] } ?? []
                }
                items = fns.map { ($0.name, functionJSON($0)) }
            case "global":
                items = info.globals.map { ($0.name, globalJSON($0)) }
            case "thunk":
                items = info.thunks.map { t in
                    (t.name, ["name": .string(t.name), "address": .string(t.address.hex), "size": .int(Int64(t.size)), "kind": .string(t.kind.rawValue),
                              "adjustment": t.adjustment.map { .int(Int64($0)) } ?? .null, "target": opt(t.target), "module": module(t.module)])
                }
            case "constant":
                items = info.constants.map { c in
                    (c.name, ["name": .string(c.name), "value": .int(c.value), "type": .string(g.name(of: c.typeIndex)), "module": module(c.module)])
                }
            case "udt":
                items = info.userTypes.map { u in
                    (u.name, ["name": .string(u.name), "type": .string(g.name(of: u.typeIndex)), "type_id": .string(tid(u.typeIndex)), "module": module(u.module)])
                }
            case "public":
                items = info.publics.map { p in
                    (p.name, ["name": .string(p.name), "undecorated": .string(PDBNames.undecorate(p.name)), "address": .string(p.address.hex),
                              "rva": .string(UInt64(p.rva).hex), "code": .bool(p.isCode), "function": .bool(p.isFunction)])
                }
            default:
                throw .invalidArgument(field: "kind", message: "expected function, global, public, thunk, constant or udt")
            }
            if let f = args.optionalString("filter")?.lowercased() { items = items.filter { $0.0.lowercased().contains(f) } }
            let page = offset < items.count ? Array(items[offset..<min(items.count, offset + limit)]) : []
            let next = offset + page.count < items.count ? String(offset + page.count) : nil
            return ToolOutput(["kind": .string(kind), "symbols": .array(page.map(\.1)), "total": .int(Int64(items.count)), "offset": .int(Int64(offset)),
                               "returned": .int(Int64(page.count)), "next_cursor": opt(next)],
                              summary: "\(page.count) of \(items.count) PDB \(kind) symbols", nextCursor: next)
        },
        ToolSpec(
            name: "pdb_types", title: "PDB types",
            description: "Types from the PDB TPI stream: structures, classes, unions and enums (with member offsets, bitfields and values), pointers, modifiers, arrays and procedure types. List with a name filter and kind filter (paged; forward references hidden unless all=true), or pass `name` or `id` for one type's layout. IDs are TPI type indices (\"0x1004\"). Names come from the target's PDB.",
            inputSchema: Schema.object(props(["binary_id": Schema.binaryID,
                                              "filter": Schema.string("Case-insensitive substring of the type name."),
                                              "kind": Schema.enumeration("Only this kind.", PDBTypeKind.allCases.map(\.rawValue)),
                                              "name": Schema.string("Exact type name: return its layout."),
                                              "id": Schema.string("Type index from a previous result (\"0x1004\"): return its layout."),
                                              "all": Schema.boolean("Include forward references and unnamed helper records.", default: false),
                                              "limit": Schema.limit, "cursor": Schema.cursor]),
                                       required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, info) = try info(args)
            let g = info.types
            if let idText = args.optionalString("id") {
                guard let id = parseTypeID(idText), let t = g[id] else { throw .notFound("no PDB type \(idText)") }
                return ToolOutput(["type": typeDetail(t, g)], summary: g.name(of: id))
            }
            if let name = args.optionalString("name") {
                guard let id = g.lookup(name: name), let t = g[id] else { throw .notFound("no PDB type named '\(name)'; use pdb_types with filter to search") }
                return ToolOutput(["type": typeDetail(t, g)], summary: g.layout(of: id).components(separatedBy: "\n").first ?? name)
            }
            let (offset, limit) = try args.page(defaultLimit: 100, maxLimit: 1000)
            let all = args.bool("all", default: false)
            let kind = args.optionalString("kind").flatMap(PDBTypeKind.init(rawValue:))
            let filter = args.optionalString("filter")?.lowercased()
            var list: [PDBType] = []
            for t in g.types {
                if let kind, t.kind != kind { continue }
                if !all && (t.isForwardReference || [.fieldList, .argList, .other].contains(t.kind)) { continue }
                if let filter {
                    guard let n = t.name?.lowercased(), n.contains(filter) else { continue }
                } else if !all && t.name == nil && !t.isAggregate && t.kind != .enumeration {
                    continue
                }
                list.append(t)
            }
            let page = offset < list.count ? Array(list[offset..<min(list.count, offset + limit)]) : []
            let next = offset + page.count < list.count ? String(offset + page.count) : nil
            return ToolOutput(["types": .array(page.map { typeSummary($0, g) }), "total": .int(Int64(list.count)), "offset": .int(Int64(offset)),
                               "returned": .int(Int64(page.count)), "next_cursor": opt(next)],
                              summary: "\(page.count) of \(list.count) PDB types", nextCursor: next)
        },
        ToolSpec(
            name: "pdb_line", title: "PDB source line",
            description: "Source lines from the PDB's C13 (or C11) line tables: `address` gives file, line and column and the containing procedure; `file` + `line` give the statement addresses of that line (file matched by path suffix). Paths come from the target's PDB.",
            inputSchema: Schema.object(props(["binary_id": Schema.binaryID,
                                              "address": Schema.string("Address to look up (hex)."),
                                              "file": Schema.string("Source file (path suffix, case-insensitive)."),
                                              "line": Schema.integer("Line number in `file`.", min: 1, max: 100_000_000, default: 1)]),
                                       required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, info) = try info(args)
            if let a = args.optionalString("address") {
                guard let addr = AddressParser.parse(a) else { throw .invalidArgument(field: "address", message: "expected hex address") }
                guard let loc = info.sourceLocation(for: addr) else { throw .notFound("no PDB line for \(addr.hex)") }
                return ToolOutput(["address": .string(addr.hex), "file": .string(loc.file), "line": .int(Int64(loc.line)),
                                   "column": loc.column.map { .int(Int64($0)) } ?? .null, "function": opt(loc.function?.name)],
                                  summary: "\(addr.hex): \(loc.file):\(loc.line)")
            }
            guard let file = args.optionalString("file") else { throw .invalidArgument(field: "address", message: "pass address, or file and line") }
            let line = try args.int("line", default: 1, min: 1, max: 100_000_000)
            let addrs = info.lines.addresses(file: file, line: line)
            return ToolOutput(["file": .string(file), "line": .int(Int64(line)), "addresses": .array(addrs.map { .string($0.hex) })],
                              summary: "\(addrs.count) addresses for \(file):\(line)")
        },
        ToolSpec(
            name: "pdb_import_type", title: "Import PDB type",
            description: "Import a PDB type by its TPI index (or name) and bring the layouts it references into the type archive as one undoable edit. Existing definitions with the same name must match.",
            inputSchema: Schema.object(props(["binary_id": Schema.binaryID,
                                              "id": Schema.string("Type index returned by pdb_types (\"0x1004\")."),
                                              "name": Schema.string("Exact type name (instead of id).")]),
                                       required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (s, info) = try info(args)
            let ti: UInt32
            if let text = args.optionalString("id") {
                guard let v = parseTypeID(text), info.types[v] != nil else { throw .notFound("no PDB type \(text)") }
                ti = v
            } else if let name = args.optionalString("name") {
                guard let v = info.types.lookup(name: name) else { throw .notFound("no PDB type named '\(name)'") }
                ti = v
            } else {
                throw .invalidArgument(field: "id", message: "pass id or name")
            }
            var importer = PDBTypeImport(table: info.types, archive: TypeArchive.forProgram(s.program))
            let names = try importer.apply(ti).map(\.name)
            return ToolOutput(["types": .array(names.map(JSONValue.string))], summary: "\(names.count) PDB type definitions")
        },
        ToolSpec(
            name: "pdb_apply", title: "Apply PDB names",
            description: "Name unnamed functions (sub_*) and globals from the binary's PDB: procedures (S_GPROC32/S_LPROC32), data (S_GDATA32/S_LDATA32) and, with publics=true, undecorated S_PUB32 names for anything else. The PDB GUID and age must match the binary unless allow_mismatch. Addresses that already have a real name are kept; a name already used elsewhere is skipped. Each rename is one undoable edit. dry_run reports without changing anything. Wait for analysis first for best results.",
            inputSchema: Schema.object(props(["binary_id": Schema.binaryID,
                                              "dry_run": Schema.boolean("Report only.", default: false),
                                              "functions": Schema.boolean("Rename functions.", default: true),
                                              "globals": Schema.boolean("Rename globals.", default: true),
                                              "publics": Schema.boolean("Also use S_PUB32 public names.", default: true),
                                              "define_functions": Schema.boolean("Define functions at PDB procedures the analysis did not find.", default: false),
                                              "limit": Schema.integer("Maximum per-address items to return.", min: 0, max: 5000, default: 200)]),
                                       required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (s, info) = try info(args)
            let opts = PDBApplyOptions(dryRun: args.bool("dry_run", default: false), renameFunctions: args.bool("functions", default: true),
                                       renameGlobals: args.bool("globals", default: true), usePublics: args.bool("publics", default: true),
                                       defineFunctions: args.bool("define_functions", default: false),
                                       maxItems: try args.int("limit", default: 200, min: 0, max: 5000))
            let r = PDBImporter(info: info).apply(to: s.program, options: opts)
            var o = JSONValue.from(r).objectValue ?? [:]
            o["items"] = .array(r.items.map { ["address": .string($0.address.hex), "kind": .string($0.kind), "name": .string($0.name),
                                               "source": .string($0.source), "previous_name": opt($0.previousName), "status": .string($0.status.rawValue)] })
            o["pdb_path"] = .string(info.origin.path)
            o["matches"] = info.origin.matches.map { .bool($0) } ?? .null
            let verb = r.dryRun ? "would rename" : "renamed"
            return ToolOutput(.object(o), summary: "\(verb) \(r.functionsRenamed) functions and \(r.globalsRenamed) globals (\(r.functionsAlreadyNamed + r.globalsAlreadyNamed) already named, \(r.functionsNameTaken + r.globalsNameTaken) name taken)")
        },
    ]
}
