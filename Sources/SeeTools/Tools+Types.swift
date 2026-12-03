import SeeCore
import SeeAnalysis
import SeeDecompiler
import SeeTypes
import Foundation

/// Type system tools: define C types, inspect and delete them, set function signatures and
/// variable/global types (pushed into the decompiler), and recover structures from accesses.
/// Every edit is undoable through `undo` and persisted with the project.
enum TypeTools {
    static func archive(_ s: Session) -> TypeArchive { TypeArchive.forProgram(s.program) }

    static func memberJSON(_ m: Member, _ a: TypeArchive) -> JSONValue {
        var o: [String: JSONValue] = [
            "offset": .int(Int64(m.offset)),
            "size": a.sizeIfKnown(m.type).map { .int(Int64($0)) } ?? .null,
            "name": .string(m.name),
            "type": .string(a.describe(m.type)),
        ]
        if let b = m.bitSize { o["bit_offset"] = .int(Int64(m.bitOffset ?? 0)); o["bit_size"] = .int(Int64(b)) }
        if let c = m.comment { o["comment"] = .string(c) }
        return .object(o)
    }

    static func typeJSON(_ d: TypeDefinition, _ a: TypeArchive, detail: Bool) -> JSONValue {
        var o: [String: JSONValue] = [
            "name": .string(d.name),
            "kind": .string(d.kind.rawValue),
            "origin": .string(d.origin.rawValue),
            "size": (d.layout.map(\.size) ?? a.sizeIfKnown(.named(d.name))).map { .int(Int64($0)) } ?? .null,
        ]
        guard detail else { return .object(o) }
        if let l = d.layout {
            o["alignment"] = .int(Int64(l.alignment))
            o["members"] = .array(l.members.map { memberJSON($0, a) })
            o["opaque"] = .bool(l.isOpaque)
            if d.kind == .struct {
                // Undefined byte ranges between members (what the layout editor shows as holes).
                var holes: [JSONValue] = []
                var cursor = 0
                for m in l.members where !m.isBitfield {
                    if m.offset > cursor { holes.append(["offset": .int(Int64(cursor)), "size": .int(Int64(m.offset - cursor))]) }
                    cursor = max(cursor, m.offset + (a.sizeIfKnown(m.type) ?? 0))
                }
                if l.size > cursor { holes.append(["offset": .int(Int64(cursor)), "size": .int(Int64(l.size - cursor))]) }
                o["holes"] = .array(holes)
            }
        }
        switch d.body {
        case .enumeration(let e): o["values"] = .array(e.values.map { ["name": .string($0.name), "value": .int($0.value)] })
        case .typedef(let t): o["target"] = .string(a.describe(t))
        case .function(let f): o["prototype"] = .string(CRender.prototype(f, name: d.name, resolver: a))
        default: break
        }
        if let c = d.comment { o["comment"] = .string(c) }
        o["c"] = .string(CRender.definition(d, resolver: a))
        o["used_by"] = .array(a.references(to: d.name).prefix(50).map { .string($0) })
        return .object(o)
    }

    static func function(_ args: ToolArguments, _ s: Session, key: String = "function") throws(SeeError) -> Address {
        let a = try args.address(key, in: s)
        guard s.program.function(at: a) != nil else {
            if let f = s.program.function(containing: a) {
                throw .invalidArgument(field: key, message: "\(a.hex) is inside \(s.program.label(for: f.address)); pass the function start \(f.address.hex)")
            }
            throw .notFound("no function at \(a.hex)")
        }
        return a
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "define_types", title: "Define types",
            description: """
            Parse C declarations and add their types to the binary's type archive: struct/union/enum/typedef \
            definitions, pointers, arrays, function pointers, bitfields, const/volatile, __attribute__((packed)) \
            and #pragma pack. The source is preprocessed first (macros, #if/#ifdef, #include): set sdk=true to \
            resolve #include <…> against the macOS SDK (e.g. c_source "#include <sys/stat.h>"), or pass \
            include_paths and defines. Includes that cannot be found are skipped with a warning. Prototypes \
            whose name matches a function become its signature (apply_prototypes). Redefining a type replaces \
            it; decompiler output that uses it is refreshed. Builtin Darwin types (size_t, FILE, struct stat, …) \
            are always available. Errors report [file:]line:column. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "c_source": Schema.string("C declarations, e.g. \"struct point { int x; int y; };\"."),
                "apply_prototypes": Schema.boolean("Apply prototypes to functions with the same name.", default: true),
                "sdk": Schema.boolean("Search the active macOS SDK (xcrun --show-sdk-path) for #include <…>.", default: false),
                "include_paths": Schema.array("Directories searched for #include (like -I).", items: Schema.string("directory"), maxItems: 64),
                "defines": Schema.array("Macro definitions like -D: NAME, NAME=VALUE or NAME(a)=VALUE.", items: Schema.string("definition"), maxItems: 256),
                "target": Schema.enumeration("Predefined macro set (default: the binary's architecture).",
                                             PreprocessorOptions.Target.allCases.map(\.rawValue)),
            ], required: ["binary_id", "c_source"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = archive(s)
            var pp = a.preprocessorOptions
            pp.useSDK = args.bool("sdk", default: false)
            pp.includePaths = args.raw["include_paths"]?.arrayValue?.compactMap(\.stringValue) ?? []
            pp.defines = args.raw["defines"]?.arrayValue?.compactMap(\.stringValue) ?? []
            if let t = args.optionalString("target") {
                guard let target = PreprocessorOptions.Target(rawValue: t) else {
                    throw .invalidArgument(field: "target", message: "expected one of \(PreprocessorOptions.Target.allCases.map(\.rawValue).joined(separator: ", "))")
                }
                pp.target = target
            }
            if pp.useSDK, DarwinSDK.path() == nil {
                throw .invalidArgument(field: "sdk", message: "no macOS SDK found (xcrun --show-sdk-path failed); pass include_paths instead")
            }
            let r = try a.define(cSource: try args.string("c_source"), applyPrototypes: args.bool("apply_prototypes", default: true), preprocessor: pp)
            let out: JSONValue = [
                "defined": .array(r.defined.map { .string($0) }),
                "replaced": .array(r.replaced.map { .string($0) }),
                "signatures_applied": .array(r.signaturesApplied.map { ["name": .string($0.name), "address": .string($0.address.hex)] }),
                "unmatched_prototypes": .array(r.unmatchedPrototypes.map { .string($0) }),
                "ignored_variables": .array(r.variables.map { .string($0) }),
                "warnings": .array(r.warnings.map { .string($0) }),
            ]
            let n = r.defined.count + r.replaced.count
            return ToolOutput(out, summary: "\(n) type\(n == 1 ? "" : "s") defined" + (r.signaturesApplied.isEmpty ? "" : ", \(r.signaturesApplied.count) signatures applied"))
        },
        ToolSpec(
            name: "list_types", title: "List types",
            description: "List types in the binary's archive (user and recovered types; builtins with include_builtin). Paginated.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "filter": Schema.string("Substring of the type name (case-insensitive)."),
                "kind": Schema.enumeration("Only this kind.", TypeDefinition.Kind.allCases.map(\.rawValue)),
                "include_builtin": Schema.boolean("Include the builtin Darwin/libc types.", default: false),
                "prototypes": Schema.boolean("List function prototypes instead of types: the builtin library (applied only on request: set_function_signature without a prototype) and loaded type libraries, with the imports each matches and whether they are typed. `filter` matches the function name.", default: false),
                "only_imported": Schema.boolean("With prototypes: only those matching an import of this binary.", default: false),
                "limit": Schema.limit, "cursor": Schema.cursor,
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = archive(s)
            let (offset, limit) = try args.page()
            if args.bool("prototypes", default: false) {
                let all = a.knownPrototypes(matching: args.optionalString("filter"), onlyImported: args.bool("only_imported", default: false))
                let page = Array(all.dropFirst(offset).prefix(limit))
                let next = offset + page.count < all.count ? String(offset + page.count) : nil
                var out: [String: JSONValue] = ["total": .int(Int64(all.count))]
                out["prototypes"] = .array(page.map { k in
                    .object(["name": .string(k.name), "c": .string(CRender.prototype(k.prototype, name: k.name, resolver: a)),
                             "source": .string(k.source), "imports": .array(k.importAddresses.map { .string($0.hex) }),
                             "typed": .array(k.typedAddresses.map { .string($0.hex) })])
                })
                if let next { out["next_cursor"] = .string(next) }
                return ToolOutput(.object(out), summary: "\(page.count) of \(all.count) prototypes", nextCursor: next)
            }
            var types = a.allTypes(includeBuiltins: args.bool("include_builtin", default: false))
            if let f = args.optionalString("filter")?.lowercased() { types = types.filter { $0.name.lowercased().contains(f) } }
            if let k = args.optionalString("kind") { types = types.filter { $0.kind.rawValue == k } }
            let page = Array(types.dropFirst(offset).prefix(limit))
            let next = offset + page.count < types.count ? String(offset + page.count) : nil
            var out: [String: JSONValue] = ["types": .array(page.map { typeJSON($0, a, detail: false) }), "total": .int(Int64(types.count))]
            out["signatures"] = .int(Int64(a.signatures().count))
            out["globals"] = .int(Int64(a.globals().count))
            out["variables"] = .int(Int64(a.allLocalTypes().values.reduce(0) { $0 + $1.count }))
            if let next { out["next_cursor"] = .string(next) }
            return ToolOutput(.object(out), summary: "\(page.count) of \(types.count) types", nextCursor: next)
        },
        ToolSpec(
            name: "get_type", title: "Get type",
            description: "A type's layout (members with offset/size/name/type, holes), values or target, its C declaration, and what uses it.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "name": Schema.string("Type name (e.g. \"point\", \"FILE\").")],
                                       required: ["binary_id", "name"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = archive(s)
            var name = try args.string("name")
            for prefix in ["struct ", "union ", "enum "] where name.hasPrefix(prefix) { name = String(name.dropFirst(prefix.count)) }
            guard let d = a.definition(named: name) else { throw .notFound("no type named '\(name)'; see list_types") }
            return ToolOutput(typeJSON(d, a, detail: true), summary: "\(d.kind.rawValue) \(d.name), \(a.sizeIfKnown(.named(d.name)).map { "\($0) bytes" } ?? "size unknown")")
        },
        ToolSpec(
            name: "delete_type", title: "Delete type",
            description: "Delete a user type. Fails while signatures, globals, variables or other types use it unless force is set. Undoable.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "name": Schema.string("Type name."),
                                        "force": Schema.boolean("Delete even when the type is in use.", default: false)],
                                       required: ["binary_id", "name"]),
            annotations: .init(readOnly: false, destructive: true, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = archive(s)
            let name = try args.string("name")
            let users = a.references(to: name)
            if !users.isEmpty, !args.bool("force", default: false) {
                throw .invalidArgument(field: "name", message: "'\(name)' is used by \(users.prefix(5).joined(separator: ", "))\(users.count > 5 ? ", …" : ""); pass force=true")
            }
            try a.deleteType(name)
            return ToolOutput(["deleted": .string(name), "was_used_by": .array(users.map { .string($0) })], summary: "deleted \(name)")
        },
        ToolSpec(
            name: "set_function_signature", title: "Set function signature",
            description: """
            Set a function's prototype from C, e.g. "size_t strlen(const char *s)" (the name in the text is \
            ignored). Omit prototype to use the prototype from a loaded type library (or the builtin libc one) for an import; pass clear=true to remove. \
            The function and its callers are re-decompiled with the typed parameters and return value. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "prototype": Schema.string("C prototype."),
                "calling_convention": Schema.string("Override the calling convention (decompiler model name)."),
                "clear": Schema.boolean("Remove the signature.", default: false),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = archive(s)
            let f = try function(args, s, key: "address")
            if args.bool("clear", default: false) {
                try a.setSignature(nil, at: f)
                return ToolOutput(["address": .string(f.hex), "signature": .null], summary: "signature cleared at \(f.hex)")
            }
            var proto: FunctionPrototype
            if let text = args.optionalString("prototype") {
                proto = try a.parsePrototype(text)
            } else {
                let info = s.program.function(at: f)
                let name = info?.importName ?? s.program.symbol(at: f)?.name ?? ""
                guard let p = a.libraryPrototype(forImport: name)?.prototype ?? a.libraryPrototype(forImport: s.program.name(at: f) ?? "")?.prototype else {
                    throw .invalidArgument(field: "prototype", message: "no builtin prototype for '\(s.program.name(at: f) ?? f.hex)'; pass prototype")
                }
                proto = p
            }
            if let cc = args.optionalString("calling_convention") { proto.callingConvention = cc }
            proto.name = nil
            try a.setSignature(proto, at: f)
            let text = CRender.prototype(proto, name: s.program.name(at: f) ?? f.hex, resolver: a)
            return ToolOutput(["address": .string(f.hex), "signature": .string(text), "callers": .int(Int64(s.program.callers(of: f).count))],
                              summary: text)
        },
        ToolSpec(
            name: "set_variable_type", title: "Set variable type",
            description: """
            Type a decompiler variable (function + variable, the decompiler's original name such as \
            "param_1", "local_18", "uVar2"; user renames are accepted too) or a global (address). The type is C, \
            e.g. "struct point *", "char[16]". Empty type clears it. Pseudocode is refreshed; undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "function": Schema.string("Function (address or name) owning the variable."),
                "variable": Schema.string("Variable name in the pseudocode."),
                "address": Schema.string("Global variable address (instead of function + variable)."),
                "name": Schema.string("Globals: optional name to give the variable."),
                "type": Schema.string("C type; empty clears."),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = archive(s)
            let text = args.optionalString("type")
            let type = try text.map { t throws(SeeError) in try a.parseType(t) }
            if let g = try args.optionalAddress("address", in: s) {
                try a.setGlobalType(type, at: g, name: args.optionalString("name"))
                return ToolOutput(["address": .string(g.hex), "type": type.map { .string(a.describe($0)) } ?? .null],
                                  summary: type.map { "\(g.hex): \(a.describe($0))" } ?? "cleared type at \(g.hex)")
            }
            let f = try function(args, s)
            var v = try args.string("variable")
            // Accept a user rename: map it back to the decompiler's name.
            if let original = s.program.localNames(function: f).first(where: { $0.value == v })?.key { v = original }
            try a.setLocalType(type, function: f, variable: v)
            var out: [String: JSONValue] = ["function": .string(f.hex), "variable": .string(v), "type": type.map { .string(a.describe($0)) } ?? .null]
            // Push now so a stale variable name is reported here rather than silently ignored.
            _ = try? s.decompiler.decompile(f)
            let issues = a.lastSyncIssues.filter { $0.contains(f.hex) && $0.contains(v) }
            if !issues.isEmpty { out["warnings"] = .array(issues.map { .string($0) }) }
            return ToolOutput(.object(out), summary: type.map { "\(v): \(a.describe($0))" } ?? "cleared type of \(v)")
        },
        ToolSpec(
            name: "recover_struct", title: "Recover structure",
            description: """
            Infer a structure from the field accesses made through a pointer variable (Ghidra's Auto Create \
            Structure): loads/stores at constant offsets, following the pointer into callees, through globals it is \
            stored in and into callers that pass it. Returns the proposed \
            struct (members, holes, C) and the accesses; apply=true adds it to the archive and types the variable. \
            Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "function": Schema.string("Function (address or name)."),
                "variable": Schema.string("Pointer variable (e.g. \"param_1\")."),
                "name": Schema.string("Name for the new struct (default struct_<var>_<function>)."),
                "apply": Schema.boolean("Create the struct and type the variable.", default: false),
                "follow_callees": Schema.boolean("Also collect accesses in functions the pointer is passed to.", default: true),
                "follow_globals": Schema.boolean("Also collect accesses where other functions reload the pointer from a global it is stored in.", default: true),
                "follow_callers": Schema.boolean("For a parameter, also collect accesses callers make through the value they pass.", default: true),
            ], required: ["binary_id", "function", "variable"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = archive(s)
            let f = try function(args, s)
            var v = try args.string("variable")
            if let original = s.program.localNames(function: f).first(where: { $0.value == v })?.key { v = original }
            let r = try StructRecovery.recover(archive: a, decompiler: s.decompiler, function: f, variable: v,
                                               name: args.optionalString("name"), followCallees: args.bool("follow_callees", default: true),
                                               followGlobals: args.bool("follow_globals", default: true),
                                               followCallers: args.bool("follow_callers", default: true),
                                               apply: args.bool("apply", default: false))
            var out = typeJSON(r.definition, a, detail: true).objectValue ?? [:]
            // The proposal is not in the archive unless applied: render with a scratch resolver.
            out["c"] = .string(CRender.definition(r.definition, resolver: a))
            out["applied"] = .bool(r.applied)
            out["variable"] = .string(v)
            out["variable_type"] = .string(CRender.declaration(r.variableType, name: "", resolver: nil))
            out["accesses"] = .array(r.accesses.prefix(200).map { x in
                var o: [String: JSONValue] = ["offset": .int(Int64(x.offset)), "size": .int(Int64(x.size)), "kind": .string(x.kind.rawValue),
                                              "address": .string(x.address.hex), "function": .string(x.function.hex)]
                if x.isFloat { o["float"] = true }
                if x.isPointer { o["pointer"] = true }
                if let c = x.callee { o["callee"] = .string(c.hex) }
                return .object(o)
            })
            out["conflicts"] = .int(Int64(r.conflicts.count))
            let n = r.definition.layout?.members.count ?? 0
            return ToolOutput(.object(out), summary: "\(r.definition.name): \(n) fields, \(r.definition.layout?.size ?? 0) bytes" + (r.applied ? " (applied)" : " (proposal)"))
        },
    ]
}
