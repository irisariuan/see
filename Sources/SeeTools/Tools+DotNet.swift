import SeeCore
import SeeLoaders
import SeeAnalysis
import Foundation

/// .NET assemblies: CLI header and metadata, types, methods, CIL disassembly, managed
/// cross-references and user strings. Managed and mixed-mode PE images open with open_binary
/// like any PE; native code is analysed as usual and these tools cover the managed side.
enum DotNetTools {
    struct TypeDTO: Encodable {
        var token: String; var name: String; var namespace: String; var fullName: String; var kind: String
        var visibility: String; var extends: String?; var methods: Int; var fields: Int; var enclosing: String?
        var properties: Int; var events: Int; var genericParameters: [GenericParamDTO]?; var attributes: [String]?
    }
    struct GenericParamDTO: Encodable { var name: String; var number: Int; var variance: String?; var constraints: [String] }
    struct PropertyDTO: Encodable {
        var token: String; var name: String; var type: String; var parameters: [String]?; var isStatic: Bool
        var getter: String?; var setter: String?; var attributes: [String]?
    }
    struct EventDTO: Encodable {
        var token: String; var name: String; var type: String; var add: String?; var remove: String?; var raise: String?; var attributes: [String]?
    }
    struct AttributeDTO: Encodable {
        var token: String; var target: String; var targetToken: String; var type: String; var text: String
        var arguments: [String]; var named: [CLIMetadata.NamedArgument]; var error: String?
    }
    struct ResourceDTO: Encodable {
        var name: String; var visibility: String; var embedded: Bool; var location: String?; var offset: String
        var size: Int?; var address: String?
    }

    static func attributes(_ token: UInt32, _ md: CLIMetadata) -> [String]? {
        let a = md.customAttributes(of: token).map(\.text)
        return a.isEmpty ? nil : a
    }

    static func genericParameters(_ token: UInt32, _ md: CLIMetadata) -> [GenericParamDTO]? {
        let g = md.genericParams(of: token)
        return g.isEmpty ? nil : g.map { GenericParamDTO(name: $0.name, number: $0.number, variance: $0.variance, constraints: $0.allConstraints) }
    }

    static func propertyDTO(_ p: CLIMetadata.Property, _ md: CLIMetadata) -> PropertyDTO {
        PropertyDTO(token: hex(p.token), name: p.name, type: p.type, parameters: p.parameters.isEmpty ? nil : p.parameters, isStatic: !p.hasThis,
                    getter: p.getter.flatMap { md.method($0) }.map(md.methodName), setter: p.setter.flatMap { md.method($0) }.map(md.methodName),
                    attributes: attributes(p.token, md))
    }

    static func eventDTO(_ e: CLIMetadata.Event, _ md: CLIMetadata) -> EventDTO {
        func name(_ r: Int?) -> String? { r.flatMap { md.method($0) }.map(md.methodName) }
        return EventDTO(token: hex(e.token), name: e.name, type: e.type, add: name(e.adder), remove: name(e.remover), raise: name(e.raiser),
                        attributes: attributes(e.token, md))
    }

    static func attributeDTO(_ a: CLIMetadata.CustomAttribute, _ md: CLIMetadata) -> AttributeDTO {
        AttributeDTO(token: hex(a.token), target: md.itemName(a.parent), targetToken: hex(a.parent), type: a.type, text: a.text,
                     arguments: a.arguments, named: a.named, error: a.error)
    }

    static func resourceDTO(_ r: CLIMetadata.ManifestResource, _ image: LoadedImage) -> ResourceDTO {
        let data = image.manifestResourceData(r)
        return ResourceDTO(name: r.name, visibility: r.isPublic ? "public" : "private", embedded: r.isEmbedded, location: r.implementation,
                           offset: String(format: "0x%x", r.offset), size: data?.size, address: data?.address.hex)
    }
    struct MethodDTO: Encodable {
        var token: String; var name: String; var fullName: String; var returnType: String; var parameters: [String]
        var parameterNames: [String]; var address: String?; var rva: String; var codeSize: Int?; var codeType: String
        var isStatic: Bool; var isAbstract: Bool; var pinvoke: String?; var references: Int
        var genericParameters: [GenericParamDTO]?; var attributes: [String]?
    }
    struct FieldDTO: Encodable {
        var token: String; var name: String; var type: String; var isStatic: Bool; var attributes: [String]?
        var constant: String? = nil; var marshal: String? = nil
    }
    struct RefDTO: Encodable {
        var from: String; var fromToken: String; var address: String; var ilOffset: String; var instruction: String
        var target: String; var targetToken: String; var kind: String
    }

    static func metadata(_ s: Session) throws(SeeError) -> CLIMetadata {
        if let md = s.image.clr { return md }
        if let e = s.image.clrError { throw .malformed("this .NET assembly's metadata could not be parsed: \(e)") }
        throw .invalidArgument(field: "binary_id", message: "\(s.image.file.url.lastPathComponent) is not a .NET assembly (no CLI header)")
    }

    static func codeType(_ m: CLIMetadata.MethodDef) -> String {
        if m.isPInvoke { return "pinvoke" }
        if m.rva == 0 { return m.isAbstract ? "abstract" : "none" }
        return ["il", "native", "optil", "runtime"][Int(m.codeType)]
    }

    static func methodDTO(_ m: CLIMetadata.MethodDef, _ md: CLIMetadata, _ image: LoadedImage, refs: Int) -> MethodDTO {
        MethodDTO(token: hex(m.token), name: m.name, fullName: md.methodName(m), returnType: m.signature.returnType,
                  parameters: m.signature.parameters, parameterNames: m.params.filter { $0.sequence > 0 }.map(\.name),
                  address: image.managedAddress(m)?.hex, rva: String(format: "0x%x", m.rva), codeSize: image.cilBody(m)?.code.count,
                  codeType: codeType(m), isStatic: m.isStatic, isAbstract: m.isAbstract, pinvoke: m.pinvoke, references: refs,
                  genericParameters: genericParameters(m.token, md), attributes: attributes(m.token, md))
    }

    static func hex(_ t: UInt32) -> String { String(format: "0x%08x", t) }

    /// Resolve a method argument: token, `Type::Method(sig)`, `Type::Method`, or an address in its body.
    static func method(_ text: String, _ s: Session) throws(SeeError) -> CLIMetadata.MethodDef {
        _ = try metadata(s)
        if let m = s.image.managedMethod(text) { return m }
        if let a = s.program.resolve(text), let row = s.image.managedIndex?.method(containing: a), let m = s.image.clr?.method(row) { return m }
        throw .notFound("no managed method '\(text)'; pass a token (0x06000001), Namespace.Type::Method or an address inside its IL body (dotnet_methods lists them)")
    }

    static func instructionJSON(_ i: CILInstruction, _ md: CLIMetadata, _ m: CLIMetadata.MethodDef, _ image: LoadedImage) -> JSONValue {
        var o: [String: JSONValue] = [
            "address": .string(i.address.hex), "il_offset": .string(i.label), "mnemonic": .string(i.mnemonic),
            "operands": .string(CILDisassembler.operandText(i, metadata: md, method: m)),
            "bytes": .string((image.bytes(at: i.address, count: i.length).map { $0.map { String(format: "%02x", $0) }.joined() }) ?? ""),
        ]
        if let t = i.token { o["token"] = .string(hex(t)) }
        if !i.branchTargets.isEmpty { o["targets"] = .from(i.branchTargets.map { String(format: "IL_%04x", $0) }) }
        if let t = i.token, t >> 24 == 0x06, let callee = md.method(Int(t & 0xffffff)), let a = image.managedAddress(callee) {
            o["target"] = .string(a.hex)
        }
        return .object(o)
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "dotnet_info", title: ".NET assembly info",
            description: "CLI header and metadata of a .NET (managed or mixed-mode) PE: runtime and metadata versions, CLI flags (ILONLY, 32BITREQUIRED, strong name), entry point, assembly identity, assembly and module references, metadata streams and table row counts, counts of types, methods, fields, properties, events, custom attributes and user strings, assembly/module-level custom attributes (decoded arguments) and security declarations, manifest resources (embedded data address and size, or the file/assembly holding them), File rows, exported and forwarded types, and the debug info in use (Portable PDB tables, embedded or standalone Portable PDB, or Windows PDB) that names locals and maps IL offsets to source lines. pdb_path loads a .pdb for this binary instead of the one found automatically. Managed methods are listed by dotnet_methods and disassembled by disassemble/dotnet_disassemble.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID,
                                        "pdb_path": Schema.string("Portable or Windows PDB to use for local names and source lines (replaces the one found next to the assembly)."),
                                       ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let md = try metadata(s)
            if let p = args.optionalString("pdb_path") {
                s.image.setManagedDebugInfo(try ManagedDebugInfo.load(pdb: URL(fileURLWithPath: (p as NSString).expandingTildeInPath), for: s.image))
            }
            let h = md.header
            var tables: [String: JSONValue] = [:]
            for (id, n) in md.rowCounts.enumerated() where n > 0 { tables[CLIMetadata.tableNames[id] ?? "0x\(String(id, radix: 16))"] = .int(Int64(n)) }
            let native = md.methods.filter(\.isNative).count
            var out: [String: JSONValue] = [
                "runtime_version": .string(h.runtimeVersion), "metadata_version": .string(md.versionString),
                "flags": .from(h.flagNames), "il_only": .bool(h.ilOnly), "mixed_mode": .bool(!h.ilOnly || native > 0),
                "module": .string(md.moduleName), "mvid": md.mvid.map { .string($0) } ?? .null,
                "assembly": md.assembly.map { .string($0.displayName) } ?? .null,
                "assembly_references": .from(md.assemblyRefs.map(\.displayName)),
                "module_references": .from(md.moduleRefs),
                "streams": .from(md.streams), "tables": .object(tables),
                "types": .int(Int64(md.typeDefs.count)), "methods": .int(Int64(md.methods.count)),
                "il_methods": .int(Int64(md.methods.filter(\.isIL).count)), "native_methods": .int(Int64(native)),
                "pinvoke_methods": .int(Int64(md.methods.filter(\.isPInvoke).count)),
                "fields": .int(Int64(md.fields.count)), "member_references": .int(Int64(md.memberRefs.count)),
                "user_strings": .int(Int64(md.userStrings().count)),
                "metadata_rva": .string(String(format: "0x%x", h.metadataRVA)), "metadata_size": .int(Int64(h.metadataSize)),
                "properties": .int(Int64(md.properties.count)), "events": .int(Int64(md.events.count)),
                "custom_attributes": .int(Int64(md.customAttributes.count)), "generic_parameters": .int(Int64(md.genericParams.count)),
                "assembly_attributes": .from(md.customAttributes.filter { $0.parent >> 24 == 0x20 || $0.parent >> 24 == 0x00 }.map { attributeDTO($0, md) }),
                "resources": .from(md.manifestResources.map { resourceDTO($0, s.image) }),
                "security": .from(md.securityDeclarations.map { ["item": md.itemName($0.parent), "action": $0.action,
                                                                 "permissions": $0.permissions.joined(separator: " ")] }),
                "files": .from(md.files.map { ["name": $0.name, "contains_metadata": $0.containsMetadata ? "yes" : "no", "hash": $0.hash] }),
                "exported_types": .from(md.exportedTypes.map { ["type": $0.fullName, "implementation": $0.implementation,
                                                                "forwarder": $0.isForwarder ? "yes" : "no"] }),
                "debug_info": s.image.managedDebugInfo.map { d in
                    .object(["source": .string(d.source), "documents": .from(d.documents),
                             "methods_with_lines": .int(Int64(d.sequencePoints.count)), "methods_with_locals": .int(Int64(d.locals.count))])
                } ?? .null,
                "decompiler": .string("cil: managed methods decompile to C#-like pseudocode (decompile, decompile_many)"),
            ]
            if h.entryPointToken != 0 {
                out["entry_point_token"] = .string(hex(h.entryPointToken))
                out["entry_point"] = .string(h.nativeEntryPoint ? String(format: "native RVA 0x%x", h.entryPointToken) : md.memberName(h.entryPointToken))
            }
            if h.resourcesSize > 0 { out["resources_size"] = .int(Int64(h.resourcesSize)) }
            if h.strongNameSize > 0 { out["strong_name_signature_size"] = .int(Int64(h.strongNameSize)) }
            if h.vtableFixupsSize > 0 { out["vtable_fixups_size"] = .int(Int64(h.vtableFixupsSize)) }
            let name = md.assembly?.name ?? md.moduleName
            return ToolOutput(.object(out), summary: "\(name): .NET \(md.versionString), \(md.typeDefs.count) types, \(md.methods.count) methods\(native > 0 ? ", \(native) native (mixed-mode)" : "")", untrusted: true)
        },
        ToolSpec(
            name: "dotnet_types", title: "List .NET types",
            description: "TypeDefs of a .NET assembly: full name (nested types as Outer/Inner), kind (class, struct, enum, interface, delegate), base type, visibility, token, member counts (methods, fields, properties, events), generic parameters with their constraints (class/struct/new() and types) and custom attributes. Optional substring query on the full name.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "query": Schema.string("Case-insensitive substring of the full type name."),
                "limit": Schema.limit, "cursor": Schema.cursor,
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let md = try metadata(s)
            let (off, limit) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            let items = md.typeDefs.filter { q == nil || $0.fullName.lowercased().contains(q!) }.map { t in
                TypeDTO(token: hex(t.token), name: t.name, namespace: t.namespace, fullName: t.fullName, kind: t.kind,
                        visibility: t.visibility, extends: t.extends, methods: t.methods.count, fields: t.fields.count,
                        enclosing: t.enclosing.flatMap { md.typeDef($0)?.fullName },
                        properties: md.properties(ofType: t.row).count, events: md.events(ofType: t.row).count,
                        genericParameters: genericParameters(t.token, md), attributes: attributes(t.token, md))
            }
            let (v, next) = paginate(items, offset: off, limit: limit, key: "types")
            return ToolOutput(v, summary: "\(items.count) types", untrusted: true, nextCursor: next)
        },
        ToolSpec(
            name: "dotnet_methods", title: "List .NET methods",
            description: "MethodDefs of a .NET assembly named Namespace.Type::Method(params), with token, return type, body address (IL header, or native code in mixed-mode assemblies), IL code size, code type (il, native, pinvoke, abstract, runtime), P/Invoke target and the number of references the body makes. Each method lists its generic parameters (with constraints) and custom attributes. Filter by type (full name) or query (substring of the full method name). With type, the type's properties (accessors) and events (add/remove/raise) are listed; with include_fields, its fields too.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "type": Schema.string("Only methods of this type (full name, e.g. \"Sample.Greeter\" or \"Outer/Inner\")."),
                "query": Schema.string("Case-insensitive substring of Namespace.Type::Method."),
                "include_fields": Schema.boolean("With type: also list the type's fields.", default: false),
                "limit": Schema.limit, "cursor": Schema.cursor,
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let md = try metadata(s)
            let (off, limit) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            var rows = Array(md.methods)
            var extra: [String: JSONValue] = [:]
            if let tn = args.optionalString("type") {
                guard let t = md.typeDefs.first(where: { $0.fullName == tn }) ?? md.typeDefs.first(where: { $0.fullName.lowercased() == tn.lowercased() }) else {
                    throw .notFound("no type '\(tn)' (dotnet_types lists them)")
                }
                rows = t.methods.compactMap { md.method($0) }
                if args.bool("include_fields", default: false) {
                    extra["fields"] = .from(t.fields.compactMap { md.field($0) }.map { FieldDTO(token: hex($0.token), name: $0.name, type: $0.type, isStatic: $0.isStatic,
                                                                                                attributes: attributes($0.token, md),
                                                                                                constant: md.constant(of: $0.token)?.value,
                                                                                                marshal: md.marshal(of: $0.token)?.text) })
                }
                extra["properties"] = .from(md.properties(ofType: t.row).map { propertyDTO($0, md) })
                extra["events"] = .from(md.events(ofType: t.row).map { eventDTO($0, md) })
            }
            if let q { rows = rows.filter { md.methodName($0).lowercased().contains(q) } }
            let idx = s.image.managedIndex
            let page = off < rows.count ? Array(rows[off..<min(rows.count, off + limit)]) : []
            let items = page.map { methodDTO($0, md, s.image, refs: idx?.byMethod[$0.row]?.count ?? 0) }
            let next = off + page.count < rows.count ? String(off + page.count) : nil
            extra["methods"] = .from(items)
            extra["total"] = .int(Int64(rows.count)); extra["offset"] = .int(Int64(off)); extra["returned"] = .int(Int64(items.count))
            extra["next_cursor"] = next.map { .string($0) } ?? .null
            return ToolOutput(.object(extra), summary: "\(rows.count) methods", untrusted: true, nextCursor: next)
        },
        ToolSpec(
            name: "dotnet_disassemble", title: "Disassemble .NET method",
            description: "Decode a managed method's CIL body: header (tiny/fat, maxstack, locals signature), exception clauses (try/catch/filter/finally/fault) and instructions with IL offsets, addresses and resolved tokens (call targets as Namespace.Type::Method(sig), field names, string literals). `listing` is ILDasm-style text. The generic disassemble tool also accepts managed method names and addresses.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "method": Schema.string("Method token (0x06000001), Namespace.Type::Method or Namespace.Type::Method(params), or an address inside its IL body."),
            ], required: ["binary_id", "method"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let md = try metadata(s)
            let m = try method(try args.string("method"), s)
            let body = s.image.cilBody(m)
            var out: [String: JSONValue] = [
                "token": .string(hex(m.token)), "name": .string(md.methodName(m)), "return_type": .string(m.signature.returnType),
                "code_type": .string(codeType(m)),
                "listing": .string(CILDisassembler.listing(method: m, metadata: md, body: body)),
            ]
            if let a = s.image.managedAddress(m) { out["address"] = .string(a.hex) }
            if let body {
                let insns = CILDisassembler.decode(body)
                out["header"] = .string(body.isTiny ? "tiny" : "fat")
                out["max_stack"] = .int(Int64(body.maxStack))
                out["code_size"] = .int(Int64(body.code.count))
                out["code_address"] = .string(body.codeAddress.hex)
                if body.localsToken != 0 { out["locals"] = .string(md.tokenName(body.localsToken)); out["init_locals"] = .bool(body.initLocals) }
                out["exception_clauses"] = .array(body.clauses.map { c -> JSONValue in
                    var o: [String: JSONValue] = [
                        "kind": .string(c.kind), "try": .string(String(format: "IL_%04x-IL_%04x", c.tryStart, c.tryEnd)),
                        "handler": .string(String(format: "IL_%04x-IL_%04x", c.handlerStart, c.handlerEnd)),
                    ]
                    if c.kind == "catch" { o["catch_type"] = .string(md.tokenName(c.catchToken)) }
                    if let f = c.filterStart { o["filter"] = .string(String(format: "IL_%04x", f)) }
                    return .object(o)
                })
                out["instructions"] = .array(insns.map { instructionJSON($0, md, m, s.image) })
                return ToolOutput(.object(out), summary: "\(md.methodName(m)): \(insns.count) CIL instructions", untrusted: true)
            }
            return ToolOutput(.object(out), summary: "\(md.methodName(m)): no IL body (\(codeType(m)))", untrusted: true)
        },
        ToolSpec(
            name: "dotnet_xrefs", title: ".NET cross-references",
            description: "Managed cross-references from CIL bodies: call, callvirt, newobj, jmp, ldftn (calls), ldfld/stfld/ldsfld… (fields), ldstr (strings) and type operands. direction \"to\" lists the instructions referring to target (a method, a field Type::Name, a type, a token, or a user string's text); \"from\" lists what a method's body refers to.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "target": Schema.string("Token (0x0a000003), method (Namespace.Type::Method[(params)]), field (Namespace.Type::Field), type full name, or string text (direction to); a method (direction from)."),
                "direction": Schema.string("\"to\" (default) or \"from\"."),
                "limit": Schema.limit, "cursor": Schema.cursor,
            ], required: ["binary_id", "target"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let md = try metadata(s)
            guard let idx = s.image.managedIndex else { throw .notFound("no managed method bodies") }
            let target = try args.string("target")
            let (off, limit) = try args.page()
            let refs: [CILReference]
            switch args.optionalString("direction") ?? "to" {
            case "from":
                refs = idx.references(from: try method(target, s).row)
            case "to":
                refs = idx.references.filter { r in matches(r.token, target, md) }
            case let d: throw .invalidArgument(field: "direction", message: "'\(d)': expected \"to\" or \"from\"")
            }
            let items = refs.map { r in
                RefDTO(from: md.method(r.fromMethod).map(md.methodName) ?? "?", fromToken: hex(0x0600_0000 | UInt32(r.fromMethod)),
                       address: r.address.hex, ilOffset: String(format: "IL_%04x", r.ilOffset), instruction: r.mnemonic,
                       target: r.kind == .string ? md.tokenName(r.token) : md.memberName(r.token), targetToken: hex(r.token), kind: r.kind.rawValue)
            }
            let (v, next) = paginate(items, offset: off, limit: limit, key: "references")
            return ToolOutput(v, summary: "\(items.count) managed references", untrusted: true, nextCursor: next)
        },
        ToolSpec(
            name: "dotnet_strings", title: "List .NET user strings",
            description: "String literals of a .NET assembly (#US heap, the operands of ldstr) with their tokens and the methods that load them.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "query": Schema.string("Case-insensitive substring filter."),
                "limit": Schema.limit, "cursor": Schema.cursor,
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let md = try metadata(s)
            let (off, limit) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            let idx = s.image.managedIndex
            let all = md.userStrings().filter { q == nil || $0.value.lowercased().contains(q!) }
            let items: [JSONValue] = all.map { u in
                let users = Set((idx?.references(to: u.token) ?? []).map(\.fromMethod)).sorted().compactMap { md.method($0).map(md.methodName) }
                return .object(["token": .string(hex(u.token)), "value": .string(u.value), "referenced_by": .from(users)])
            }
            let page = off < items.count ? Array(items[off..<min(items.count, off + limit)]) : []
            let next = off + page.count < items.count ? String(off + page.count) : nil
            return ToolOutput(.object(["strings": .array(page), "total": .int(Int64(items.count)), "offset": .int(Int64(off)),
                                       "returned": .int(Int64(page.count)), "next_cursor": next.map { .string($0) } ?? .null]),
                              summary: "\(items.count) user strings", untrusted: true, nextCursor: next)
        },
    ]

    /// Whether reference token `t` is the target the caller named.
    static func matches(_ t: UInt32, _ target: String, _ md: CLIMetadata) -> Bool {
        let want = target.trimmingCharacters(in: .whitespaces)
        if want.lowercased().hasPrefix("0x"), let v = UInt32(want.dropFirst(2), radix: 16) { return t == v }
        let name = md.memberName(t)
        if t >> 24 == 0x70 { return md.userString(at: Int(t & 0xffffff)) == want || name == want }
        if name == want { return true }
        if name.replacingOccurrences(of: " ", with: "") == want.replacingOccurrences(of: " ", with: "") { return true }
        if let paren = name.firstIndex(of: "("), String(name[..<paren]) == want { return true }
        return false
    }
}

extension CodeTools {
    /// `disassemble` on a managed method of a .NET image: CIL instructions in the same shape as
    /// native ones. Nil when `text` does not name a managed method.
    static func managedDisassembly(_ s: Session, _ text: String) -> ToolOutput? {
        guard let md = s.image.clr else { return nil }
        var m = s.image.managedMethod(text)
        if m == nil, let a = s.program.resolve(text), let row = s.image.managedIndex?.method(containing: a) { m = md.method(row) }
        guard let m, let body = s.image.cilBody(m) else { return nil }
        let insns = CILDisassembler.decode(body)
        let name = md.methodName(m)
        let items: [JSONValue] = insns.enumerated().map { n, i in
            var o: [String: JSONValue] = [
                "address": .string(i.address.hex),
                "bytes": .string((s.image.bytes(at: i.address, count: i.length).map { $0.map { String(format: "%02x", $0) }.joined() }) ?? ""),
                "mnemonic": .string(i.mnemonic), "operands": .string(CILDisassembler.operandText(i, metadata: md, method: m)),
                "il_offset": .string(i.label),
            ]
            if n == 0 { o["label"] = .string(name) }
            if let t = i.token, t >> 24 == 0x06, let callee = md.method(Int(t & 0xffffff)), let a = s.image.managedAddress(callee) {
                o["target"] = .string(a.hex); o["target_name"] = .string(md.methodName(callee))
            }
            if let c = body.clauses.first(where: { $0.tryStart == i.offset }) { o["comment"] = .string(".try (\(c.kind))") }
            return .object(o)
        }
        return ToolOutput(.object(["instructions": .array(items), "function": .string(name), "architecture": .string("cil"),
                                   "total": .int(Int64(items.count)), "next_cursor": .null]),
                          summary: "\(items.count) CIL instructions in \(name)", untrusted: true)
    }

    /// `decompile` on a managed method of a .NET image: the IL body start the CIL backend
    /// decompiles, an error for managed methods without an IL body, or nil when `text` is not a
    /// managed method (native code of mixed-mode assemblies decompiles as usual).
    static func managedDecompileTarget(_ s: Session, _ text: String) -> Result<Address, SeeError>? {
        guard let md = s.image.clr else { return nil }
        var m = s.image.managedMethod(text)
        if m == nil, let a = s.program.resolve(text), let row = s.image.managedIndex?.method(containing: a) { m = md.method(row) }
        guard let m, !m.isNative else { return nil }
        guard m.isIL, let a = s.image.managedAddress(m), s.image.cilBody(m) != nil else {
            return .failure(.unsupported("\(md.methodName(m)) has no IL body (\(DotNetTools.codeType(m))); nothing to decompile."))
        }
        return .success(a)
    }
}
