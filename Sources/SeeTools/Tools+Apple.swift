import SeeCore
import SeeLoaders
import SeeAnalysis
import Foundation

enum AppleTools {
    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "objc_classes", title: "Objective-C classes",
            description: "Objective-C classes and categories defined in the binary with method counts.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "query": Schema.string("Substring filter on class name."),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let (off, lim) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            struct C: Encodable { var name: String; var address: String; var superclass: String?; var category: Bool; var methods: Int; var ivars: Int; var protocols: [String]; var properties: Int; var swiftName: String?; var superclassSwiftName: String? }
            let items = s.image.objc.classes.filter { q == nil || $0.name.lowercased().contains(q!) || ($0.swiftName?.lowercased().contains(q!) ?? false) }
                .map { C(name: $0.name, address: $0.address.hex, superclass: $0.superclass, category: $0.isCategory, methods: $0.methods.count, ivars: $0.ivars.count, protocols: $0.protocols, properties: $0.properties.count + $0.classProperties.count, swiftName: $0.swiftName,
                        superclassSwiftName: $0.superclass.flatMap { $0.hasPrefix("_Tt") ? SwiftDemangle.symbol($0) : nil }) }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "classes")
            return ToolOutput(v, summary: "\(items.count) classes", nextCursor: next)
        },
        ToolSpec(
            name: "objc_class", title: "Objective-C class",
            description: "Methods (instance and class, with implementation addresses and type encodings), properties (name and attribute string), ivars (name, type encoding, offset) and protocols of one class or category. Swift classes can be named by their demangled name.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "name": Schema.string("Class name, e.g. \"AppDelegate\" or \"NSString(Extras)\".")],
                                       required: ["binary_id", "name"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let name = try args.string("name")
            guard let c = s.image.objc.classNamed(name) else {
                throw .notFound("no Objective-C class named \(name); use objc_classes to list them")
            }
            let methods: [JSONValue] = c.methods.map {
                ["name": .string(c.displayName($0)), "selector": .string($0.selector), "implementation": .string($0.implementation.hex),
                 "types": $0.types.map { .string($0) } ?? .null, "class_method": .bool($0.isClassMethod)]
            }
            func props(_ ps: [ObjCProperty]) -> JSONValue {
                .array(ps.map { ["name": .string($0.name), "attributes": .string($0.attributes), "type": $0.type.map { .string($0) } ?? .null,
                                 "ivar": $0.ivar.map { .string($0) } ?? .null, "readonly": .bool($0.isReadOnly), "class_property": .bool($0.isClassProperty)] })
            }
            let ivarDetails: [JSONValue] = c.ivarList.map {
                ["name": .string($0.name), "type": $0.type.map { .string($0) } ?? .null, "offset": $0.offset.map { .int(Int64($0)) } ?? .null,
                 "size": .int(Int64($0.size)), "offset_address": $0.offsetAddress.map { .string($0.hex) } ?? .null]
            }
            var out: [String: JSONValue] = [
                "name": .string(c.name), "address": .string(c.address.hex), "superclass": c.superclass.map { .string($0) } ?? .null,
                "methods": .array(methods), "ivars": .from(c.ivars), "protocols": .from(c.protocols),
                "instance_method_count": .int(Int64(c.instanceMethods.count)), "class_method_count": .int(Int64(c.classMethods.count)),
                "properties": props(c.properties), "class_properties": props(c.classProperties), "ivar_details": .array(ivarDetails),
                "category": .bool(c.isCategory), "swift": .bool(c.isSwift),
            ]
            if let n = c.swiftName { out["swift_name"] = .string(n) }
            if let n = c.categoryClass { out["category_class"] = .string(n) }
            if let n = c.categoryName { out["category_name"] = .string(n) }
            if let n = c.instanceSize { out["instance_size"] = .int(Int64(n)) }
            return ToolOutput(.object(out), summary: "\(c.name): \(c.methods.count) methods, \(c.properties.count) properties, \(c.ivarList.count) ivars")
        },
        ToolSpec(
            name: "objc_protocols", title: "Objective-C protocols",
            description: "Objective-C protocols defined or referenced in the binary: required and optional methods, properties, adopted protocols and the classes/categories here that adopt them. Pass name for one protocol.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "query": Schema.string("Substring filter on protocol name."),
                                        "name": Schema.string("Exact protocol name for full details."),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            struct M: Encodable { var selector: String; var types: String?; var classMethod: Bool; var optional: Bool }
            struct P: Encodable { var name: String; var attributes: String }
            struct D: Encodable { var name: String; var address: String; var swiftName: String?; var protocols: [String]; var methods: [M]; var properties: [P]; var adoptingClasses: [String] }
            func detail(_ p: ObjCProtocol) -> D {
                D(name: p.name, address: p.address.hex, swiftName: p.swiftName, protocols: p.protocols,
                  methods: p.methods.map { M(selector: $0.selector, types: $0.types, classMethod: $0.isClassMethod, optional: $0.isOptional) },
                  properties: p.properties.map { P(name: $0.name, attributes: $0.attributes) }, adoptingClasses: p.adoptingClasses)
            }
            if let name = args.optionalString("name") {
                guard let p = s.image.objc.protocolNamed(name) else { throw .notFound("no Objective-C protocol named \(name); use objc_protocols to list them") }
                return ToolOutput(JSONValue.from(detail(p)), summary: "\(p.name): \(p.methods.count) methods, \(p.adoptingClasses.count) adopters")
            }
            let (off, lim) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            struct S: Encodable { var name: String; var address: String; var swiftName: String?; var required: Int; var optional: Int; var properties: Int; var protocols: [String]; var adoptingClasses: [String] }
            let items = s.image.objc.protocols.filter { q == nil || $0.name.lowercased().contains(q!) }
                .map { S(name: $0.name, address: $0.address.hex, swiftName: $0.swiftName, required: $0.requiredMethods.count, optional: $0.optionalMethods.count,
                         properties: $0.properties.count, protocols: $0.protocols, adoptingClasses: $0.adoptingClasses) }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "protocols")
            return ToolOutput(v, summary: "\(items.count) protocols", nextCursor: next)
        },
        ToolSpec(
            name: "swift_types", title: "Swift types",
            description: "Swift nominal types (classes, structs, enums) and protocols from the __swift5_* reflection metadata, with field, vtable and conformance counts. Works on stripped binaries.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "query": Schema.string("Substring filter on the qualified type name."),
                                        "kind": Schema.enumeration("Only this kind.", ["class", "struct", "enum", "protocol"]),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let (off, lim) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            let kind = args.optionalString("kind")
            if let kind, SwiftContextKind(rawValue: kind) == nil { throw .invalidArgument(field: "kind", message: "kind must be class, struct, enum or protocol") }
            let meta = s.image.swift
            struct T: Encodable { var name: String; var kind: String; var address: String; var module: String; var parent: String?; var superclass: String?; var fields: Int; var methods: Int; var conformances: [String]; var generic: Bool }
            let items = meta.types.filter { (kind == nil || $0.kind.rawValue == kind) && (q == nil || $0.fullName.lowercased().contains(q!)) }
                .map { t in T(name: t.displayName, kind: t.kind.rawValue, address: t.address.hex, module: t.module, parent: t.parent, superclass: t.superclass,
                              fields: t.fields.count, methods: t.kind == .protocol ? t.protocolRequirements.count : t.vtable.count,
                              conformances: meta.conformances(of: t).map(\.protocolName), generic: t.isGeneric) }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "types",
                                     extra: ["total_types": .int(Int64(meta.types.count)), "total_conformances": .int(Int64(meta.conformances.count))])
            return ToolOutput(v, summary: "\(items.count) Swift types", nextCursor: next)
        },
        ToolSpec(
            name: "swift_type", title: "Swift type",
            description: "One Swift type by name or descriptor address: fields with demangled types, enum cases, generic signature, superclass, vtable (kind, flags, implementation and its current name), overrides, conformances with witness tables, associated types, and protocol requirements.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "name": Schema.string("Qualified (\"main.Dog\"), simple or mangled type name."),
                                        "address": Schema.string("Type descriptor address (hex).")], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let meta = s.image.swift
            var found: SwiftType?
            if let a = try args.optionalAddress("address", in: s) { found = meta.type(at: a) }
            else if let n = args.optionalString("name") { found = meta.type(named: n) }
            else { throw .invalidArgument(field: "name", message: "pass name or address") }
            guard let t = found else { throw .notFound("no Swift type matches; use swift_types to list them") }
            func addr(_ a: Address?) -> JSONValue { a.map { .string($0.hex) } ?? .null }
            func current(_ a: Address?) -> JSONValue { a.flatMap { s.program.name(at: $0) }.map { .string($0) } ?? .null }
            var out: [String: JSONValue] = [
                "name": .string(t.displayName), "full_name": .string(t.fullName), "kind": .string(t.kind.rawValue), "address": .string(t.address.hex),
                "module": .string(t.module), "parent": t.parent.map { .string($0) } ?? .null, "mangled_name": .string("$s" + t.mangledName),
                "flags": .string(UInt64(t.flags).hex), "access_function": addr(t.accessFunction),
            ]
            if let g = t.generics { out["generic_signature"] = .string(g.description); out["generic_parameters"] = .int(Int64(g.parameterCount)) }
            if t.kind == .enum {
                out["cases"] = .array(t.enumCases.map { ["name": .string($0.name), "payload": $0.payloadType.map { .string($0) } ?? .null, "indirect": .bool($0.isIndirect)] })
                out["payload_cases"] = .int(Int64(t.numPayloadCases ?? 0)); out["empty_cases"] = .int(Int64(t.numEmptyCases ?? 0))
            } else if t.kind != .protocol {
                out["fields"] = .array(t.fields.map { ["name": .string($0.name), "type": .string($0.typeName), "var": .bool($0.isVar)] })
            }
            if t.kind == .class {
                out["superclass"] = t.superclass.map { .string($0) } ?? .null
                out["vtable_offset"] = t.vtableOffset.map { .int(Int64($0)) } ?? .null
                out["vtable"] = .array(t.vtable.map { m in
                    ["index": .int(Int64(m.index)), "kind": .string(m.kind.rawValue), "label": .string(m.label), "flags": .string(UInt64(m.flags).hex),
                     "instance": .bool(m.isInstance), "dynamic": .bool(m.isDynamic), "async": .bool(m.isAsync), "descriptor": .string(m.descriptor.hex),
                     "implementation": addr(m.implementation), "name": current(m.implementation)]
                })
                out["overrides"] = .array(t.overrides.map { o in
                    ["base_class": .string(o.baseClass), "base_method": .string(o.baseMethod), "label": .string(o.label),
                     "implementation": addr(o.implementation), "name": current(o.implementation)]
                })
            }
            if t.kind == .protocol {
                out["requirements"] = .array(t.protocolRequirements.map { r in
                    ["index": .int(Int64(r.index)), "kind": .string(r.kind.rawValue), "label": .string(r.label), "instance": .bool(r.isInstance),
                     "async": .bool(r.isAsync), "default_implementation": addr(r.defaultImplementation)]
                })
                out["associated_types"] = .from(t.associatedTypeNames)
                out["requirement_signature"] = .from(t.requirementSignature.map(\.description))
                out["conformers"] = .array(meta.conformers(of: t.fullName).map { ["type": .string($0.typeName), "witness_table": addr($0.witnessTable)] })
            } else {
                out["conformances"] = .array(meta.conformances(of: t).map { c in
                    ["protocol": .string(c.protocolName), "descriptor": .string(c.address.hex), "witness_table": addr(c.witnessTable),
                     "retroactive": .bool(c.isRetroactive), "conditional_requirements": .from(c.conditionalRequirements.map(\.description))]
                })
                out["associated_types"] = .array(meta.associatedTypes(of: t).map { a in
                    ["protocol": .string(a.protocolName), "types": .array(a.entries.map { ["name": .string($0.name), "type": .string($0.typeName)] })]
                })
            }
            return ToolOutput(.object(out), summary: "\(t.kind.rawValue) \(t.displayName): \(t.fields.count) fields, \(t.vtable.count) vtable entries")
        },
        ToolSpec(
            name: "swift_conformances", title: "Swift protocol conformances",
            description: "Swift protocol conformance records (type : protocol) with witness table addresses, retroactive and conditional flags.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "type": Schema.string("Substring filter on the conforming type."),
                                        "protocol": Schema.string("Substring filter on the protocol."),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let (off, lim) = try args.page()
            let tq = args.optionalString("type")?.lowercased(), pq = args.optionalString("protocol")?.lowercased()
            struct C: Encodable { var type: String; var `protocol`: String; var descriptor: String; var witnessTable: String?; var typeDescriptor: String?; var retroactive: Bool; var conditionalRequirements: [String]; var resilientWitnesses: Int }
            let items = s.image.swift.conformances
                .filter { (tq == nil || $0.typeName.lowercased().contains(tq!)) && (pq == nil || $0.protocolName.lowercased().contains(pq!)) }
                .map { C(type: $0.typeName, protocol: $0.protocolName, descriptor: $0.address.hex, witnessTable: $0.witnessTable?.hex,
                         typeDescriptor: $0.typeDescriptor?.hex, retroactive: $0.isRetroactive,
                         conditionalRequirements: $0.conditionalRequirements.map(\.description), resilientWitnesses: $0.resilientWitnesses.count) }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "conformances")
            return ToolOutput(v, summary: "\(items.count) conformances", nextCursor: next)
        },
        ToolSpec(
            name: "swift_symbols", title: "Swift symbols",
            description: "Swift-mangled symbols in the binary, demangled, with addresses.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "query": Schema.string("Substring filter on the demangled name."),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let (off, lim) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            struct S: Encodable { var address: String; var mangled: String; var demangled: String }
            let items = s.image.symbols.filter { Demangler.isSwift($0.name) }
                .map { S(address: $0.address.hex, mangled: $0.name, demangled: Demangler.displayName($0.name)) }
                .filter { q == nil || $0.demangled.lowercased().contains(q!) }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "symbols")
            return ToolOutput(v, summary: "\(items.count) Swift symbols", nextCursor: next)
        },
        ToolSpec(
            name: "demangle", title: "Demangle",
            description: "Demangle Swift, C++ or Rust (legacy and v0) symbol names (native, no external tools).",
            inputSchema: Schema.object(["names": Schema.array("Mangled names.", items: Schema.string("name"), maxItems: 500),
                                        "hide_hash": Schema.boolean("Rust: drop the ::h<hash> suffix and [crate hash] disambiguators.")],
                                       required: ["names"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let names = try args.array("names").compactMap(\.stringValue)
            let hide = args.raw["hide_hash"]?.boolValue
            let out: [JSONValue] = names.map { n in
                let d = hide.flatMap { RustDemangler.demangle(n, hideHash: $0) } ?? Demangler.demangle(n)
                return ["mangled": .string(n), "demangled": d.map { .string($0) } ?? .null]
            }
            return ToolOutput(["results": .array(out)], summary: "\(names.count) names")
        },
    ]
}
