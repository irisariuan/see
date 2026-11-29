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
            struct C: Encodable { var name: String; var address: String; var superclass: String?; var category: Bool; var methods: Int; var ivars: Int; var protocols: [String] }
            let items = s.image.objc.classes.filter { q == nil || $0.name.lowercased().contains(q!) }
                .map { C(name: $0.name, address: $0.address.hex, superclass: $0.superclass, category: $0.isCategory, methods: $0.methods.count, ivars: $0.ivars.count, protocols: $0.protocols) }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "classes")
            return ToolOutput(v, summary: "\(items.count) classes", nextCursor: next)
        },
        ToolSpec(
            name: "objc_class", title: "Objective-C class",
            description: "Methods (with implementation addresses and type encodings), ivars and protocols of one class or category.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "name": Schema.string("Class name, e.g. \"AppDelegate\" or \"NSString(Extras)\".")],
                                       required: ["binary_id", "name"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let name = try args.string("name")
            guard let c = s.image.objc.classes.first(where: { $0.name == name }) ?? s.image.objc.classes.first(where: { $0.name.lowercased() == name.lowercased() }) else {
                throw .notFound("no Objective-C class named \(name); use objc_classes to list them")
            }
            let methods: [JSONValue] = c.methods.map {
                ["name": .string(c.displayName($0)), "selector": .string($0.selector), "implementation": .string($0.implementation.hex),
                 "types": $0.types.map { .string($0) } ?? .null, "class_method": .bool($0.isClassMethod)]
            }
            return ToolOutput(["name": .string(c.name), "address": .string(c.address.hex), "superclass": c.superclass.map { .string($0) } ?? .null,
                               "methods": .array(methods), "ivars": .from(c.ivars), "protocols": .from(c.protocols)],
                              summary: "\(c.name): \(c.methods.count) methods")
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
            description: "Demangle Swift or C++ symbol names (native, no external tools).",
            inputSchema: Schema.object(["names": Schema.array("Mangled names.", items: Schema.string("name"), maxItems: 500)], required: ["names"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let names = try args.array("names").compactMap(\.stringValue)
            let out: [JSONValue] = names.map { ["mangled": .string($0), "demangled": Demangler.demangle($0).map { .string($0) } ?? .null] }
            return ToolOutput(["results": .array(out)], summary: "\(names.count) names")
        },
    ]
}
