import SeeCore
import SeeLoaders
import SeeAnalysis
import Foundation

/// C++ class recovery from RTTI: Itanium typeinfo/vtables (Mach-O, ELF) and MSVC Complete
/// Object Locators/vftables (PE). See docs/cpp.md.
enum CXXTools {
    struct SlotOut: Encodable {
        var index: Int
        var slot: String
        var target: String?
        var name: String?
        var importName: String?
        var pure: Bool
    }
    struct VTableOut: Encodable {
        var addressPoint: String
        var start: String
        var kind: String
        var subobjectOffset: Int64
        var base: String?
        var symbol: String?
        var completeObjectLocator: String?
        var slots: [SlotOut]
    }
    struct BaseOut: Encodable { var name: String; var typeinfo: String?; var offset: Int64; var virtual: Bool; var `public`: Bool }

    static func vtableOut(_ v: CXXVTable, program: Program, meta: CXXMetadata) -> VTableOut {
        let targets = v.slots.compactMap(\.target)
        let names = program.names(at: targets)
        var nameOf: [Address: String] = [:]
        for c in meta.classes { for m in c.methods where targets.contains(m.address) { nameOf[m.address] = m.name } }
        for (a, n) in zip(targets, names) { if let n { nameOf[a] = n } }
        return VTableOut(addressPoint: v.addressPoint.hex, start: v.start.hex, kind: v.kind.rawValue, subobjectOffset: v.subobjectOffset,
                         base: v.baseName, symbol: v.symbol, completeObjectLocator: v.completeObjectLocator?.hex,
                         slots: v.slots.map { s in
                             SlotOut(index: s.index, slot: s.slotAddress.hex, target: s.target?.hex, name: s.target.flatMap { nameOf[$0] },
                                     importName: s.importName, pure: s.isPure)
                         })
    }

    static func bases(_ c: CXXClass) -> [BaseOut] {
        c.bases.map { BaseOut(name: $0.name, typeinfo: $0.typeInfo?.hex, offset: $0.offset, virtual: $0.isVirtual, public: $0.isPublic) }
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "cpp_classes", title: "C++ classes",
            description: "C++ classes recovered from run-time type information (Itanium typeinfo + vtables on Mach-O/ELF, MSVC RTTI Complete Object Locators + vftables on PE), with direct bases, vtable and method counts. Works on stripped binaries as long as RTTI was not disabled (-fno-rtti, /GR-).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "query": Schema.string("Substring filter on the demangled class name."),
                                        "base": Schema.string("Only classes deriving directly from this class."),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let (off, lim) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            let base = args.optionalString("base")
            let meta = CXXMetadata.of(s.image)
            struct C: Encodable {
                var name: String; var typeinfo: String; var kind: String; var bases: [String]; var vtables: Int
                var virtualFunctions: Int; var methods: Int; var primaryVtable: String?
            }
            let items = meta.classes
                .filter { q == nil || $0.name.lowercased().contains(q!) }
                .filter { base == nil || $0.bases.contains { $0.name == base } }
                .map { c in
                    C(name: c.name, typeinfo: c.typeInfo.hex, kind: c.typeInfoKind, bases: c.bases.map(\.name), vtables: c.vtables.count,
                      virtualFunctions: c.primaryVTable?.slots.count ?? 0, methods: c.methods.count, primaryVtable: c.primaryVTable?.addressPoint.hex)
                }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "classes",
                                     extra: ["abi": meta.abi.map { .string($0.rawValue) } ?? .null, "total_classes": .int(Int64(meta.classes.count))])
            return ToolOutput(v, summary: "\(items.count) C++ classes" + (meta.abi.map { " (\($0.rawValue) RTTI)" } ?? ""), nextCursor: next)
        },
        ToolSpec(
            name: "cpp_class", title: "C++ class",
            description: "One C++ class: typeinfo/type descriptor, direct bases (offset, virtual, public), derived classes, every vtable (primary, secondary, construction) with its slots (target address and current name), constructors/destructors and methods attributed by symbol, and the recovered struct types (`Class`, `Class_vtbl`).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID,
                                        "name": Schema.string("Demangled class name (\"ns::Widget\") or its mangled type name.")],
                                       required: ["binary_id", "name"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let name = try args.string("name")
            let meta = CXXMetadata.of(s.image)
            guard let c = meta.classNamed(name) else { throw .notFound("no C++ class named \(name); use cpp_classes to list them") }
            struct M: Encodable { var address: String; var name: String; var currentName: String?; var structor: String?; var vtableIndex: Int? }
            let methodNames = s.program.names(at: c.methods.map(\.address))
            let methods = zip(c.methods, methodNames).map { m, n in
                M(address: m.address.hex, name: m.name, currentName: n, structor: m.structorKind.map(CXXNames.structorDescription), vtableIndex: m.vtableIndex)
            }
            struct Out: Encodable {
                var name: String; var mangledName: String; var abi: String?; var typeinfo: String; var typeinfoKind: String
                var hierarchyDescriptor: String?; var flags: UInt32; var bases: [BaseOut]; var derived: [String]
                var vtables: [VTableOut]; var methods: [M]; var types: [String]
            }
            let types = [c.name, c.name + "_vtbl"]
            let out = Out(name: c.name, mangledName: c.mangledName, abi: meta.abi?.rawValue, typeinfo: c.typeInfo.hex, typeinfoKind: c.typeInfoKind,
                          hierarchyDescriptor: c.hierarchyDescriptor?.hex, flags: c.flags, bases: bases(c),
                          derived: meta.subclasses(of: c.name).map(\.name), vtables: c.vtables.map { vtableOut($0, program: s.program, meta: meta) },
                          methods: methods, types: c.vtables.isEmpty ? [] : types)
            return ToolOutput(JSONValue.from(out),
                              summary: "\(c.name): \(c.bases.count) bases, \(c.vtables.count) vtables, \(c.primaryVTable?.slots.count ?? 0) virtual functions, \(c.methods.count) methods")
        },
        ToolSpec(
            name: "cpp_vtable_at", title: "C++ vtable at address",
            description: "What a C++ address is: a vtable (header, address point or slot), a virtual function (which classes and slots reference it), a structor, a typeinfo or an MSVC RTTI descriptor. With a vtable, returns the full slot list and owning class.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            let meta = CXXMetadata.of(s.image)
            let ptr = s.image.architecture.pointerSize
            let roles = meta.roles(at: a, pointerSize: ptr)
            var out: [String: JSONValue] = ["address": .string(a.hex), "roles": JSONValue.from(roles.map {
                ["kind": $0.kind.rawValue, "class": $0.className, "vtable": $0.vtable?.hex ?? "", "slot": $0.slot.map(String.init) ?? "", "detail": $0.detail]
            })]
            if let (c, v) = meta.vtable(containing: a, pointerSize: ptr) ?? (meta.roles(at: a, pointerSize: ptr).first?.vtable).flatMap({ meta.vtable(at: $0) }) {
                out["class"] = .string(c.name)
                out["vtable"] = JSONValue.from(vtableOut(v, program: s.program, meta: meta))
            }
            guard !roles.isEmpty else {
                throw .notFound("\(a.hex) is not a C++ vtable, virtual function, structor or typeinfo; use cpp_classes to list classes")
            }
            return ToolOutput(.object(out), summary: roles.map { "\($0.className): \($0.detail)" }.joined(separator: "; "))
        },
    ]
}
