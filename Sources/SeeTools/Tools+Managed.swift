import SeeCore
import SeeLoaders
import Foundation

/// JVM (class/JAR) and Android (DEX/APK) metadata tools.
enum ManagedTools {
    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "java_info", title: "JVM / DEX info",
            description: "Summary of a Java class file, JAR, Android DEX or APK: kind, units (class files or classes*.dex in multidex order) with their class-file or DEX version, and class, method, field, string and external-reference counts. Methods are named pkg.Class.method(param types); decompile them with the 'managed' backend (the default for these files).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            guard let meta = s.image.managed else { throw .notFound("not a Java class/JAR or Android DEX/APK") }
            let units: [JSONValue] = meta.units.map { u in
                var o: [String: JSONValue] = ["name": .string(u.name)]
                if let cf = u.classFile { o["class_file_version"] = .string("\(cf.major).\(cf.minor)") }
                if let d = u.dex {
                    o["dex_version"] = .string(d.version)
                    o["classes"] = .int(Int64(d.classes.count)); o["methods"] = .int(Int64(d.methods.count))
                    o["strings"] = .int(Int64(d.strings.count))
                }
                return .object(o)
            }
            let withCode = meta.methods.filter { $0.address != nil }.count
            let out: [String: JSONValue] = [
                "kind": .string(meta.kind.rawValue),
                "units": .array(units),
                "classes": .int(Int64(meta.classes.count)),
                "methods": .int(Int64(meta.methods.count)),
                "methods_with_code": .int(Int64(withCode)),
                "fields": .int(Int64(meta.classes.reduce(0) { $0 + $1.fields.count })),
                "externals": .int(Int64(meta.externals.count)),
                "language": .string(s.image.decompilerLanguageID),
            ]
            return ToolOutput(.object(out), summary: "\(meta.kind == .jvm ? "JVM" : "DEX"): \(meta.units.count) units, \(meta.classes.count) classes, \(meta.methods.count) methods")
        },
        ToolSpec(
            name: "list_classes", title: "List Java classes",
            description: "Classes defined in a Java class file, JAR, DEX or APK: name, superclass, interfaces, modifiers, source file and unit. With members=true each class also lists its fields (type, address of the field's slot) and methods (full name, address, size).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID,
                                        "query": Schema.string("Substring filter on class name."),
                                        "members": Schema.boolean("Include fields and methods.", default: false),
                                        "limit": Schema.limit, "cursor": Schema.cursor],
                                       required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            guard let meta = s.image.managed else { throw .notFound("not a Java class/JAR or Android DEX/APK") }
            let (off, lim) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            let members = args.bool("members", default: false)
            struct F: Encodable { var name: String; var type: String; var modifiers: String; var address: String }
            struct M: Encodable { var name: String; var modifiers: String; var address: String?; var size: Int }
            struct C: Encodable {
                var name: String; var superclass: String?; var interfaces: [String]; var modifiers: String
                var interface: Bool; var source_file: String?; var unit: String; var method_count: Int; var field_count: Int
                var fields: [F]?; var methods: [M]?
            }
            func mods(_ a: UInt32) -> String {
                var m: [String] = []
                if a & 0x1 != 0 { m.append("public") }
                if a & 0x2 != 0 { m.append("private") }
                if a & 0x4 != 0 { m.append("protected") }
                if a & 0x8 != 0 { m.append("static") }
                if a & 0x10 != 0 { m.append("final") }
                if a & 0x400 != 0 { m.append("abstract") }
                return m.joined(separator: " ")
            }
            let items = meta.classes.filter { q == nil || $0.name.lowercased().contains(q!) }.map { c in
                C(name: c.name, superclass: c.superName, interfaces: c.interfaces, modifiers: mods(c.access), interface: c.isInterface,
                  source_file: c.sourceFile, unit: meta.units[c.unit].name, method_count: c.methods.count, field_count: c.fields.count,
                  fields: members ? c.fields.map { F(name: $0.name, type: $0.type, modifiers: mods($0.access), address: $0.address.hex) } : nil,
                  methods: members ? c.methods.map { i in
                      let m = meta.methods[i]
                      return M(name: m.fullName, modifiers: mods(m.access), address: m.address?.hex, size: m.size)
                  } : nil)
            }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "classes")
            return ToolOutput(v, summary: "\(items.count) classes", untrusted: true, nextCursor: next)
        },
    ]
}
