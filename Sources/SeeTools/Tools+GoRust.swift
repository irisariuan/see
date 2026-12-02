import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeTypes
import Foundation

/// Go and Rust binary metadata tools.
enum GoRustTools {
    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "go_info", title: "Go binary info",
            description: "Go build information and runtime tables: Go version, main module path, dependencies, build settings (GOOS, GOARCH, CGO_ENABLED, vcs.*), pclntab format, and function, source file, type and itab counts. Works on stripped binaries.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID,
                                        "dependencies": Schema.boolean("Include the dependency module list.", default: true)],
                                       required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            guard let go = s.image.go else { throw .notFound("not a Go binary (no Go build info or pclntab found)") }
            var out: [String: JSONValue] = [
                "go_version": go.goVersion.map { .string($0) } ?? .null,
                "module_path": go.modulePath.map { .string($0) } ?? .null,
                "build_settings": .object(Dictionary(go.buildSettings.map { ($0.key, JSONValue.string($0.value)) }, uniquingKeysWith: { a, _ in a })),
                "pclntab": go.pclntabAddress.map { .string($0.hex) } ?? .null,
                "pclntab_format": go.pclnVersion.map { .string($0.rawValue) } ?? .null,
                "moduledata": go.moduledataAddress.map { .string($0.hex) } ?? .null,
                "function_count": .int(Int64(go.functions.count)),
                "file_count": .int(Int64(go.fileCount)),
                "type_count": .int(Int64(go.types.count)),
                "itab_count": .int(Int64(go.itabs.count)),
                "string_header_count": .int(Int64(go.stringHeaders.count)),
                "decompiler_language": .string(s.image.decompilerLanguageID),
            ]
            if args.bool("dependencies", default: true) {
                out["modules"] = .array(go.modules.map { ["path": .string($0.path), "version": .string($0.version), "sum": .string($0.sum)] })
            }
            let summary = "Go \(go.goVersion ?? "?") \(go.modulePath ?? ""): \(go.functions.count) functions, \(go.types.count) types, \(go.itabs.count) itabs"
            return ToolOutput(.object(out), summary: summary)
        },
        ToolSpec(
            name: "go_types", title: "Go types",
            description: "Go type descriptors recovered from moduledata (typelinks and itabs, followed recursively): name, kind, size, fields with offsets, interface methods, element/key types. With import=true, named struct types (or those listed in names) are added to the type archive as packed C structs with exact Go layouts (strings, slices and interfaces become GoString, GoSlice, GoIface/GoEface).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID,
                                        "query": Schema.string("Substring filter on type name."),
                                        "kind": Schema.enumeration("Only this kind.", ["struct", "interface", "pointer", "slice", "array", "map", "chan", "func", "string", "int"]),
                                        "itabs": Schema.boolean("List itabs (interface tables) instead of types.", default: false),
                                        "import": Schema.boolean("Add named Go structs to the type archive.", default: false),
                                        "names": Schema.array("With import: only these Go type names (e.g. \"main.Point\").", items: Schema.string("name"), maxItems: 1000),
                                        "limit": Schema.limit, "cursor": Schema.cursor],
                                       required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            guard let go = s.image.go else { throw .notFound("not a Go binary (no Go build info or pclntab found)") }
            let (off, lim) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            if args.bool("import", default: false) {
                let names = (args.raw["names"]?.arrayValue ?? []).compactMap(\.stringValue)
                var imp = GoTypeImport(go: go)
                let source = imp.cSource(names: names)
                let r = try TypeArchive.forProgram(s.program).define(cSource: source, origin: .debugInfo, applyPrototypes: false)
                return ToolOutput(["defined": .from(r.defined), "replaced": .from(r.replaced), "warnings": .from(r.warnings)],
                                  summary: "imported \(imp.structCount) Go structs (\(r.defined.count) new, \(r.replaced.count) replaced)")
            }
            if args.bool("itabs", default: false) {
                struct I: Encodable { var address: String; var interface: String; var type: String; var methods: [String: String] }
                let items = go.itabs.filter { q == nil || $0.interface.lowercased().contains(q!) || $0.type.lowercased().contains(q!) }.map { it in
                    I(address: it.address.hex, interface: it.interface, type: it.type,
                      methods: Dictionary(zip(it.methodNames, it.methods.map(\.hex)).map { ($0, $1) }, uniquingKeysWith: { a, _ in a }))
                }
                let (v, next) = paginate(items, offset: off, limit: lim, key: "itabs")
                return ToolOutput(v, summary: "\(items.count) itabs", untrusted: true, nextCursor: next)
            }
            let kind = args.optionalString("kind")
            let byAddr = Dictionary(go.types.map { ($0.address, $0.name) }, uniquingKeysWith: { a, _ in a })
            func n(_ a: Address?) -> String? { a.map { byAddr[$0] ?? $0.hex } }
            struct F: Encodable { var name: String; var type: String; var offset: UInt64; var embedded: Bool }
            struct T: Encodable {
                var address: String; var name: String; var kind: String; var size: UInt64; var named: Bool
                var pkgPath: String?; var elem: String?; var key: String?; var length: UInt64?
                var fields: [F]?; var methods: [String]?; var params: [String]?; var results: [String]?
            }
            let items = go.types.filter { t in
                (q == nil || t.name.lowercased().contains(q!)) && (kind == nil || t.kind.name == kind)
            }.map { t in
                T(address: t.address.hex, name: t.name, kind: t.kind.name, size: t.size, named: t.named, pkgPath: t.pkgPath,
                  elem: n(t.elem), key: n(t.key), length: t.length,
                  fields: t.kind == .struct ? t.fields.map { F(name: $0.name, type: n($0.type) ?? "?", offset: $0.offset, embedded: $0.embedded) } : nil,
                  methods: t.kind == .interface ? t.methods.map(\.name) : nil,
                  params: t.kind == .func ? t.params.compactMap(n) : nil, results: t.kind == .func ? t.results.compactMap(n) : nil)
            }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "types")
            return ToolOutput(v, summary: "\(items.count) Go types", untrusted: true, nextCursor: next)
        },
        ToolSpec(
            name: "rust_info", title: "Rust binary info",
            description: "Rust facts: rustc version (ELF .comment) and standard-library commit (from /rustc/<hash>/ paths), counts of legacy and v0 mangled symbols, and panic Location records (file:line:column) found in data.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "query": Schema.string("Substring filter on panic location file."),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            guard let r = RustMetadata.parse(s.image) else { throw .notFound("no Rust symbols, runtime or /rustc/ paths found") }
            let (off, lim) = try args.page()
            let q = args.optionalString("query")?.lowercased()
            struct L: Encodable { var address: String; var file: String; var line: Int; var column: Int }
            let locs = r.panicLocations.filter { q == nil || $0.file.lowercased().contains(q!) }
                .map { L(address: $0.address.hex, file: $0.file, line: $0.line, column: $0.column) }
            let (page, next) = paginate(locs, offset: off, limit: lim, key: "panic_locations", extra: [
                "rustc_version": r.rustcVersion.map { .string($0) } ?? .null,
                "rustc_commit": r.rustcCommit.map { .string($0) } ?? .null,
                "legacy_symbols": .int(Int64(r.legacySymbols)),
                "v0_symbols": .int(Int64(r.v0Symbols)),
                "str_slices": .int(Int64(r.strHeaders.count)),
                "hide_hash": .bool(RustDemangler.hideHash),
            ])
            return ToolOutput(page, summary: "Rust \(r.rustcVersion ?? r.rustcCommit.map { "commit " + $0.prefix(9) } ?? "?"): \(locs.count) panic locations",
                              untrusted: true, nextCursor: next)
        },
    ]
}
