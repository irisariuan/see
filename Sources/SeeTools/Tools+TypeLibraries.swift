import SeeCore
import SeeAnalysis
import SeeTypes
import Foundation

/// Type library tools: list the bundled/installed `.seetil` libraries, load them into a
/// binary's archive and apply their prototypes to imports. See docs/type-libraries.md.
enum TypeLibraryTools {
    static func refs(_ args: ToolArguments) throws(SeeError) -> [TypeLibraryReference] {
        var out: [TypeLibraryReference] = []
        if let p = args.optionalString("path") {
            let url = URL(fileURLWithPath: (p as NSString).expandingTildeInPath)
            let e = try TypeLibraryCatalog.shared.register(file: url)
            out.append(TypeLibraryReference(name: e.name, path: url.path))
        }
        var names: [String] = []
        if let n = args.optionalString("name") { names.append(n) }
        names += args.raw["names"]?.arrayValue?.compactMap(\.stringValue) ?? []
        for n in names where !out.contains(where: { $0.name == n }) {
            guard TypeLibraryCatalog.shared.entry(named: n) != nil else {
                throw .notFound("no type library named '\(n)'; see list_type_libraries")
            }
            out.append(TypeLibraryReference(name: n))
        }
        return out
    }

    static func entryJSON(_ e: TypeLibraryCatalog.Entry) -> [String: JSONValue] {
        var o: [String: JSONValue] = [
            "name": .string(e.name), "title": .string(e.title), "platform": .string(e.platform.rawValue),
            "kind": .string(e.kind.rawValue), "modules": .array(e.modules.map { .string($0) }),
        ]
        if let p = e.path { o["path"] = .string(p) }
        if e.always { o["always"] = true }
        return o
    }

    static func libraryJSON(_ l: LoadedTypeLibrary) -> [String: JSONValue] {
        [
            "name": .string(l.name), "title": .string(l.file.title), "target": .string(l.variant.target),
            "types": .int(Int64(l.types.count)), "functions": .int(Int64(l.functions.count)),
            "globals": .int(Int64(l.globals.count)), "constants": .int(Int64(l.constants.count)),
            "source": .string(l.file.source),
        ]
    }

    static let libraryArgs: [String: JSONValue] = [
        "name": Schema.string("Library name from list_type_libraries (e.g. \"libc\", \"kernel32\")."),
        "names": Schema.array("Several library names.", items: Schema.string("name"), maxItems: 64),
        "path": Schema.string("A .seetil file to load (made with `see til build`)."),
    ]

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "list_type_libraries", title: "List type libraries",
            description: """
            List type libraries: C types, function prototypes and constants for system APIs (libc/POSIX, \
            pthread, dispatch, the ObjC runtime, CoreFoundation, CommonCrypto and Security generated from the \
            local macOS SDK; Linux glibc; Windows kernel32/user32/advapi32/ntdll/ws2_32) plus installed \
            .seetil files. With binary_id, also shows which libraries are loaded into that binary and which fit it \
            (the ones auto-applied when it was analysed).
            """,
            inputSchema: Schema.object(["binary_id": Schema.string("Optional binary handle.")]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let catalog = TypeLibraryCatalog.shared
            var loadedNames = Set<String>()
            var fits = Set<String>()
            var out: [String: JSONValue] = [:]
            if args.optionalString("binary_id") != nil {
                let s = try args.session()
                let a = TypeArchive.forProgram(s.program)
                loadedNames = Set(a.libraryReferences.map(\.name))
                fits = Set(catalog.select(for: s.image).map(\.name))
                out["loaded"] = .array(a.loadedLibraries.map { .object(libraryJSON($0)) })
                out["auto_applied"] = .bool(a.libraryState.autoApplied)
                if !a.libraryIssues.isEmpty { out["issues"] = .array(a.libraryIssues.map { .string($0) }) }
            }
            let entries = catalog.entries()
            out["libraries"] = .array(entries.map { e in
                var o = entryJSON(e)
                if !loadedNames.isEmpty || !fits.isEmpty {
                    o["loaded"] = .bool(loadedNames.contains(e.name))
                    o["fits_binary"] = .bool(fits.contains(e.name))
                }
                return .object(o)
            })
            out["cache_directory"] = TypeLibraryCatalog.cacheDirectory.map { .string($0.path) } ?? .null
            out["sdk_available"] = .bool(DarwinSDK.path() != nil)
            return ToolOutput(.object(out), summary: "\(entries.count) type libraries" + (loadedNames.isEmpty ? "" : ", \(loadedNames.count) loaded"))
        },
        ToolSpec(
            name: "load_type_library", title: "Load type library",
            description: """
            Load type libraries into a binary's type archive (by name, or a .seetil path): their types become \
            usable in define_types, set_variable_type and set_function_signature, and are recorded in the project. \
            Does not change any signature (use apply_type_library for that). unload=true removes a library. \
            The first load of an SDK library generates it from the macOS SDK (a few seconds). Undoable.
            """,
            inputSchema: Schema.object(libraryArgs.merging([
                "binary_id": Schema.binaryID,
                "unload": Schema.boolean("Unload the named library instead.", default: false),
                "force": Schema.boolean("Unload even when its types are in use.", default: false),
            ]) { a, _ in a }, required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = TypeArchive.forProgram(s.program)
            if args.bool("unload", default: false) {
                let name = try args.string("name")
                try a.unloadLibrary(name, force: args.bool("force", default: false))
                return ToolOutput(["unloaded": .string(name)], summary: "unloaded \(name)")
            }
            let r = try refs(args)
            guard !r.isEmpty else { throw .invalidArgument(field: "name", message: "pass name, names or path") }
            let loaded = try a.loadLibraries(r)
            return ToolOutput(["loaded": .array(loaded.map { .object(libraryJSON($0)) })],
                              summary: "loaded " + loaded.map { "\($0.name) (\($0.types.count) types, \($0.functions.count) functions)" }.joined(separator: ", "))
        },
        ToolSpec(
            name: "apply_type_library", title: "Apply type library",
            description: """
            Load type libraries and apply their prototypes to the binary's imports: import stubs and thunks get \
            the library prototype (so calls show typed parameters and names, e.g. open(path, flags)), import \
            pointer slots (PE import tables, GOT entries) get function-pointer or variable types. With no name, \
            applies the libraries that fit the binary (as auto-apply does when a binary is opened). Existing \
            signatures are kept unless overwrite=true. One undoable edit, recorded in the project.
            """,
            inputSchema: Schema.object(libraryArgs.merging([
                "binary_id": Schema.binaryID,
                "overwrite": Schema.boolean("Replace existing signatures and global types.", default: false),
            ]) { a, _ in a }, required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = TypeArchive.forProgram(s.program)
            var r = try refs(args)
            if r.isEmpty {
                r = TypeLibraryCatalog.shared.select(for: s.image).map { TypeLibraryReference(name: $0.name, path: $0.kind == .file ? $0.path : nil) }
                guard !r.isEmpty else { throw .notFound("no type library fits this binary; pass name or path") }
            }
            let res = try a.applyLibraries(r, overwrite: args.bool("overwrite", default: false))
            func item(_ x: (name: String, address: Address, library: String)) -> JSONValue {
                ["name": .string(x.name), "address": .string(x.address.hex), "library": .string(x.library)]
            }
            let out: JSONValue = [
                "libraries": .array(res.libraries.map { .string($0) }),
                "signatures": .array(res.signatures.prefix(500).map(item)),
                "signature_count": .int(Int64(res.signatures.count)),
                "globals": .array(res.globals.prefix(500).map(item)),
                "kept_existing": .int(Int64(res.skippedExisting)),
                "unmatched_imports": .array(res.unmatched.prefix(200).map { .string($0) }),
            ]
            return ToolOutput(out, summary: "\(res.signatures.count) signatures, \(res.globals.count) import pointers typed from \(res.libraries.joined(separator: ", "))")
        },
    ]
}
