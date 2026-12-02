import ArgumentParser
import Foundation
import SeeCore
import SeeTools
import SeeTypes

struct Til: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "til",
        abstract: "Build, inspect and apply type libraries (.seetil).",
        discussion: """
        Type libraries hold C types, function prototypes and constants for system APIs. See generates
        the macOS ones (libc, pthread, dispatch, objc, CoreFoundation, CommonCrypto, Security) from the
        local SDK on first use, and ships Linux glibc and Windows API declarations. They are applied to a
        binary's imports automatically when it is analysed (SEE_TYPE_LIBRARIES=0 turns that off).
        """,
        subcommands: [List.self, Build.self, Show.self, Install.self, Prebuild.self, Apply.self]
    )

    struct List: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "List the known type libraries.")
        @Option(help: "Output format.") var format: OutputFormat = .text
        func run() async throws {
            let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
            let out: ToolOutput
            do { out = try await reg.call("list_type_libraries", arguments: [:]) } catch { Context.fail(error) }
            emit(out, format: format, listKey: "libraries") { v in
                (v["libraries"]?.arrayValue ?? []).map { l in
                    "\(pad(s(l["name"]), 16)) \(pad(s(l["platform"]), 8)) \(pad(s(l["kind"]), 8)) \(s(l["title"]))"
                }.joined(separator: "\n")
            }
        }
    }

    struct Build: AsyncParsableCommand {
        static let configuration = CommandConfiguration(
            abstract: "Build a .seetil from C headers.",
            discussion: """
            Each header is a file, or a system header written <name.h> (searched in -I directories and, with
            --sdk, the macOS SDK). Declarations that do not parse are skipped and reported.
            Example: see til build '<zlib.h>' --sdk --name zlib --module /usr/lib/libz.1.dylib --out zlib.seetil
            """)
        @Argument(help: "Header files or <system/headers.h>.") var headers: [String]
        @Option(help: "Output file.") var out: String
        @Option(help: "Library name (default: the output file's name).") var name: String?
        @Option(help: "Title.") var title: String?
        @Option(help: "Platform: macos, linux, windows, any.") var platform: String = "any"
        @Option(name: .customLong("module"), help: "Module that exports the functions (repeatable), e.g. libz.1.dylib, kernel32.dll.")
        var modules: [String] = []
        @Option(name: .customLong("target"), help: "Variant to build (repeatable): arm64, x86_64, i386, armv7 (default arm64 and x86_64).")
        var targets: [String] = []
        @Option(name: [.customShort("I"), .customLong("include")], help: "Include directory (repeatable).") var includePaths: [String] = []
        @Option(name: [.customShort("D"), .customLong("define")], help: "Macro definition NAME[=VALUE] (repeatable).") var defines: [String] = []
        @Flag(help: "Resolve #include <…> against the macOS SDK.") var sdk = false
        @Option(name: .customLong("only"), help: "Keep declarations from these headers only (path suffix, repeatable; 'dir/' for a directory).")
        var only: [String] = []
        @Flag(help: "Write uncompressed JSON.") var json = false
        func run() async throws {
            var src = ""
            var paths = includePaths
            for h in headers {
                if h.hasPrefix("<") && h.hasSuffix(">") {
                    src += "#include \(h)\n"
                } else {
                    let url = URL(fileURLWithPath: (h as NSString).expandingTildeInPath).standardizedFileURL
                    guard FileManager.default.fileExists(atPath: url.path) else { throw ValidationError("no header at \(h)") }
                    src += "#include \"\(url.path)\"\n"
                    paths.append(url.deletingLastPathComponent().path)
                }
            }
            guard let plat = TypeLibraryFile.Platform(rawValue: platform) else { throw ValidationError("unknown platform \(platform)") }
            var tgts: [PreprocessorOptions.Target] = []
            for t in targets {
                guard let x = PreprocessorOptions.Target(rawValue: t) else { throw ValidationError("unknown target \(t)") }
                tgts.append(x)
            }
            if tgts.isEmpty { tgts = [.arm64, .x86_64] }
            let outURL = URL(fileURLWithPath: (out as NSString).expandingTildeInPath)
            let libName = name ?? outURL.deletingPathExtension().lastPathComponent
            let recipe = TypeLibraryBuilder.Recipe(
                name: libName, title: title, platform: plat, modules: modules, source: src, targets: tgts,
                includePaths: paths, defines: defines, useSDK: sdk, onlyFiles: only,
                provenance: headers.joined(separator: " "))
            let start = Date()
            do {
                let (lib, report) = try TypeLibraryBuilder.build(recipe)
                try lib.write(to: outURL, compressed: !json)
                for v in lib.variants {
                    print("\(v.target): \(v.types.count) types, \(v.functions.count) functions, \(v.globals.count) globals, \(v.constants.count) constants")
                }
                if !report.skipped.isEmpty {
                    FileHandle.standardError.write(Data("skipped \(report.skipped.count) declarations, first: \(report.skipped.prefix(5).joined(separator: "; "))\n".utf8))
                }
                let size = (try? FileManager.default.attributesOfItem(atPath: outURL.path)[.size] as? Int) ?? 0
                print("wrote \(outURL.path) (\(size) bytes) in \(String(format: "%.2f", Date().timeIntervalSince(start)))s")
            } catch let e as SeeError { Context.fail(e) }
        }
    }

    struct Show: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "Show a library's contents (by name or .seetil path).")
        @Argument(help: "Library name or .seetil file.") var library: String
        @Option(help: "Variant: arm64, x86_64, i386, armv7.") var target: String = "arm64"
        @Flag(help: "List function prototypes.") var functions = false
        @Flag(help: "List types.") var types = false
        @Flag(help: "List constants.") var constants = false
        @Option(help: "Name substring filter.") var filter: String?
        func run() async throws {
            guard let t = PreprocessorOptions.Target(rawValue: target) else { throw ValidationError("unknown target \(target)") }
            let lib: LoadedTypeLibrary
            do {
                if library.hasSuffix("." + TypeLibraryFile.fileExtension) {
                    let f = try TypeLibraryFile.read(from: URL(fileURLWithPath: (library as NSString).expandingTildeInPath))
                    guard let v = f.variant(for: t) else { throw SeeError.notFound("no \(target) variant") }
                    lib = LoadedTypeLibrary(file: f, variant: v)
                } else {
                    lib = try TypeLibraryCatalog.shared.load(library, target: t)
                }
            } catch let e as SeeError { Context.fail(e) }
            func ok(_ n: String) -> Bool { filter.map { n.localizedCaseInsensitiveContains($0) } ?? true }
            print("\(lib.name): \(lib.file.title) [\(lib.file.platform.rawValue), \(lib.variant.target)] from \(lib.file.source)")
            print("modules: \(lib.file.modules.joined(separator: ", "))")
            print("\(lib.types.count) types, \(lib.functions.count) functions, \(lib.globals.count) globals, \(lib.constants.count) constants")
            let resolver = LibraryResolver(lib: lib)
            if functions {
                for f in lib.variant.functions where ok(f.name ?? "") { print(CRender.prototype(f, name: f.name ?? "", resolver: resolver) + ";") }
            }
            if types {
                for d in lib.variant.types where ok(d.name) { print(CRender.definition(d, resolver: resolver)) }
            }
            if constants {
                for c in lib.variant.constants where ok(c.name) { print("\(c.name) = \(c.value) (0x\(String(UInt64(bitPattern: c.value), radix: 16)))") }
            }
        }
    }

    struct LibraryResolver: TypeResolver {
        let lib: LoadedTypeLibrary
        var dataModel: DataModel { lib.variant.dataModel }
        func definition(named name: String) -> TypeDefinition? { lib.types[name] }
    }

    struct Install: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "Install a .seetil so every session can load and auto-apply it.")
        @Argument(help: ".seetil file.") var file: String
        func run() async throws {
            do {
                let dest = try TypeLibraryCatalog.shared.install(file: URL(fileURLWithPath: (file as NSString).expandingTildeInPath))
                print("installed \(dest.path)")
            } catch let e as SeeError { Context.fail(e) }
        }
    }

    struct Prebuild: AsyncParsableCommand {
        static let configuration = CommandConfiguration(
            abstract: "Generate the built-in libraries into the cache now (otherwise done on first use).",
            discussion: "With --out, also write each library (all its variants) as a .seetil file into that directory.")
        @Option(name: .customLong("library"), help: "Only these libraries (repeatable).") var libraries: [String] = []
        @Option(help: "Directory to write .seetil files to.") var out: String?
        func run() async throws {
            let catalog = TypeLibraryCatalog.shared
            var failed = false
            for e in catalog.entries() where e.kind != .file && (libraries.isEmpty || libraries.contains(e.name)) {
                let targets: [PreprocessorOptions.Target] = e.platform == .windows ? [.x86_64, .i386, .arm64]
                    : e.platform == .macos ? [.arm64, .x86_64] : [.x86_64, .arm64, .i386, .armv7]
                let start = Date()
                var variants: [TypeLibraryFile.Variant] = []
                var file: TypeLibraryFile?
                for t in targets {
                    do {
                        let l = try catalog.load(e.name, target: t)
                        variants.append(l.variant)
                        file = l.file
                    } catch let err as SeeError {
                        FileHandle.standardError.write(Data("\(e.name) \(t.rawValue): \(err.message)\n".utf8))
                        failed = true
                    }
                }
                guard var f = file else { continue }
                f.variants = variants
                let counts = variants.map { "\($0.target): \($0.functions.count) functions, \($0.types.count) types" }.joined(separator: "; ")
                print("\(pad(e.name, 16)) \(counts) (\(String(format: "%.1f", Date().timeIntervalSince(start)))s)")
                if let out {
                    let url = URL(fileURLWithPath: (out as NSString).expandingTildeInPath).appendingPathComponent("\(e.name).\(TypeLibraryFile.fileExtension)")
                    do { try f.write(to: url) } catch let err as SeeError { Context.fail(err) }
                }
            }
            if let dir = TypeLibraryCatalog.cacheDirectory { print("cache: \(dir.path)") }
            if failed { throw ExitCode(1) }
        }
    }

    struct Apply: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "Apply type libraries to a binary's imports (default: the ones that fit it).")
        @OptionGroup var common: Common
        @Option(name: .customLong("library"), help: "Library name (repeatable).") var libraries: [String] = []
        @Option(help: "A .seetil file to apply.") var path: String?
        @Flag(help: "Replace existing signatures.") var overwrite = false
        func run() async throws {
            let ctx = try await Context(common)
            var args: [String: JSONValue] = ["names": .array(libraries.map { .string($0) }), "overwrite": .bool(overwrite)]
            if let path { args["path"] = .string(path) }
            let out = await ctx.call("apply_type_library", args)
            emit(out, format: common.format) { v in
                var lines = ["libraries: " + (v["libraries"]?.arrayValue ?? []).map { s($0) }.joined(separator: ", ")]
                for x in v["signatures"]?.arrayValue ?? [] { lines.append("  \(s(x["address"]))  \(s(x["name"]))  [\(s(x["library"]))]") }
                lines.append("\(s(v["signature_count"])) signatures, \((v["globals"]?.arrayValue ?? []).count) pointers, \(s(v["kept_existing"])) kept")
                return lines.joined(separator: "\n")
            }
        }
    }
}
