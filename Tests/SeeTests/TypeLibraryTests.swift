import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTypes
@testable import SeeTools

/// Type libraries (.seetil): format, generator, bundled declarations, catalog selection and
/// auto-apply on /bin/ls.
@Suite(.serialized) struct TypeLibraryTests {
    static func tempDir() throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("see-til-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    static let header = """
    #ifndef DEMO_H
    #define DEMO_H
    #include "demo_types.h"
    #define DEMO_MAGIC 0x44454d4f
    #define DEMO_FLAGS (DEMO_READ | DEMO_WRITE)
    #define DEMO_NAME "demo"
    #define DEMO_SHIFTED (1u << 4)
    typedef enum { DEMO_OK = 0, DEMO_ERR = -1 } demo_status;
    struct demo_ctx { int fd; void *buf; size_t len; demo_status last; };
    demo_status demo_open(struct demo_ctx *ctx, const char *path, int flags);
    ssize_t demo_read(struct demo_ctx *ctx, void *out, size_t n);
    int demo_printf(struct demo_ctx *ctx, const char *fmt, ...);
    int broken_decl(mystery_t value);
    void demo_close(struct demo_ctx *ctx);
    extern int demo_errno;
    #endif
    """
    static let typesHeader = """
    #define DEMO_READ 1
    #define DEMO_WRITE 2
    typedef unsigned long size_t;
    typedef long ssize_t;
    struct unrelated { int a; };
    """

    // MARK: Generator and format

    @Test func buildsVariantsConstantsAndSkipsBrokenDeclarations() throws {
        let dir = try Self.tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        try Self.header.write(to: dir.appendingPathComponent("demo.h"), atomically: true, encoding: .utf8)
        try Self.typesHeader.write(to: dir.appendingPathComponent("demo_types.h"), atomically: true, encoding: .utf8)
        let recipe = TypeLibraryBuilder.Recipe(name: "demo", platform: .any, modules: ["libdemo.dylib"],
                                               source: "#include \"demo.h\"\n", targets: [.arm64, .i386],
                                               includePaths: [dir.path], onlyFiles: ["demo.h"])
        let (lib, report) = try TypeLibraryBuilder.build(recipe)
        #expect(report.skipped.count == 2, "\(report.skipped)")  // broken_decl, per variant
        #expect(lib.variants.map(\.target) == ["arm64", "i386"])
        let v64 = try #require(lib.variant(for: .arm64)), v32 = try #require(lib.variant(for: .i386))
        let names = Set(v64.functions.compactMap(\.name))
        #expect(names == ["demo_open", "demo_read", "demo_printf", "demo_close"])
        #expect(v64.functions.first { $0.name == "demo_printf" }?.variadic == true)
        #expect(v64.globals.map(\.name) == ["demo_errno"])
        // Only types reachable from demo.h are kept (size_t yes, struct unrelated no).
        let typeNames = Set(v64.types.map(\.name))
        #expect(typeNames.contains("demo_ctx") && typeNames.contains("size_t") && !typeNames.contains("unrelated"), "\(typeNames)")
        #expect(v64.types.allSatisfy { $0.origin == .library })
        // Layout per data model.
        let ctx64 = try #require(v64.types.first { $0.name == "demo_ctx" }?.layout)
        let ctx32 = try #require(v32.types.first { $0.name == "demo_ctx" }?.layout)
        #expect(ctx64.size == 32 && ctx32.size == 16, "\(ctx64.size) \(ctx32.size)")
        // #define constants (also through other macros), enum values; strings are not constants.
        let consts = Dictionary(uniqueKeysWithValues: v64.constants.map { ($0.name, $0.value) })
        #expect(consts["DEMO_MAGIC"] == 0x4445_4d4f)
        #expect(consts["DEMO_FLAGS"] == 3)
        #expect(consts["DEMO_SHIFTED"] == 16)
        #expect(consts["DEMO_ERR"] == -1)
        #expect(consts["DEMO_NAME"] == nil)
        #expect(consts["DEMO_READ"] == nil, "constants from other headers are filtered by onlyFiles")

        // Round trip, compressed and plain JSON.
        for compressed in [true, false] {
            let url = dir.appendingPathComponent("demo-\(compressed).seetil")
            try lib.write(to: url, compressed: compressed)
            #expect(try TypeLibraryFile.read(from: url) == lib)
        }
        #expect(throws: SeeError.self) { try TypeLibraryFile.decode(Data("nope".utf8)) }
    }

    @Test func importNameDecorationsResolve() throws {
        let f = TypeLibraryFile(name: "t", title: "t", platform: .any, modules: [], source: "", variants: [
            .init(target: "x86_64", dataModel: .lp64, functions: [
                FunctionPrototype(returnType: .void, parameters: [], variadic: false, name: "fts_open"),
                FunctionPrototype(returnType: .void, parameters: [], variadic: false, name: "printf"),
                FunctionPrototype(returnType: .void, parameters: [], variadic: false, name: "CreateFileW"),
                FunctionPrototype(returnType: .void, parameters: [], variadic: false, name: "Sleep"),
                FunctionPrototype(returnType: .void, parameters: [], variadic: false, name: "__error"),
            ]),
        ])
        let l = LoadedTypeLibrary(file: f, variant: f.variants[0])
        for n in ["_fts_open$INODE64", "printf@GLIBC_2.2.5", "printf@@GLIBC_2.34", "__imp_CreateFileW", "_Sleep@4", "___error", "_printf"] {
            #expect(l.prototype(forImport: n) != nil, "\(n)")
        }
        #expect(l.prototype(forImport: "_missing") == nil)
        #expect(TypeLibraryCatalog.moduleKey("/usr/lib/libSystem.B.dylib") == "libsystem")
        #expect(TypeLibraryCatalog.moduleKey("KERNEL32.dll") == "kernel32")
        #expect(TypeLibraryCatalog.moduleKey("libc.so.6") == "libc")
        #expect(TypeLibraryCatalog.moduleKey("/usr/lib/libobjc.A.dylib") == "libobjc")
    }

    // MARK: Bundled libraries

    @Test func windowsLibrariesUseLLP64AndStdcallOn32Bit() throws {
        let catalog = TypeLibraryCatalog.shared
        let k64 = try catalog.load("kernel32", target: .x86_64)
        let k32 = try catalog.load("kernel32", target: .i386)
        let create = try #require(k64.prototype(forImport: "CreateFileW"))
        #expect(create.parameters.map { $0.name ?? "" } == ["lpFileName", "dwDesiredAccess", "dwShareMode", "lpSecurityAttributes",
                                                             "dwCreationDisposition", "dwFlagsAndAttributes", "hTemplateFile"])
        #expect(create.callingConvention == nil)
        #expect(k32.prototype(forImport: "_CreateFileW@28")?.callingConvention == "__stdcall")
        #expect(k64.constants["GENERIC_READ"] == 0x8000_0000)
        let resolver = Resolver(lib: k64)
        #expect(try resolver.size(of: .named("DWORD")) == 4, "DWORD is an unsigned long: 4 bytes on Windows")
        #expect(try resolver.size(of: .named("WIN32_FIND_DATAW")) == 592)
        #expect(try resolver.size(of: .named("STARTUPINFOW")) == 104)
        #expect(try Resolver(lib: k32).size(of: .named("STARTUPINFOW")) == 68)
        for name in ["user32", "advapi32", "ntdll", "ws2_32"] {
            let l = try catalog.load(name, target: .x86_64)
            #expect(l.functions.count > 30, "\(name)")
        }
        #expect(try catalog.load("user32", target: .x86_64).prototype(forImport: "MessageBoxW")?.parameters.count == 4)
        #expect(try Resolver(lib: catalog.load("ws2_32", target: .x86_64)).size(of: .named("WSADATA")) == 408)
    }

    @Test func glibcLayoutsMatchTheLinuxABI() throws {
        let x64 = try TypeLibraryCatalog.shared.load("glibc", target: .x86_64)
        let a64 = try TypeLibraryCatalog.shared.load("glibc", target: .arm64)
        #expect(try Resolver(lib: x64).size(of: .named("stat")) == 144)
        #expect(try Resolver(lib: a64).size(of: .named("stat")) == 128)
        #expect(x64.prototype(forImport: "__printf_chk")?.variadic == true)
        #expect(x64.prototype(forImport: "fopen@GLIBC_2.2.5")?.parameters.count == 2)
        #expect(x64.constants["O_CREAT"] == 0o100)
    }

    struct Resolver: TypeResolver {
        let lib: LoadedTypeLibrary
        var dataModel: DataModel { lib.variant.dataModel }
        func definition(named name: String) -> TypeDefinition? { lib.types[name] }
    }

    @Test func catalogSelectsByFormatAndModules() throws {
        let ls = try Loader.load(url: URL(fileURLWithPath: "/bin/ls"), options: .init(architecture: .arm64e))
        let names = TypeLibraryCatalog.shared.select(for: ls).map(\.name)
        if DarwinSDK.path() != nil {
            #expect(names.contains("libc") && !names.contains("darwin-core") && !names.contains("corefoundation"), "\(names)")
        } else {
            #expect(names == ["darwin-core"])
        }
        #expect(!names.contains("kernel32") && !names.contains("glibc"))
    }

    // MARK: macOS SDK libraries and auto-apply

    static func requireSDK() throws {
        if DarwinSDK.path() == nil { try Test.cancel("no macOS SDK") }
    }

    @Test func sdkLibrariesGenerateWithNames() throws {
        try Self.requireSDK()
        let libc = try TypeLibraryCatalog.shared.load("libc", target: .arm64)
        #expect(libc.functions.count > 1000)
        let getopt = try #require(libc.prototype(forImport: "_getopt_long"))
        #expect(getopt.parameters.map { $0.name ?? "" } == ["argc", "argv", "optstring", "longopts", "longindex"])
        #expect(libc.prototype(forImport: "_fts_open$INODE64") != nil)
        #expect(libc.constants["O_CREAT"] == 0x200)
        #expect(libc.types["FTSENT"] != nil)
        let cf = try TypeLibraryCatalog.shared.load("corefoundation", target: .arm64)
        #expect(cf.prototype(forImport: "_CFStringCreateWithCString") != nil)
        #expect(cf.prototype(forImport: "_strlen") == nil, "CoreFoundation keeps only its own declarations")
        let objc = try TypeLibraryCatalog.shared.load("objc", target: .arm64)
        #expect(objc.prototype(forImport: "_objc_retain") != nil && objc.prototype(forImport: "_class_getName") != nil)
    }

    static func lsMainText(_ applyLibraries: Bool, projects: URL? = nil) async throws -> (String, ToolRegistry, JSONValue) {
        let r = ToolRegistry(workspace: Workspace(projectsDirectory: projects, applyTypeLibraries: applyLibraries))
        let open = try await r.call("open_binary", arguments: ["path": "/bin/ls", "arch": "arm64e", "wait_seconds": 120])
        let id = JSONValue.string(try #require(open.structured["binary_id"]?.stringValue))
        let dec = try await r.call("decompile", arguments: ["binary_id": id, "address": "main"])
        return (dec.structured["code"]?.stringValue ?? "\(dec.structured)", r, id)
    }

    @Test func autoApplyTypesLsImportsAndIsUndoable() async throws {
        try Self.requireSDK()
        let (before, _, _) = try await Self.lsMainText(false)
        let (after, r, id) = try await Self.lsMainText(true)
        #expect(!before.contains("(option *)"), "\(before.prefix(3000))")
        #expect(after.contains("getopt_long(param_1,param_2,\"") && after.contains("(option *)"), "\(after.prefix(3000))")
        #expect(after.contains("setlocale(0,\"\")"), "\(after.prefix(3000))")

        let session = try #require(r.workspace.session(id.stringValue!))
        let archive = TypeArchive.forProgram(session.program)
        #expect(archive.libraryState.autoApplied)
        #expect(archive.libraryReferences.map(\.name).contains("libc"))
        func sig(_ name: String) -> FunctionPrototype? {
            session.program.functions().first { f in
                f.kind != .normal && [name, "_" + name, "_" + name + "$INODE64"].contains(f.importName ?? "")
            }
                .flatMap { archive.signature(at: $0.address) }
        }
        #expect(sig("printf")?.variadic == true)
        #expect(sig("printf")?.parameters.first?.name == "format")
        #expect(sig("fts_open")?.parameters.count == 3)
        #expect(sig("objc_msgSend") == nil)

        // The tools see it; undo reverts the whole application at once.
        let list = try await r.call("list_type_libraries", arguments: ["binary_id": id])
        #expect(list.structured["auto_applied"] == true)
        #expect(list.structured["libraries"]?.arrayValue?.contains { $0["name"] == "libc" && $0["loaded"] == true } == true)
        _ = try await r.call("undo", arguments: ["binary_id": id])
        #expect(sig("printf") == nil && archive.libraryReferences.isEmpty)
        let undone = try await r.call("decompile", arguments: ["binary_id": id, "address": "main"])
        #expect(undone.structured["code"]?.stringValue?.contains("(option *)") == false)

        // Applying by hand: libc only, then nothing new to do.
        let applied = try await r.call("apply_type_library", arguments: ["binary_id": id, "name": "libc"])
        #expect((applied.structured["signature_count"]?.intValue ?? 0) > 50, "\(applied.structured)")
        let again = try await r.call("apply_type_library", arguments: ["binary_id": id, "name": "libc"])
        #expect(again.structured["signature_count"] == 0)
        #expect((again.structured["kept_existing"]?.intValue ?? 0) > 50)
        // set_function_signature without a prototype uses the loaded libraries.
        let stub = try #require(session.program.functions().first { $0.importName == "_strmode" })
        _ = try await r.call("set_function_signature", arguments: ["binary_id": id, "address": .string(stub.address.hex), "clear": true])
        let set = try await r.call("set_function_signature", arguments: ["binary_id": id, "address": .string(stub.address.hex)])
        #expect(set.structured["signature"]?.stringValue?.contains("strmode(") == true, "\(set.structured)")
        // Unloading refuses while its types are used.
        await #expect(throws: SeeError.self) {
            try await r.call("load_type_library", arguments: ["binary_id": id, "name": "libc", "unload": true])
        }
    }

    @Test func libraryStatePersistsAndAutoApplyRunsOnce() async throws {
        try Self.requireSDK()
        let dir = try Self.tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let (_, r1, id1) = try await Self.lsMainText(true, projects: dir)
        let s1 = try #require(r1.workspace.session(id1.stringValue!))
        let a1 = TypeArchive.forProgram(s1.program)
        let count = a1.signatures().count
        #expect(count > 50)
        // Remove one signature: reopening must keep the edit, not re-apply.
        let stub = try #require(s1.program.functions().first { $0.importName == "_printf" })
        try a1.setSignature(nil, at: stub.address)
        try r1.workspace.close(id1.stringValue!)

        let (text, r2, id2) = try await Self.lsMainText(true, projects: dir)
        let s2 = try #require(r2.workspace.session(id2.stringValue!))
        let a2 = TypeArchive.forProgram(s2.program)
        #expect(a2.libraryState.autoApplied)
        #expect(a2.libraryReferences.map(\.name).contains("libc"))
        #expect(a2.signatures().count == count - 1)
        #expect(a2.signature(at: stub.address) == nil)
        #expect(text.contains("(option *)"))
    }

    @Test func loadingByPathRecordsTheFile() async throws {
        let dir = try Self.tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        try Self.header.write(to: dir.appendingPathComponent("demo.h"), atomically: true, encoding: .utf8)
        try Self.typesHeader.write(to: dir.appendingPathComponent("demo_types.h"), atomically: true, encoding: .utf8)
        let recipe = TypeLibraryBuilder.Recipe(name: "demo-path", platform: .macos, source: "#include \"demo.h\"\n",
                                               targets: [.arm64], includePaths: [dir.path])
        let url = dir.appendingPathComponent("demo.seetil")
        try TypeLibraryBuilder.build(recipe).library.write(to: url)

        let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil, applyTypeLibraries: false))
        let open = try await r.call("open_binary", arguments: ["path": "/bin/ls", "arch": "arm64e", "wait_seconds": 120])
        let id = JSONValue.string(try #require(open.structured["binary_id"]?.stringValue))
        let out = try await r.call("load_type_library", arguments: ["binary_id": id, "path": .string(url.path)])
        #expect(out.structured["loaded"]?.arrayValue?.first?["name"] == "demo-path")
        let session = try #require(r.workspace.session(id.stringValue!))
        let a = TypeArchive.forProgram(session.program)
        #expect(a.libraryReferences == [TypeLibraryReference(name: "demo-path", path: url.path)])
        #expect(a.definition(named: "demo_ctx")?.origin == .library)
        // Library types are usable in C right away.
        _ = try a.parseType("struct demo_ctx *")
        #expect(a.libraryConstant(named: "DEMO_MAGIC")?.value == 0x4445_4d4f)
        let rows = a.rows()
        #expect(rows.libraries?.contains("demo-path") == true)
        _ = try await r.call("load_type_library", arguments: ["binary_id": id, "name": "demo-path", "unload": true])
        #expect(a.definition(named: "demo_ctx") == nil)
    }
}
