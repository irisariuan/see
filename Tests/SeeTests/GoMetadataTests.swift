import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis

/// Go fixtures, built once per test run when a Go toolchain is installed (tests skip otherwise).
enum GoFixtures {
    static let source = """
    package main

    import (
    \t"fmt"
    \t"os"
    )

    type Point struct {
    \tX, Y int
    \tName string
    }

    type Shape interface{ Area() float64 }

    type Rect struct{ W, H float64 }

    func (r Rect) Area() float64 { return r.W * r.H }

    var Greeting = "greetings from see"

    var global = map[string][]int{"a": {1}}

    var shapes = []Shape{Rect{2, 3}}

    //go:noinline
    func area(s Shape) float64 { return s.Area() }

    //go:noinline
    func greet(name string) string { return "hello, " + name }

    func main() {
    \ts := shapes[len(os.Args)%len(shapes)]
    \tp := &Point{1, 2, "pt"}
    \tch := make(chan int, 1)
    \tch <- 1
    \tfmt.Println(greet(os.Args[0]), area(s), p, <-ch, global, Greeting)
    }

    """

    struct Built {
        var dir: URL
        func url(_ name: String) -> URL { dir.appendingPathComponent(name) }
    }

    /// Builds the fixture for several targets; nil when `go` is missing or the build fails.
    static let built: Built? = {
        guard let go = RustFixtures.tool("go") else { return nil }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-go-\(UUID().uuidString)")
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            try source.write(to: dir.appendingPathComponent("main.go"), atomically: true, encoding: .utf8)
            try "module example.com/seefixture\n\ngo 1.21\n".write(to: dir.appendingPathComponent("go.mod"), atomically: true, encoding: .utf8)
        } catch { return nil }
        let env = ["GOCACHE": dir.appendingPathComponent(".cache").path, "GOPATH": dir.appendingPathComponent(".gopath").path,
                   "CGO_ENABLED": "0", "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local"]
        let targets: [(String, String, String, [String])] = [
            ("darwin", "arm64", "hello_darwin", []),
            ("darwin", "arm64", "hello_darwin_stripped", ["-ldflags=-s -w"]),
            ("linux", "amd64", "hello_linux", []),
            ("linux", "amd64", "hello_linux_stripped", ["-ldflags=-s -w"]),
            ("windows", "amd64", "hello.exe", []),
            ("linux", "386", "hello_386", ["-ldflags=-s -w"]),
        ]
        for (os, arch, out, flags) in targets {
            var e = env
            e["GOOS"] = os
            e["GOARCH"] = arch
            guard RustFixtures.run(go, ["build", "-o", out] + flags + ["."], env: e, cwd: dir) != nil else { return nil }
        }
        return Built(dir: dir)
    }()

    static func load(_ name: String) throws -> LoadedImage? {
        guard let b = built else { return nil }
        return try Loader.load(url: b.url(name))
    }
}

@Suite struct GoMetadataTests {
    @Test(arguments: ["hello_darwin", "hello_darwin_stripped", "hello_linux", "hello_linux_stripped", "hello.exe", "hello_386"])
    func recoversFunctionsAndBuildInfo(_ name: String) throws {
        guard let img = try GoFixtures.load(name) else { return }
        let go = try #require(img.go, "\(name) not detected as Go")
        #expect(go.goVersion?.hasPrefix("go1.") == true)
        #expect(go.modulePath == "example.com/seefixture")
        #expect(go.buildSettings.contains { $0.key == "GOOS" })
        #expect(go.pclnVersion == .v120)
        #expect(go.functions.count > 500)
        let names = Set(go.functions.map(\.name))
        #expect(names.contains("main.main"))
        #expect(names.contains("main.greet"))
        #expect(names.contains("main.Rect.Area") || names.contains("main.(*Rect).Area"), "\(names.filter { $0.hasPrefix("main.") })")
        #expect(names.contains("runtime.morestack"))
        // Function entries are code.
        let main = try #require(go.functions.first { $0.name == "main.main" })
        #expect(img.isExecutable(main.entry))
        #expect(main.end > main.entry)
        // Line table: main.main is in main.go.
        let row = try #require(go.sourceLine(at: main.entry))
        #expect(row.file.hasSuffix("main.go"))
        #expect(row.line > 20 && row.line < 40, "\(row)")
        #expect(go.fileCount > 10)
    }

    @Test(arguments: ["hello_darwin", "hello_linux_stripped", "hello.exe", "hello_386"])
    func recoversTypesAndItabs(_ name: String) throws {
        guard let img = try GoFixtures.load(name), let go = img.go else { return }
        #expect(go.moduledataAddress != nil)
        #expect(go.types.count > 50, "\(name): \(go.types.count) types")
        let point = try #require(go.types.first { $0.name == "main.Point" }, "\(name): no main.Point")
        #expect(point.kind == .struct)
        #expect(point.fields.map(\.name) == ["X", "Y", "Name"])
        let ptr = UInt64(img.architecture.pointerSize)
        #expect(point.fields.map(\.offset) == [0, ptr, 2 * ptr])
        #expect(point.size == 4 * ptr)
        let shape = try #require(go.types.first { $0.name == "main.Shape" })
        #expect(shape.kind == .interface)
        #expect(shape.methods.map(\.name) == ["Area"])
        let itab = try #require(go.itabs.first { $0.type == "main.Rect" && $0.interface == "main.Shape" }, "\(go.itabs.map { "\($0.type),\($0.interface)" })")
        let area = try #require(go.functions.first { $0.name == "main.Rect.Area" || $0.name == "main.(*Rect).Area" })
        #expect(itab.methods.contains(area.entry) || itab.methods.contains { go.function(containing: $0)?.name.hasSuffix("Area") == true })
    }

    @Test func stringHeaders() throws {
        guard let img = try GoFixtures.load("hello_linux"), let go = img.go else { return }
        let texts = go.stringHeaders.compactMap { h in img.bytes(at: h.data, count: h.length).map { String(decoding: $0, as: UTF8.self) } }
        #expect(texts.contains("greetings from see"))
    }

    @Test func notGo() throws {
        let img = try Loader.load(url: URL(fileURLWithPath: "/bin/ls"))
        #expect(img.go == nil)
        #expect(!img.isGo)
    }

    @Test func goVersionMinor() {
        #expect(GoVersion.minor("go1.22.3") == 22)
        #expect(GoVersion.minor("devel go1.23-abc") == 23)
        #expect(GoVersion.minor("weird") == nil)
    }
}

@testable import SeeTools
@testable import SeeTypes

@Suite struct GoRustToolTests {
    static func open(_ reg: ToolRegistry, _ url: URL) async throws -> String {
        let open = try await reg.call("open_binary", arguments: ["path": .string(url.path), "wait_seconds": 120])
        return try #require(open.structured["binary_id"]?.stringValue)
    }

    @Test(arguments: ["hello_linux_stripped", "hello_darwin_stripped"])
    func goToolsAnalysisAndDecompile(_ name: String) async throws {
        guard let built = GoFixtures.built else { return }
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let id = try await Self.open(reg, built.url(name))
        let b: [String: JSONValue] = ["binary_id": .string(id)]

        let info = try await reg.call("go_info", arguments: b)
        #expect(info.structured["module_path"]?.stringValue == "example.com/seefixture")
        #expect(info.structured["go_version"]?.stringValue?.hasPrefix("go1.") == true)
        #expect((info.structured["function_count"]?.intValue ?? 0) > 500)
        #expect(info.structured["decompiler_language"]?.stringValue?.hasSuffix(":golang") == true)

        // Stripped: names come from the pclntab.
        let s = try #require(reg.workspace.session(id))
        let main = try #require(s.program.resolve("main.main"))
        #expect(s.program.function(at: main) != nil)
        #expect(s.program.resolve("main.greet") != nil)
        #expect(s.program.resolve("type:main.Point") != nil)
        #expect(s.program.resolve("go:itab.main.Rect,main.Shape") != nil)

        // ptr+len strings: the global string variable and the code-referenced literal.
        let strings = s.program.strings().map(\.value)
        #expect(strings.contains("greetings from see"))
        #expect(strings.contains("hello, "), "\(strings.filter { $0.contains("hello") }.prefix(5))")

        // Source lines from the pclntab.
        let line = try #require(DebugInfoQueries.sourceLine(s, at: main))
        #expect(line.fileName == "main.go")
        #expect(DebugInfoQueries.summary(s)?.source.kind == .goPclntab)

        let types = try await reg.call("go_types", arguments: b.merging(["query": "main.", "kind": "struct"]) { a, _ in a })
        let tnames = types.structured["types"]?.arrayValue?.compactMap { $0["name"]?.stringValue } ?? []
        #expect(tnames.contains("main.Point"))
        let itabs = try await reg.call("go_types", arguments: b.merging(["itabs": true, "query": "main.Shape"]) { a, _ in a })
        #expect(itabs.structured["itabs"]?.arrayValue?.count == 1)

        let imp = try await reg.call("go_types", arguments: b.merging(["import": true, "names": ["main.Point"]]) { a, _ in a })
        #expect(imp.structured["defined"]?.arrayValue?.contains("main_Point") == true, "\(imp.structured)")
        let archive = TypeArchive.forProgram(s.program)
        let decl = try #require(archive.cDeclaration(of: "main_Point"))
        #expect(decl.contains("GoString Name"), "\(decl)")
        #expect(archive.definition(named: "main_Point")?.layout?.size == 32)

        // The Ghidra backend decompiles Go code with the golang compiler spec.
        let dec = try await reg.call("decompile", arguments: b.merging(["address": "main.greet", "backend": "ghidra"]) { a, _ in a })
        let code = dec.structured["code"]?.stringValue ?? ""
        // Length-delimited literal printed at its length, not run on to the next NUL.
        #expect(code.contains("\"hello, \""), "\(code)")
    }

    @Test func rustInfoAndNames() async throws {
        guard let rustc = RustFixtures.tool("rustc") else { return }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-rustinfo-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let src = dir.appendingPathComponent("main.rs")
        try RustFixtures.source.write(to: src, atomically: true, encoding: .utf8)
        let bin = dir.appendingPathComponent("app")
        guard RustFixtures.run(rustc, ["-O", "-o", bin.path, src.path]) != nil else { return }
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let id = try await GoRustToolTests.open(reg, bin)
        let b: [String: JSONValue] = ["binary_id": .string(id)]
        let info = try await reg.call("rust_info", arguments: b)
        #expect(info.structured["rustc_commit"]?.stringValue?.count == 40)
        #expect((info.structured["v0_symbols"]?.intValue ?? 0) + (info.structured["legacy_symbols"]?.intValue ?? 0) > 50)
        let locs = info.structured["panic_locations"]?.arrayValue ?? []
        #expect(locs.contains { $0["file"]?.stringValue?.hasSuffix("main.rs") == true }, "\(locs.prefix(5))")
        let s = try #require(reg.workspace.session(id))
        // A static &str (ptr+len in data, no NUL).
        #expect(s.program.strings().contains { $0.value == "rust says hi from see" },
                "\(s.program.strings().filter { $0.value.contains("rust says") }.map(\.value))")
        // Names display demangled.
        let main = s.program.functions().compactMap { s.program.symbol(at: $0.address)?.displayName }.filter { $0.hasPrefix("main::main") || $0.contains("::main") }
        #expect(!main.isEmpty)
        #expect(s.program.functions().allSatisfy { !(s.program.symbol(at: $0.address)?.displayName.hasPrefix("_R") ?? false) })
        let dm = try await reg.call("demangle", arguments: ["names": ["_ZN4core3fmt5write17h0123456789abcdefE"], "hide_hash": true])
        #expect(dm.structured["results"]?.arrayValue?.first?["demangled"]?.stringValue == "core::fmt::write")
    }
}
