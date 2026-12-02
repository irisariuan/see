import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTypes
@testable import SeeTools

/// Decompiler controls: split/merge variables, union field choice, call-site overrides,
/// function flags, the native backend's fallback, persistence and C export.
@Suite(.serialized) struct DecompilerControlsTests {
    static let source = """
    #include <stdio.h>
    #include <stdlib.h>

    union U { long l; double d; char *s; };

    __attribute__((noinline)) double pick(union U *u, int k) { return u[k].d * 2.0; }
    __attribute__((noinline)) void fail(const char *m) { puts(m); exit(3); }
    __attribute__((noinline)) int check(int v) {
        if (v < 0) fail("negative");
        return v * 7 + 1;
    }

    int main(int argc, char **argv) {
        union U u; u.d = argc;
        printf("%f %d\\n", pick(&u, argc), check(argc - 2));
        return 0;
    }
    """

    static let fixtureResult: Result<URL, any Error> = Result {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-controls-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let c = dir.appendingPathComponent("c.c"), bin = dir.appendingPathComponent("c")
        try source.write(to: c, atomically: true, encoding: .utf8)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang", "-O1", "-arch", "arm64", "-o", bin.path, c.path]
        p.standardError = FileHandle.nullDevice
        try p.run(); p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw SeeError.engine("clang failed") }
        return bin
    }

    static func fixture() throws -> URL {
        switch fixtureResult {
        case .success(let u): return u
        case .failure(let e): try Test.cancel("xcrun clang is unavailable: \(e)")
        }
    }

    static func open(_ path: String) async throws -> (ToolRegistry, JSONValue) {
        let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await r.call("open_binary", arguments: ["path": .string(path), "wait_seconds": 120])
        return (r, .string(try #require(open.structured["binary_id"]?.stringValue)))
    }

    static func code(_ r: ToolRegistry, _ id: JSONValue, _ f: String, backend: String? = nil) async throws -> (String, [String]) {
        var args: [String: JSONValue] = ["binary_id": id, "address": .string(f)]
        if let backend { args["backend"] = .string(backend) }
        let d = try await r.call("decompile", arguments: args)
        let warnings = d.structured["warnings"]?.arrayValue?.compactMap(\.stringValue) ?? []
        return (d.structured["code"]?.stringValue ?? "", warnings)
    }

    static func variables(in code: String) -> [String] {
        let re = try! NSRegularExpression(pattern: "\\b[a-z]{1,3}Var[0-9]+\\b")
        var seen: [String] = []
        for m in re.matches(in: code, range: NSRange(code.startIndex..., in: code)) {
            let n = String(code[Range(m.range, in: code)!])
            if !seen.contains(n) { seen.append(n) }
        }
        return seen
    }

    // MARK: Split and merge (on /bin/ls's main, which has register variables Ghidra merges)

    @Test func splitMergeAndUndo() async throws {
        let (r, id) = try await Self.open("/bin/ls")
        // Any decompile after a type sync can differ from the very first one (Ghidra keeps the
        // global symbols it discovered), so the baseline comes after a no-op edit cycle.
        _ = try await r.call("set_function_flags", arguments: ["binary_id": id, "address": "main", "inline": true])
        _ = try await r.call("undo", arguments: ["binary_id": id])
        let (before, _) = try await Self.code(r, id, "main")
        let vars = Self.variables(in: before)
        try #require(!vars.isEmpty)

        // Split: the first variable with more than one definition web.
        var split: (name: String, created: [String])?
        for v in vars.prefix(30) {
            guard let out = try? await r.call("split_variable", arguments: ["binary_id": id, "function": "main", "variable": .string(v)]) else { continue }
            split = (v, out.structured["created"]?.arrayValue?.compactMap { $0["name"]?.stringValue } ?? [])
            break
        }
        let s = try #require(split, "no splittable variable in main")
        #expect(!s.created.isEmpty)
        let (afterSplit, _) = try await Self.code(r, id, "main")
        for n in s.created { #expect(afterSplit.contains(n), "\(n) missing after split") }
        let listed = try await r.call("list_decompiler_overrides", arguments: ["binary_id": id])
        #expect("\(listed.structured)".contains(s.created[0]))

        // Undo restores the original output.
        _ = try await r.call("undo", arguments: ["binary_id": id])
        let (afterUndo, _) = try await Self.code(r, id, "main")
        #expect(afterUndo == before)

        // Merge: two variables of the same size.
        var merged = false
        let ints = vars.filter { $0.hasPrefix("iVar") }
        outer: for (i, a) in ints.enumerated() {
            for b in ints.dropFirst(i + 1).prefix(3) {
                if (try? await r.call("merge_variables", arguments: ["binary_id": id, "function": "main", "variables": .array([.string(a), .string(b)])])) != nil {
                    // Ghidra renumbers the variables left, so look for a line that used `b`
                    // now using the merged name.
                    let (afterMerge, _) = try await Self.code(r, id, "main")
                    func uses(_ line: Substring, _ n: String) -> Bool { line.range(of: "\\b\(n)\\b", options: .regularExpression) != nil }
                    let probe = try #require(before.split(separator: "\n").first { uses($0, b) && !uses($0, a) && $0.contains("(") })
                    // Other auto-named variables may be renumbered too: compare with them masked.
                    func masked(_ t: String) -> String {
                        t.replacingOccurrences(of: "\\b(?!\(a)\\b)[a-z]{1,3}Var[0-9]+\\b", with: "VAR", options: .regularExpression)
                    }
                    let expected = masked(String(probe).replacingOccurrences(of: "\\b\(b)\\b", with: a, options: .regularExpression))
                    #expect(masked(afterMerge).contains(expected), "\(b) not merged into \(a): expected “\(expected)”")
                    merged = true
                    break outer
                }
            }
        }
        #expect(merged, "no mergeable pair among \(ints)")
        _ = try await r.call("undo", arguments: ["binary_id": id])
        #expect(try await Self.code(r, id, "main").0 == before)
    }

    // MARK: Union field, call override, flags, native fallback, export (compiled fixture)

    @Test func unionFieldSelection() async throws {
        let (r, id) = try await Self.open(try Self.fixture().path)
        _ = try await r.call("define_types", arguments: ["binary_id": id, "c_source": "union U { long l; double d; char *s; };"])
        _ = try await r.call("set_variable_type", arguments: ["binary_id": id, "function": "pick", "variable": "param_1", "type": "union U *"])
        let session = try #require(r.workspace.session(id.stringValue ?? ""))
        let pick = try #require(session.program.resolve("pick"))
        let f = try #require(session.program.function(at: pick))
        // The first instruction with a union access.
        var site: Address?
        for b in f.blocks {
            var a = b.start
            while a < b.end, site == nil {
                let l = try await r.call("set_union_field", arguments: ["binary_id": id, "address": .string(a.hex), "function": "pick"])
                if l.structured["accesses"]?.arrayValue?.isEmpty == false { site = a }
                a += 4
            }
        }
        let at = try #require(site, "no union access found in pick")
        let accesses = try await r.call("set_union_field", arguments: ["binary_id": id, "address": .string(at.hex), "function": "pick"])
            .structured["accesses"]?.arrayValue?.count ?? 0
        // The access that the element load goes through (the array index add).
        var applied = false
        for i in 0..<accesses where !applied {
            let set = try await r.call("set_union_field", arguments: ["binary_id": id, "address": .string(at.hex), "function": "pick",
                                                                      "field": "l", "access": .int(Int64(i))])
            #expect(set.structured["field"] == "l")
            applied = try await Self.code(r, id, "pick").0.contains("->l")
            if !applied { _ = try await r.call("undo", arguments: ["binary_id": id]) }
        }
        #expect(applied, "no access at \(at.hex) selected member l")
        let listing = try await r.call("set_union_field", arguments: ["binary_id": id, "address": .string(at.hex), "function": "pick"])
        #expect(listing.structured["overrides"]?.arrayValue?.first?["field"] == "l")
        _ = try await r.call("undo", arguments: ["binary_id": id])
        #expect(try await Self.code(r, id, "pick").0.contains("->l") == false)
    }

    @Test func callOverrideFlagsAndNativeFallback() async throws {
        let (r, id) = try await Self.open(try Self.fixture().path)
        let session = try #require(r.workspace.session(id.stringValue ?? ""))
        let p = session.program
        let main = try #require(p.resolve("main")), pick = try #require(p.resolve("pick")), fail = try #require(p.resolve("fail"))
        let mainInfo = try #require(p.function(at: main))
        let site = try #require(p.xrefs(fromFunction: mainInfo).first { $0.kind == .call && $0.to == pick }?.from)

        // Call-site prototype.
        let (before, _) = try await Self.code(r, id, "main")
        _ = try await r.call("override_call", arguments: ["binary_id": id, "address": .string(site.hex), "prototype": "long f(void)"])
        let (after, _) = try await Self.code(r, id, "main")
        #expect(after != before)
        _ = try await r.call("undo", arguments: ["binary_id": id])
        #expect(try await Self.code(r, id, "main").0 == before)

        // Function flags: `fail` is noreturn in the binary; clearing it changes `check`.
        let (check0, _) = try await Self.code(r, id, "check")
        _ = try await r.call("set_function_flags", arguments: ["binary_id": id, "address": .string(fail.hex), "no_return": false])
        let (check1, _) = try await Self.code(r, id, "check")
        _ = try await r.call("set_function_flags", arguments: ["binary_id": id, "address": .string(fail.hex), "no_return": true, "inline": false])
        let (check2, _) = try await Self.code(r, id, "check")
        #expect(check0 != check1 || check1 != check2, "noreturn flag had no effect")
        await #expect(throws: SeeError.self) {
            try await r.call("set_function_flags", arguments: ["binary_id": id, "address": .string(fail.hex), "calling_convention": "__nonsense"])
        }

        // The native backend hands functions with overrides to Ghidra.
        _ = try await r.call("override_call", arguments: ["binary_id": id, "address": .string(site.hex), "no_return": true])
        let (_, warnings) = try await Self.code(r, id, "main", backend: "native")
        #expect(warnings.contains { $0.contains("need the Ghidra backend") }, "\(warnings)")
    }

    @Test func persistenceRoundTrip() throws {
        let program = try TypeTests.program(Self.fixture())
        let o = DecompilerOverrides.forProgram(program)
        let main = try #require(program.resolve("main"))
        o.setFlags(FunctionFlags(callingConvention: nil, noReturn: true, inline: true), function: main)
        let json = try #require(o.json())
        let other = try TypeTests.program(Self.fixture())
        let restored = DecompilerOverrides.forProgram(other)
        restored.restore(json: json)
        #expect(restored.flags(function: main) == FunctionFlags(callingConvention: nil, noReturn: true, inline: true))
        #expect(restored.snapshot == o.snapshot)
        program.undo()
        #expect(o.flags(function: main) == nil)
    }

    @Test func projectFileKeepsOverrides() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-controls-proj-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("c.seeproj")
        let path = try Self.fixture().path
        let main: Address
        do {
            let ws = Workspace(projectsDirectory: dir.appendingPathComponent("auto"))
            let s = try ws.open(path: path, analyze: false)
            main = try #require(s.program.image.entryPoints.first?.address)
            DecompilerOverrides.forProgram(s.program).setFlags(FunctionFlags(noReturn: true), function: main)
            try ws.saveProject(s.id, to: url)
            try ws.close(s.id)
        }
        let s = try Workspace(projectsDirectory: nil).openProject(at: url.path, analyze: false)
        #expect(DecompilerOverrides.forProgram(s.program).flags(function: main)?.noReturn == true)
    }

    @Test func exportC() async throws {
        let (r, id) = try await Self.open(try Self.fixture().path)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-export-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await r.call("define_types", arguments: ["binary_id": id, "c_source": "union U { long l; double d; char *s; };"])
        _ = try await r.call("set_function_signature", arguments: ["binary_id": id, "address": "pick", "prototype": "double pick(union U *u, int k)"])
        let out = try await r.call("export_c", arguments: ["binary_id": id, "path": .string(dir.appendingPathComponent("prog.c").path)])
        #expect((out.structured["functions"]?.intValue ?? 0) >= 4)
        let c = try String(contentsOf: dir.appendingPathComponent("prog.c"), encoding: .utf8)
        let h = try String(contentsOf: dir.appendingPathComponent("prog.h"), encoding: .utf8)
        #expect(c.contains("#include \"prog.h\""))
        #expect(c.contains("check(") && c.contains("pick("))
        #expect(h.contains("union U {") || h.contains("union U\n{"), "\(h)")
        #expect(h.contains("double pick(union U *u, int k);"), "\(h)")
        #expect(h.contains("typedef unsigned long long undefined8;"))
        // The header compiles on its own.
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang", "-fsyntax-only", "-x", "c", dir.appendingPathComponent("prog.h").path]
        p.standardError = FileHandle.nullDevice
        try p.run(); p.waitUntilExit()
        #expect(p.terminationStatus == 0)
    }

    // MARK: Units

    @Test func cNamesAndSignatureLine() {
        #expect(CNames.sanitize("-[Foo bar:]") == "_Foo_bar_")
        #expect(CNames.sanitize("ok_name1") == "ok_name1")
        #expect(CNames.sanitize("1abc") == "_1abc")
        var n = CNames()
        #expect(n.name(for: 0x10, raw: "f") == "f")
        #expect(n.name(for: 0x20, raw: "f") == "f_20")
        #expect(CExport.signatureLine("/* c */\nint f(int a)\n\n{\n  return a;\n}") == "int f(int a)")
    }
}
