import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDiff
@testable import SeeTools

/// Binary diffing: self-diff, a one-function change between two clang builds, stripped builds,
/// cross-architecture sanity, the MCP tools, and the sequence-diff primitive.
@Suite(.serialized) struct DiffTests {
    static func analysed(_ path: String, arch: CPUArchitecture? = nil) throws -> Program {
        let img = try Loader.load(url: URL(fileURLWithPath: path), options: .init(architecture: arch))
        let p = Program(id: "t", image: img, url: URL(fileURLWithPath: path))
        Analyzer(program: p).run()
        return p
    }

    static let v1 = """
    #include <stdio.h>
    __attribute__((noinline)) int add(int a, int b) { return a + b; }
    __attribute__((noinline)) int mul(int a, int b) { return a * b; }
    __attribute__((noinline)) int compute(int x) { int r = 0; for (int i = 0; i < x; i++) r += i * 3; return r; }
    __attribute__((noinline)) int helper(int x) { return x ^ 0x55; }
    int main(int argc, char **argv) { printf("%d\\n", add(argc, 2) + mul(argc, 3) + compute(argc) + helper(argc)); return 0; }
    """
    static let v2 = v1.replacingOccurrences(of: "r += i * 3; return r;", with: "r += i * 7; if (r > 1000) r -= x; return r;")

    /// Builds the two fixture programs (arm64, -O1) into a fresh temp directory.
    static func fixtures(strip: Bool = false) throws -> (String, String) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-diff-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var out: [String] = []
        for (name, src) in [("v1", v1), ("v2", v2)] {
            let c = dir.appendingPathComponent("\(name).c"), bin = dir.appendingPathComponent(name)
            try src.write(to: c, atomically: true, encoding: .utf8)
            try run("/usr/bin/xcrun", ["clang", "-O1", "-arch", "arm64", "-o", bin.path, c.path])
            if strip { try run("/usr/bin/xcrun", ["strip", bin.path]) }
            out.append(bin.path)
        }
        return (out[0], out[1])
    }

    static func run(_ tool: String, _ args: [String]) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: tool)
        p.arguments = args
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw SeeError.engine("\(tool) \(args.joined(separator: " ")) failed") }
    }

    @Test func selfDiffIsIdentical() throws {
        // Two independent Program instances of the same file, so nothing short-circuits on identity.
        let a = try Self.analysed("/bin/ls", arch: .arm64e), b = try Self.analysed("/bin/ls", arch: .arm64e)
        let r = BinaryDiffer.compute(a, b, options: .init())
        #expect(r.summary.functionsA == a.functionCount)
        #expect(r.summary.matched == a.functionCount)
        #expect(r.summary.identical == r.summary.matched)
        #expect(r.summary.unmatchedA == 0 && r.summary.unmatchedB == 0)
        #expect(r.summary.similarity == 1)
        #expect(r.matches.allSatisfy { $0.addressA == $0.addressB && $0.similarity == 1 })
        // Function diff of a function with itself.
        let f = try #require(a.functions().max { $0.instructionCount < $1.instructionCount })
        let d = FunctionDiffer.diff(a, f, b, try #require(b.function(at: f.address)))
        #expect(d.identical && d.similarity == 1 && d.equal == f.instructionCount)
    }

    @Test func detectsTheOneChangedFunction() throws {
        let (p1, p2) = try Self.fixtures()
        let a = try Self.analysed(p1), b = try Self.analysed(p2)
        let r = BinaryDiffer.diff(a, b)
        #expect(r.summary.unmatchedA == 0 && r.summary.unmatchedB == 0)
        let changed = r.matches.filter { !$0.identical }
        #expect(changed.count == 1)
        let m = try #require(changed.first)
        #expect(m.nameA.contains("compute") && m.nameB.contains("compute"))
        #expect(m.similarity < 1 && m.similarity > 0)
        #expect(r.matches.filter(\.identical).map(\.nameA).contains { $0.contains("helper") }, "moved but unchanged functions stay identical")

        let d = FunctionDiffer.diff(a, try #require(a.function(at: m.addressA)), b, try #require(b.function(at: m.addressB)))
        #expect(!d.identical)
        #expect(d.inserted + d.deleted + d.changed > 0)
        #expect(d.equal > 0, "the loop prologue is shared")
        #expect(d.operations.contains { $0.kind != .equal && ($0.textA ?? $0.textB ?? "").contains("w") })
        let text = d.renderText(includeEqual: false)
        #expect(text.contains("+") || text.contains("~"))
    }

    @Test func strippedBuildsMatchThroughCodeAndCallGraph() throws {
        let (p1, p2) = try Self.fixtures(strip: true)
        let a = try Self.analysed(p1), b = try Self.analysed(p2)
        let r = BinaryDiffer.diff(a, b)
        #expect(r.summary.unmatchedA == 0 && r.summary.unmatchedB == 0)
        #expect(r.matches.filter { !$0.identical }.count == 1)
        #expect(r.matches.contains { $0.pass == .exactHash || $0.pass == .hashGroup }, "\(r.summary.passes) \(r.matches.map(\.nameA))")
    }

    @Test func crossArchitectureSlicesMatchByName() throws {
        let a = try Self.analysed("/bin/ls", arch: .arm64e), b = try Self.analysed("/bin/ls", arch: .x86_64)
        let r = BinaryDiffer.diff(a, b)
        #expect(r.summary.matched >= min(r.summary.functionsA, r.summary.functionsB) / 2)
        #expect((r.summary.passes["name"] ?? 0) > 10)
        // Different instruction sets never produce byte-identical non-empty code.
        #expect(!r.matches.contains { $0.identical && $0.instructionsA > 0 })
        // Named matches pair the same symbol.
        for m in r.matches where m.pass == .name { #expect(m.nameA == m.nameB) }
    }

    @Test func toolsDiffThroughTheRegistry() async throws {
        let (p1, p2) = try Self.fixtures()
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let ida = try #require(try await reg.call("open_binary", arguments: ["path": .string(p1), "wait_seconds": 60]).structured["binary_id"]?.stringValue)
        let idb = try #require(try await reg.call("open_binary", arguments: ["path": .string(p2), "wait_seconds": 60]).structured["binary_id"]?.stringValue)
        let bin = try await reg.call("diff_binaries", arguments: ["binary_a": .string(ida), "binary_b": .string(idb), "filter": "changed"])
        #expect(bin.untrustedContent)
        #expect(bin.structured["total"] == 1)
        #expect(bin.structured["summary"]?["unmatched_a"] == 0)
        let row = try #require(bin.structured["matches"]?.arrayValue?.first)
        #expect(row["name_a"]?.stringValue?.contains("compute") == true)

        let fn = try await reg.call("diff_function", arguments: ["binary_a": .string(ida), "binary_b": .string(idb), "address_a": "compute"])
        #expect(fn.structured["identical"] == false)
        #expect((fn.structured["operations"]?.arrayValue?.count ?? 0) > 0)
        #expect(fn.structured["match"]?["pass"] == "name")
        let pseudo = fn.structured["pseudocode_diff"]?.stringValue ?? ""
        #expect(pseudo.contains("@@") || fn.structured["pseudocode_error"] != nil)

        let un = try await reg.call("diff_binaries", arguments: ["binary_a": .string(ida), "binary_b": .string(idb), "filter": "unmatched"])
        #expect(un.structured["total"] == 0)
        do {
            _ = try await reg.call("diff_binaries", arguments: ["binary_a": .string(ida), "binary_b": "nope"])
            Issue.record("expected an error")
        } catch {
            if case .invalidArgument(let field, _) = error { #expect(field == "binary_b") } else { Issue.record("wrong error \(error)") }
        }
    }

    @Test func sequenceDiffPrimitives() {
        let ops = SequenceDiff.diff(Array("abcxdef"), Array("abydef"))
        let eq = ops.filter { if case .equal = $0 { true } else { false } }.count
        #expect(eq == 5)
        let u = SequenceDiff.unified(["a", "b", "FUN_100003f20();", "c"], ["a", "b", "FUN_100004010();", "d"],
                                     normalize: SequenceDiff.normalizeAddresses)
        #expect(u.contains("-c") && u.contains("+d"))
        #expect(!u.contains("-FUN_100003f20"), "address-only differences are ignored")
        #expect(SequenceDiff.unified(["x"], ["x"]).isEmpty)
    }
}
