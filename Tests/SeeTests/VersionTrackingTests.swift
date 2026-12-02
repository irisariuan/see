import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeTypes
@testable import SeeVT
@testable import SeeTools

/// Version Tracking: two stripped clang builds of a small C program, one function changed
/// between them. The source is annotated (names, comments, bookmarks, a local, a signature with
/// a struct type), correlated with the new build, matches accepted (including one found only by
/// reference propagation), markup applied as one undo step, and the session saved and resumed.
@Suite(.serialized) struct VersionTrackingTests {
    static let v1 = """
    #include <stdio.h>
    struct pair { int a; int b; };
    __attribute__((noinline)) int add(int a, int b) { return a + b; }
    __attribute__((noinline)) int mul(int a, int b) { return a * b; }
    __attribute__((noinline)) int compute(int x) { int r = 0; for (int i = 0; i < x; i++) r += i * 3; return r; }
    __attribute__((noinline)) int helper(int x) { puts("helper called with a value"); return x ^ 0x55; }
    __attribute__((noinline)) int sum_pair(struct pair *p) { return p->a + p->b; }
    int main(int argc, char **argv) {
        struct pair p = { argc, 4 };
        printf("%d\\n", add(argc, 2) + mul(argc, 3) + compute(argc) + helper(argc) + sum_pair(&p));
        return 0;
    }
    """
    static let v2 = v1.replacingOccurrences(of: "r += i * 3; return r;", with: "r += i * 7; if (r > 1000) r -= x; return r;")

    struct Fixture {
        var dir: URL
        var v1: String
        var v2: String
        /// Function addresses from the unstripped builds (name without the leading underscore).
        var symbols1: [String: Address]
        var symbols2: [String: Address]
    }

    /// Builds both versions (arm64, -O1), records their symbols, then strips them.
    static func fixture() throws -> Fixture {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-vt-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var paths: [String] = [], syms: [[String: Address]] = []
        for (name, src) in [("v1", v1), ("v2", v2)] {
            let c = dir.appendingPathComponent("\(name).c"), bin = dir.appendingPathComponent(name)
            try src.write(to: c, atomically: true, encoding: .utf8)
            try DiffTests.run("/usr/bin/xcrun", ["clang", "-O1", "-arch", "arm64", "-o", bin.path, c.path])
            syms.append(try nm(bin.path))
            try DiffTests.run("/usr/bin/xcrun", ["strip", bin.path])
            paths.append(bin.path)
        }
        return Fixture(dir: dir, v1: paths[0], v2: paths[1], symbols1: syms[0], symbols2: syms[1])
    }

    static func nm(_ path: String) throws -> [String: Address] {
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["nm", "--defined-only", path]
        p.standardOutput = pipe
        try p.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        var out: [String: Address] = [:]
        for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
            let parts = line.split(separator: " ")
            guard parts.count == 3, let a = Address(parts[0], radix: 16), parts[2].hasPrefix("_") else { continue }
            out[String(parts[2].dropFirst())] = a
        }
        return out
    }

    static func call(_ r: ToolRegistry, _ tool: String, _ args: [String: JSONValue]) async throws -> JSONValue {
        try await r.call(tool, arguments: args).structured
    }

    static func ids(_ v: JSONValue?) -> [Int] { v?.arrayValue?.compactMap(\.intValue) ?? [] }

    /// Annotates the source build.
    static func annotate(_ p: Program, _ sym: [String: Address]) throws {
        let add = sym["add"]!, compute = sym["compute"]!, helper = sym["helper"]!, sumPair = sym["sum_pair"]!
        p.apply(.rename(add, "vt_add"))
        p.apply(.rename(compute, "compute_total"))
        p.apply(.rename(helper, "xor_helper"))
        p.apply(.rename(sumPair, "sum_pair_fields"))
        p.apply(.comment(compute, "sums 3*i for i < x"))
        p.apply(.inlineComment(compute, "entry of the changed function"))
        p.apply(.bookmark(helper, BookmarkEntry(note: "prints", tags: ["io"])))
        p.apply(.renameLocal(function: add, original: "param_1", name: "lhs"))
        let archive = TypeArchive.forProgram(p)
        _ = try archive.define(cSource: "struct pair { int a; int b; };")
        try archive.setSignature(try archive.parsePrototype("int sum_pair_fields(struct pair *p)"), at: sumPair)
        try archive.setLocalType(.int(size: 4, signed: false), function: add, variable: "param_2")
    }

    @Test func correlateAcceptApplyUndoAndResume() async throws {
        let fx = try Self.fixture()
        let projects = fx.dir.appendingPathComponent("projects")
        let ws = Workspace(projectsDirectory: projects)
        let r = ToolRegistry(workspace: ws)
        let s1 = try ws.open(path: fx.v1), s2 = try ws.open(path: fx.v2)
        _ = await ws.waitForAnalysis(s1, timeout: 120)
        _ = await ws.waitForAnalysis(s2, timeout: 120)
        try Self.annotate(s1.program, fx.symbols1)

        // Source as a project file, as a user would hand it over.
        let sourceProject = fx.dir.appendingPathComponent("v1.seeproj")
        try ws.saveProject(s1.id, to: sourceProject)

        let file = fx.dir.appendingPathComponent("v1-v2.seevt")
        let created = try await Self.call(r, "vt_create", ["source": .string(s1.id), "destination": .string(s2.id), "path": .string(file.path)])
        let vt = try #require(created["vt_id"]?.stringValue)
        #expect(FileManager.default.fileExists(atPath: file.path))

        // Correlate.
        let corr = try await Self.call(r, "vt_correlate", ["vt_id": .string(vt)])
        #expect((corr["added"]?.intValue ?? 0) > 0)
        let h = try #require(ws.versionTrackingSession(vt))
        func match(_ name: String) -> VTMatch? { h.session.matches.first { $0.kind == .function && $0.source == fx.symbols1[name] } }
        // Unchanged functions are byte- or instruction-identical and land on their counterparts.
        for name in ["add", "mul", "helper", "sum_pair"] {
            let m = try #require(match(name), "no match for \(name)")
            #expect(m.destination == fx.symbols2[name], "\(name) matched the wrong function")
            #expect(m.similarity == 1)
            #expect(m.correlators.contains(.exactInstructions) || m.correlators.contains(.exactBytes))
        }
        // The helper's string is a data match.
        #expect(h.session.matches.contains { $0.kind == .data && $0.correlators.contains(.dataMatch) })

        // Accept the confident matches, then let reference propagation find the changed function.
        let acc = try await Self.call(r, "vt_accept", ["vt_id": .string(vt), "auto": true, "min_confidence": .double(0.95), "kind": "function"])
        #expect(Self.ids(acc["accepted"]).count >= 4)
        // Drop whatever the matcher said about compute so propagation has to rediscover it.
        let computeMatches = h.session.matches.filter { $0.source == fx.symbols1["compute"] }.map(\.id)
        if !computeMatches.isEmpty { h.session.decide(computeMatches, .clear) }
        _ = try await Self.call(r, "vt_correlate", ["vt_id": .string(vt), "correlators": ["reference_propagation"]])
        let compute = try #require(match("compute"))
        #expect(compute.destination == fx.symbols2["compute"])
        #expect(compute.correlators.contains(.referencePropagation))
        #expect(compute.similarity < 1)
        let acc2 = try await Self.call(r, "vt_accept", ["vt_id": .string(vt), "match_ids": .array([.int(Int64(compute.id))])])
        #expect(Self.ids(acc2["changed"]) == [compute.id])

        // A second match on an accepted source is blocked and cannot be accepted.
        let other = try #require(h.session.matches.first { $0.kind == .function && $0.source != fx.symbols1["compute"] && $0.destination != fx.symbols2["compute"] && h.session.status(of: $0) == .accepted })
        var st = h.session.snapshot
        st.matches.append(VTMatch(id: st.nextID, kind: .function, source: other.source, destination: fx.symbols2["compute"]!, sourceName: "x", destinationName: "y",
                                  correlators: [.seeDiff], similarity: 0.1, confidence: 0.1, stored: .available, sourceLength: 1, destinationLength: 1, applied: []))
        let probe = VTSession(source: s1.program, destination: s2.program, state: st)
        #expect(probe.status(of: probe.matches.last!) == .blocked)
        #expect(probe.decide([probe.matches.last!.id], .accept).refused.count == 1)
        #expect(probe.conflicts()[other.id] != nil)

        // Markup preview for the changed function.
        let preview = try await Self.call(r, "vt_matches", ["vt_id": .string(vt), "match_id": .int(Int64(compute.id))])
        let items = preview["markup"]?.arrayValue ?? []
        let kinds = Set(items.compactMap { $0["kind"]?.stringValue })
        #expect(kinds.isSuperset(of: ["function_name", "comment", "inline_comment"]))
        #expect(items.allSatisfy { $0["status"]?.stringValue == "new" })

        // Dry run changes nothing.
        let dry = try await Self.call(r, "vt_apply_markup", ["vt_id": .string(vt), "dry_run": true])
        #expect((dry["applied_count"]?.intValue ?? 0) >= 8)
        #expect(s2.program.userNames().isEmpty)

        // Apply everything as one undo step.
        let undoBefore = s2.program.history().undo.count
        let applied = try await Self.call(r, "vt_apply_markup", ["vt_id": .string(vt)])
        #expect(applied["applied_count"]?.intValue == dry["applied_count"]?.intValue)
        #expect(s2.program.history().undo.count == undoBefore + 1)
        let p2 = s2.program, sym2 = fx.symbols2
        func checkApplied() {
            #expect(p2.name(at: sym2["add"]!) == "vt_add")
            #expect(p2.name(at: sym2["compute"]!) == "compute_total")
            #expect(p2.name(at: sym2["helper"]!) == "xor_helper")
            #expect(p2.comment(at: sym2["compute"]!) == "sums 3*i for i < x")
            #expect(p2.inlineComment(at: sym2["compute"]!) == "entry of the changed function")
            #expect(p2.bookmark(at: sym2["helper"]!)?.tags == ["io"])
            #expect(p2.localNames(function: sym2["add"]!)["param_1"] == "lhs")
            let da = TypeArchive.forProgram(p2)
            #expect(da.definition(named: "pair") != nil)
            #expect(da.signature(at: sym2["sum_pair"]!)?.parameters.first?.type == .pointer(.named("pair")))
            #expect(da.localTypes(function: sym2["add"]!)["param_2"] == .int(size: 4, signed: false))
        }
        checkApplied()
        // Everything now reports applied, so a second apply is a no-op.
        #expect(h.session.markup(for: compute.id).allSatisfy { $0.status == .applied })
        let again = try await Self.call(r, "vt_apply_markup", ["vt_id": .string(vt)])
        #expect(again["applied_count"]?.intValue == 0)

        // One undo reverts the whole transfer; redo restores it.
        p2.undo()
        #expect(p2.userNames().isEmpty)
        #expect(p2.comment(at: sym2["compute"]!) == nil)
        #expect(TypeArchive.forProgram(p2).definition(named: "pair") == nil)
        #expect(TypeArchive.forProgram(p2).signature(at: sym2["sum_pair"]!) == nil)
        p2.redo()
        checkApplied()

        // The session file round-trips.
        let saved = try VTSession.loadState(from: file)
        #expect(saved.matches.count == h.session.matches.count)
        #expect(saved.matches.filter { $0.stored == .accepted }.count == h.session.matches.filter { $0.stored == .accepted }.count)
        #expect(saved.matches.contains { !$0.applied.isEmpty })
        #expect(saved.correlatorsRun.contains(.referencePropagation))

        // Destination conflicts: a different user name is skipped unless overwrite.
        let mulMatch = try #require(match("mul"))
        p2.apply(.rename(sym2["mul"]!, "multiply"))
        s1.program.apply(.rename(fx.symbols1["mul"]!, "vt_mul"))
        let conflict = h.session.markup(for: mulMatch.id).first { $0.kind == .functionName }
        #expect(conflict?.status == .conflict)
        #expect(h.session.applyMarkup(matchIDs: [mulMatch.id]).applied.isEmpty)
        #expect(h.session.applyMarkup(matchIDs: [mulMatch.id], overwrite: true).applied.count == 1)
        #expect(p2.name(at: sym2["mul"]!) == "vt_mul")
    }

    @Test func resumeFromSessionFileWithProjectSource() async throws {
        let fx = try Self.fixture()
        let projects = fx.dir.appendingPathComponent("projects")
        let sourceProject = fx.dir.appendingPathComponent("v1.seeproj")
        let file = fx.dir.appendingPathComponent("port.seevt")
        do {
            let ws = Workspace(projectsDirectory: projects)
            let s1 = try ws.open(path: fx.v1)
            _ = await ws.waitForAnalysis(s1, timeout: 120)
            try Self.annotate(s1.program, fx.symbols1)
            try ws.saveProject(s1.id, to: sourceProject)
            try ws.close(s1.id)
        }
        // A fresh workspace: source from the project file, destination binary.
        let ws = Workspace(projectsDirectory: projects)
        let r = ToolRegistry(workspace: ws)
        let src = try ws.openVTPath(sourceProject.path), dst = try ws.openVTPath(fx.v2)
        #expect(src.projectFile != nil)
        _ = await ws.waitForAnalysis(src, timeout: 120)
        _ = await ws.waitForAnalysis(dst, timeout: 120)
        #expect(src.program.name(at: fx.symbols1["add"]!) == "vt_add")
        let vt = try #require(try await Self.call(r, "vt_create", ["source": .string(src.id), "destination": .string(dst.id), "path": .string(file.path)])["vt_id"]?.stringValue)
        _ = try await Self.call(r, "vt_correlate", ["vt_id": .string(vt)])
        _ = try await Self.call(r, "vt_accept", ["vt_id": .string(vt), "auto": true, "min_confidence": .double(0.95)])
        let state = try VTSession.loadState(from: file)
        #expect(state.source.projectFile == sourceProject.standardizedFileURL.path)
        let accepted = state.matches.filter { $0.stored == .accepted }.count
        #expect(accepted > 0)
        try ws.close(src.id)
        try ws.close(dst.id)

        // Resume in another workspace from the .seevt alone.
        let ws2 = Workspace(projectsDirectory: projects)
        let r2 = ToolRegistry(workspace: ws2)
        let resumed = try await Self.call(r2, "vt_create", ["session_file": .string(file.path)])
        let vt2 = try #require(resumed["vt_id"]?.stringValue)
        #expect(resumed["summary"]?["accepted"]?.intValue == accepted)
        let h = try #require(ws2.versionTrackingSession(vt2))
        for id in [h.sourceID, h.destinationID] { _ = await ws2.waitForAnalysis(ws2.session(id)!, timeout: 120) }
        let applied = try await Self.call(r2, "vt_apply_markup", ["vt_id": .string(vt2), "kinds": ["function_name"]])
        #expect((applied["applied_count"]?.intValue ?? 0) >= 3)
        #expect(ws2.session(h.destinationID)?.program.name(at: fx.symbols2["add"]!) == "vt_add")
        let listed = try await Self.call(r2, "vt_matches", ["vt_id": .string(vt2), "status": "accepted", "kind": "function"])
        #expect(listed["total"]?.intValue ?? 0 >= 4)
    }

    @Test func batchEditIsOneUndoStep() throws {
        let img = try Loader.load(url: URL(fileURLWithPath: "/bin/ls"), options: .init(architecture: .arm64e))
        let p = Program(id: "t", image: img, url: URL(fileURLWithPath: "/bin/ls"))
        let a: Address = img.imageBase + 0x1000
        p.apply(.comment(a, "before"))
        p.applyBatch([.rename(a, "one"), .comment(a, "after"), .rename(a + 4, "two")], anchor: a)
        #expect(p.name(at: a) == "one" && p.comment(at: a) == "after" && p.name(at: a + 4) == "two")
        p.undo()
        #expect(p.userNames().isEmpty)
        #expect(p.comment(at: a) == "before")
        p.redo()
        #expect(p.comment(at: a) == "after" && p.name(at: a + 4) == "two")
        #expect(p.applyBatch([], anchor: a) == nil)
    }
}
