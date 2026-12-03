import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeSimilarity
@testable import SeeTypes
@testable import SeeTools

/// Team function-metadata server: the store (tokens, push with history and attribution,
/// similarity query, events), the HTTP server and client in process, opt-in configuration,
/// push/pull between binaries, and project sharing between two clients of one file.
@Suite(.serialized) struct TeamServerTests {
    static let dir: URL = {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("see-team-\(ProcessInfo.processInfo.processIdentifier)")
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }()

    static func store() throws -> TeamStore {
        try TeamStore(url: dir.appendingPathComponent("team-\(UUID().uuidString.prefix(8)).seeteam"))
    }

    static let shaA = String(repeating: "a", count: 64)
    static let shaB = String(repeating: "b", count: 64)

    static func features(_ address: Address, seed: UInt64, extra: Int = 0, hash: UInt64? = nil) -> FunctionFeatures {
        var counts: [UInt32: Int] = [:]
        for i in 0..<40 { counts[FeatureCategory.dataflow.id(seed &* 1000 &+ UInt64(i))] = 1 + i % 3 }
        for i in 0..<extra { counts[FeatureCategory.opcodes.id(seed &* 7777 &+ UInt64(i))] = 1 }
        counts[FeatureCategory.strings.id(seed)] = 1
        return FunctionFeatures(address: address, symbol: nil, name: "sub_\(String(address, radix: 16))", instructions: 60, blocks: 6,
                                exactHash: hash ?? seed &* 0x9E37_79B9, vector: SparseVector(counts: counts))
    }

    static func record(_ sha: String, _ address: Address, seed: UInt64, name: String, extra: Int = 0, comment: String? = nil) -> TeamFunctionRecord {
        TeamFunctionRecord(binarySha256: sha, binaryName: "bin-\(sha.prefix(1))", architecture: "arm64",
                           features: features(address, seed: seed, extra: extra, hash: extra == 0 ? nil : seed &+ 1), name: name,
                           prototype: "int \(name)(int)", comment: comment)
    }

    // MARK: Store

    @Test func usersAndTokens() throws {
        let s = try Self.store()
        let t = try s.addUser("alice")
        #expect(t.count == 64)
        #expect(s.user(token: t) == "alice")
        #expect(s.user(token: t + "x") == nil)
        let t2 = try s.addUser("alice")  // re-issue: the old token stops working
        #expect(s.user(token: t) == nil && s.user(token: t2) == "alice")
        try s.addUser("bob", token: "bob-token-0123456789")
        #expect(s.users().map(\.name) == ["alice", "bob"])
        #expect(throws: SeeError.self) { try s.addUser("", token: nil) }
        #expect(throws: SeeError.self) { try s.addUser("carol", token: "short") }
        #expect(s.removeUser("bob") && !s.removeUser("bob"))
        #expect(s.user(token: "bob-token-0123456789") == nil)
    }

    @Test func pushUpsertHistoryAndQuery() throws {
        let s = try Self.store()
        let r1 = s.push([Self.record(Self.shaA, 0x1000, seed: 1, name: "parse_header"),
                         Self.record(Self.shaA, 0x2000, seed: 2, name: "checksum")], user: "alice")
        #expect(r1.created == 2 && r1.rejected.isEmpty)
        // Same metadata again: unchanged. Bob renames: updated, reported as replacing alice.
        #expect(s.push([Self.record(Self.shaA, 0x1000, seed: 1, name: "parse_header")], user: "alice").unchanged == 1)
        let r2 = s.push([Self.record(Self.shaA, 0x1000, seed: 1, name: "parse_hdr_v2", comment: "bob")], user: "bob")
        #expect(r2.updated == 1)
        #expect(r2.replaced.first?.previous.name == "parse_header" && r2.replaced.first?.previous.user == "alice")
        let hist = s.history(binarySha256: Self.shaA, architecture: "arm64", address: 0x1000)
        #expect(hist.map(\.name) == ["parse_header"])
        let cur = s.records(binarySha256: Self.shaA).first { $0.address == 0x1000 }
        #expect(cur?.name == "parse_hdr_v2" && cur?.user == "bob" && cur?.comment == "bob" && cur?.updated != nil)
        // Validation.
        var bad = Self.record("xyz", 0x3000, seed: 3, name: "x")
        #expect(s.push([bad], user: "alice").rejected.count == 1)
        bad = Self.record(Self.shaA, 0x3000, seed: 3, name: "")
        #expect(s.push([bad], user: "alice").rejected.count == 1)

        // Query from another file: similar code (one extra feature block) is found by LSH,
        // identical hash is exact; the same function of the same file comes first.
        let near = TeamQueryFunction(key: "0x5000", binarySha256: Self.shaB, architecture: "arm64", features: Self.features(0x5000, seed: 2, extra: 3))
        let same = TeamQueryFunction(key: "0x1000", binarySha256: Self.shaA, architecture: "arm64", features: Self.features(0x1000, seed: 99))
        let other = TeamQueryFunction(key: "0x6000", binarySha256: Self.shaB, architecture: "x86_64", features: Self.features(0x6000, seed: 2))
        let res = s.query(TeamQueryRequest(functions: [near, same, other]))
        #expect(res.results.count == 3)
        let n = try #require(res.results[0].matches.first)
        #expect(n.record.name == "checksum" && !n.sameFunction && n.similarity > 0.8 && n.confidence > 0)
        let sf = try #require(res.results[1].matches.first)
        #expect(sf.sameFunction && sf.record.name == "parse_hdr_v2" && sf.confidence == 1)
        #expect(res.results[2].matches.isEmpty)  // other instruction set
        #expect(s.query(TeamQueryRequest(functions: [other], crossArchitecture: true)).results[0].matches.first?.record.name == "checksum")
        #expect(s.records(exactHash: Self.features(0, seed: 2).exactHash).map(\.name) == ["checksum"])
        #expect(s.status(user: "alice").functions == 2)
    }

    @Test func eventsAreOrderedPerProject() throws {
        let s = try Self.store()
        let e = s.publish(binarySha256: Self.shaA, TeamPublishRequest(client: "c1", events: [
            TeamEventInput(kind: .rename, address: 0x10, value: "foo"),
            TeamEventInput(kind: .types, address: 0, name: "point", value: "struct point { int x; int y; };"),
        ]), user: "alice")
        #expect(e.count == 2 && e[0].seq < e[1].seq)
        _ = s.publish(binarySha256: Self.shaB, TeamPublishRequest(client: "c2", events: [TeamEventInput(kind: .comment, address: 1, value: "x")]), user: "bob")
        let all = s.events(binarySha256: Self.shaA, since: 0)
        #expect(all.events.map(\.kind) == [.rename, .types] && all.events[1].name == "point")
        #expect(all.latest == e[1].seq)
        let later = s.events(binarySha256: Self.shaA, since: e[0].seq)
        #expect(later.events.count == 1 && later.events[0].user == "alice")
        #expect(s.events(binarySha256: Self.shaA, since: all.latest).events.isEmpty)
    }

    // MARK: HTTP

    static func server() async throws -> (TeamServer, String) {
        let s = try Self.store()
        let token = try s.addUser("alice")
        try s.addUser("bob", token: "bob-token-0123456789")
        let server = TeamServer(store: s)
        try await server.start(host: "127.0.0.1", port: 0)
        return (server, token)
    }

    static func client(_ server: TeamServer, _ token: String) throws -> TeamClient {
        try TeamClient(TeamServerConfiguration(url: "http://127.0.0.1:\(server.port)", token: token))
    }

    @Test func httpRoundTrip() async throws {
        let (server, token) = try await Self.server()
        defer { server.stop() }
        #expect(server.port != 0)
        let alice = try Self.client(server, token)
        let st = try await alice.status()
        #expect(st.user == "alice" && st.users == 2 && st.protocolVersion == TeamWire.protocolVersion)
        // Wrong token: 401 surfaced as an argument error.
        let mallory = try Self.client(server, "not-a-real-token-at-all")
        await #expect(throws: SeeError.self) { try await mallory.status() }

        let p = try await alice.push([Self.record(Self.shaA, 0x1000, seed: 1, name: "parse_header")])
        #expect(p.created == 1)
        let bob = try Self.client(server, "bob-token-0123456789")
        let p2 = try await bob.push([Self.record(Self.shaA, 0x1000, seed: 1, name: "parse_header2")])
        #expect(p2.replaced.first?.previous.user == "alice")
        let q = try await bob.query(TeamQueryRequest(functions: [
            TeamQueryFunction(key: "k", binarySha256: Self.shaB, architecture: "arm64", features: Self.features(0x9000, seed: 1)),
        ]))
        #expect(q.results.first?.matches.first?.record.name == "parse_header2")
        #expect(q.results.first?.matches.first?.record.user == "bob")
        #expect(try await alice.records(binarySha256: Self.shaA).count == 1)
        #expect(try await alice.records(exactHash: Self.features(0, seed: 1).exactHash).count == 1)
        #expect(try await alice.history(binarySha256: Self.shaA, architecture: "arm64", address: 0x1000).first?.user == "alice")

        // Long-poll: the waiting request returns as soon as bob publishes.
        let start = Date()
        async let waited = alice.events(binarySha256: Self.shaA, since: 0, wait: 20)
        try await Task.sleep(for: .milliseconds(300))
        _ = try await bob.publish(binarySha256: Self.shaA, client: "b", events: [TeamEventInput(kind: .rename, address: 0x1000, value: "x")])
        let got = try await waited
        #expect(got.events.count == 1 && got.events[0].user == "bob")
        #expect(Date().timeIntervalSince(start) < 10)

        // The router directly: unknown route and bad body.
        let auth = ["authorization": "Bearer \(token)"]
        #expect(await server.handle(method: "GET", target: "/v1/nope", headers: auth, body: Data()).status == 405)
        #expect(await server.handle(method: "POST", target: "/v1/functions/push", headers: auth, body: Data("{".utf8)).status == 400)
        #expect(await server.handle(method: "GET", target: "/v1/status", headers: [:], body: Data()).status == 401)
    }

    @Test func httpParser() {
        let req = Data("POST /v1/x HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nab".utf8)
        guard case .incomplete = TeamServer.parse(req) else { Issue.record("expected incomplete"); return }
        guard case .request(let m, let t, let h, let b) = TeamServer.parse(req + Data("cd".utf8)) else { Issue.record("expected request"); return }
        #expect(m == "POST" && t == "/v1/x" && h["host"] == "a" && b == Data("abcd".utf8))
        guard case .invalid = TeamServer.parse(Data("garbage\r\n\r\n".utf8)) else { Issue.record("expected invalid"); return }
    }

    // MARK: Configuration (opt-in)

    @Test func configurationIsOptIn() throws {
        let path = Self.dir.appendingPathComponent("cfg-\(UUID().uuidString.prefix(6)).json")
        setenv("SEE_TEAM_CONFIG", path.path, 1)
        defer { unsetenv("SEE_TEAM_CONFIG") }
        guard ProcessInfo.processInfo.environment["SEE_TEAM_SERVER"] == nil else { return }
        #expect(TeamServerConfiguration.load() == nil)
        #expect(throws: SeeError.self) { try TeamClient.configured() }
        let cfg = TeamServerConfiguration(url: "http://127.0.0.1:7878", token: "tok-0123456789abcdef", projectSharing: true)
        try cfg.save()
        #expect(TeamServerConfiguration.load() == cfg)
        let mode = try FileManager.default.attributesOfItem(atPath: path.path)[.posixPermissions] as? Int
        #expect(mode == 0o600)
        TeamServerConfiguration.remove()
        #expect(TeamServerConfiguration.load() == nil)
        // The token never goes over plain http to another machine unless allowed.
        #expect(throws: SeeError.self) { try TeamServerConfiguration(url: "http://example.com", token: "t").validatedURL() }
        #expect(throws: SeeError.self) { try TeamServerConfiguration(url: "https://example.com", token: "").validatedURL() }
        #expect(throws: SeeError.self) { try TeamServerConfiguration(url: "ftp://example.com", token: "t").validatedURL() }
        _ = try TeamServerConfiguration(url: "https://example.com", token: "t").validatedURL()
        _ = try TeamServerConfiguration(url: "http://example.com", token: "t", allowInsecure: true).validatedURL()
    }

    // MARK: Push and pull between binaries

    @Test func pushNamedPullIntoStripped() async throws {
        let fx = try SimilarityTests.fixture()
        let (server, token) = try await Self.server()
        defer { server.stop() }
        let client = try Self.client(server, token)
        let named = try SignatureTests.analysed(fx.named)
        let checksum = try #require(named.resolve("lib_checksum"))
        named.apply(.comment(checksum, "adds bytes"))
        _ = try TypeArchive.forProgram(named).define(cSource: "struct see_blob { int n; char *p; };", applyPrototypes: false)
        try TypeArchive.forProgram(named).setSignature(try TypeArchive.forProgram(named).parsePrototype("int f(struct see_blob *b)"), at: checksum)
        let records = TeamSync.pushRecords(named)
        #expect(records.count >= 10)
        let rec = try #require(records.first { $0.address == checksum })
        #expect(rec.comment == "adds bytes" && rec.types?.contains("see_blob") == true && rec.prototype?.contains("lib_checksum") == true)
        #expect(TeamSync.pushRecords(named, options: .init(onlyUserEdits: true)).map(\.address) == [checksum])
        let pushed = try await client.push(records)
        #expect(pushed.created == records.count)

        let stripped = try SignatureTests.analysed(fx.strippedO2)
        let response = try await client.query(TeamQueryRequest(functions: TeamSync.queries(stripped)))
        let cands = TeamSync.candidates(stripped, response: response)
        #expect(cands.filter { SignatureTests.libFunctions.contains($0.match.record.name) }.count >= 8)
        #expect(cands.allSatisfy { !$0.isConflict })
        let outcomes = TeamSync.apply(cands, to: stripped)
        #expect(outcomes.filter { $0.applied.contains("name") }.count >= 8)
        let target = try #require(stripped.resolve("lib_checksum"))
        #expect(stripped.comment(at: target) == "adds bytes")
        #expect(TypeArchive.forProgram(stripped).definition(named: "see_blob") != nil)
        #expect(TypeArchive.forProgram(stripped).signatures()[target] != nil)
        #expect(stripped.canUndo)

        // A local rename conflicts and is kept unless overwritten.
        stripped.apply(.rename(target, "my_sum"))
        let again = TeamSync.candidates(stripped, response: try await client.query(TeamQueryRequest(functions: TeamSync.queries(stripped, addresses: [target]))))
        let c = try #require(again.first)
        #expect(c.conflicts.contains(.name))
        #expect(TeamSync.apply([c], to: stripped).first?.applied.isEmpty == true)
        #expect(stripped.name(at: target) == "my_sum")
        _ = TeamSync.apply([c], overwrite: true, to: stripped)
        #expect(stripped.name(at: target) == "lib_checksum")
    }

    // MARK: Project sharing

    @Test func projectSharingSyncsAndResolvesConflicts() async throws {
        let fx = try SimilarityTests.fixture()
        let (server, token) = try await Self.server()
        defer { server.stop() }
        let a = try SignatureTests.analysed(fx.named)
        let b = try SignatureTests.analysed(fx.named)
        a.apply(.comment(0x1, "before sharing"))  // not published
        let syncA = TeamProjectSync(program: a, client: try Self.client(server, token))
        let syncB = TeamProjectSync(program: b, client: try Self.client(server, "bob-token-0123456789"))
        let f = try #require(a.resolve("lib_checksum"))
        let g = try #require(a.resolve("lib_driver"))

        // A renames, comments and adds a type; B receives all of it.
        a.apply(.rename(f, "sum_bytes"))
        a.apply(.comment(g, "drives"))
        _ = try TypeArchive.forProgram(a).define(cSource: "struct shared_t { int a; };", applyPrototypes: false)
        let ra = try await syncA.tick()
        #expect(ra.published == 3)
        let rb = try await syncB.tick()
        #expect(rb.applied.count == 3 && rb.conflicts.isEmpty)
        #expect(b.name(at: f) == "sum_bytes" && b.comment(at: g) == "drives" && b.comment(at: 0x1) == nil)
        #expect(TypeArchive.forProgram(b).definition(named: "shared_t") != nil)
        // Applied remote edits are not echoed back.
        #expect(try await syncB.tick().published == 0)
        #expect(try await syncA.tick().applied.isEmpty)

        // Both rename the same function between syncs: B publishes last and wins everywhere.
        a.apply(.rename(f, "from_a"))
        b.apply(.rename(f, "from_b"))
        _ = try await syncA.tick()
        let rb2 = try await syncB.tick()
        #expect(rb2.conflicts.count == 1 && rb2.conflicts[0].remote == "from_a" && rb2.conflicts[0].local == "from_b" && rb2.conflicts[0].remoteUser == "alice")
        #expect(b.name(at: f) == "from_b")
        _ = try await syncA.tick()
        #expect(a.name(at: f) == "from_b")
        #expect(syncB.conflicts.count == 1)

        // Long-poll delivery.
        async let waiting = syncB.tick(wait: 15)
        try await Task.sleep(for: .milliseconds(300))
        a.apply(.comment(f, "late"))
        _ = try await syncA.tick()
        _ = try await waiting
        #expect(b.comment(at: f) == "late")
    }

    // MARK: Tools

    @Test func toolsRefuseWithoutConfiguration() async throws {
        let path = Self.dir.appendingPathComponent("none-\(UUID().uuidString.prefix(6)).json")
        setenv("SEE_TEAM_CONFIG", path.path, 1)
        defer { unsetenv("SEE_TEAM_CONFIG") }
        guard ProcessInfo.processInfo.environment["SEE_TEAM_SERVER"] == nil else { return }
        let fx = try SimilarityTests.fixture()
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let st = try await reg.call("team_server_status", arguments: [:])
        #expect(st.structured["configured"]?.boolValue == false)
        let b = try await reg.call("open_binary", arguments: ["path": .string(fx.named.path)])
        let bid = try #require(b.structured["binary_id"]?.stringValue)
        await #expect(throws: SeeError.self) { try await reg.call("similarity_push", arguments: ["binary_id": .string(bid)]) }
        await #expect(throws: SeeError.self) { try await reg.call("similarity_pull", arguments: ["binary_id": .string(bid)]) }
        await #expect(throws: SeeError.self) { try await reg.call("team_project_sync", arguments: ["binary_id": .string(bid), "action": "start"]) }
        // dry_run sends nothing and needs no server.
        let dry = try await reg.call("similarity_push", arguments: ["binary_id": .string(bid), "dry_run": true])
        #expect((dry.structured["records"]?.intValue ?? 0) >= 10)
    }

    @Test func toolsAgainstServer() async throws {
        let fx = try SimilarityTests.fixture()
        let (server, token) = try await Self.server()
        defer { server.stop() }
        let path = Self.dir.appendingPathComponent("cfg-tools-\(UUID().uuidString.prefix(6)).json")
        setenv("SEE_TEAM_CONFIG", path.path, 1)
        defer { unsetenv("SEE_TEAM_CONFIG"); try? FileManager.default.removeItem(at: path) }
        guard ProcessInfo.processInfo.environment["SEE_TEAM_SERVER"] == nil else { return }
        try TeamServerConfiguration(url: "http://127.0.0.1:\(server.port)", token: token).save()
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let st = try await reg.call("team_server_status", arguments: [:])
        #expect(st.structured["user"]?.stringValue == "alice")
        #expect(st.structured["token"] == nil)
        let a = try await reg.call("open_binary", arguments: ["path": .string(fx.named.path)])
        let aid = try #require(a.structured["binary_id"]?.stringValue)
        let push = try await reg.call("similarity_push", arguments: ["binary_id": .string(aid)])
        #expect((push.structured["created"]?.intValue ?? 0) >= 10)
        let b = try await reg.call("open_binary", arguments: ["path": .string(fx.strippedO2.path)])
        let bid = try #require(b.structured["binary_id"]?.stringValue)
        let look = try await reg.call("similarity_pull", arguments: ["binary_id": .string(bid)])
        #expect((look.structured["candidates"]?.intValue ?? 0) >= 8)
        let first = try #require(look.structured["listed"]?.arrayValue?.first)
        #expect(first["remote"]?["user"]?.stringValue == "alice")
        let applied = try await reg.call("similarity_pull", arguments: ["binary_id": .string(bid), "apply": true])
        #expect((applied.structured["applied"]?.intValue ?? 0) >= 8)
        let start = try await reg.call("team_project_sync", arguments: ["binary_id": .string(aid), "action": "start"])
        #expect(start.structured["sharing"]?.boolValue == true)
        let status = try await reg.call("team_project_sync", arguments: ["binary_id": .string(aid), "action": "status"])
        #expect(status.structured["sharing"]?.boolValue == true)
        let stop = try await reg.call("team_project_sync", arguments: ["binary_id": .string(aid), "action": "stop"])
        #expect(stop.structured["was_sharing"]?.boolValue == true)
    }
}
