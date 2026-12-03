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
        guard case .request(let m, let t, let h, let b, let used, let keep) = TeamServer.parse(req + Data("cd".utf8)) else { Issue.record("expected request"); return }
        #expect(m == "POST" && t == "/v1/x" && h["host"] == "a" && b == Data("abcd".utf8))
        #expect(used == req.count + 2 && keep)
        guard case .invalid = TeamServer.parse(Data("garbage\r\n\r\n".utf8)) else { Issue.record("expected invalid"); return }

        // Chunked body (with an extension and a trailer), followed by a pipelined request.
        let chunked = Data("POST /v1/y HTTP/1.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4;ext=1\r\nabcd\r\n3\r\nefg\r\n0\r\nX-T: 1\r\n\r\n".utf8)
        let next = Data("GET /v1/status HTTP/1.1\r\n\r\n".utf8)
        guard case .request(_, let t2, _, let b2, let used2, let keep2) = TeamServer.parse(chunked + next) else { Issue.record("expected chunked request"); return }
        #expect(t2 == "/v1/y" && b2 == Data("abcdefg".utf8) && used2 == chunked.count && !keep2)
        guard case .incomplete = TeamServer.parse(chunked.prefix(chunked.count - 4)) else { Issue.record("expected incomplete chunked"); return }
        guard case .invalid = TeamServer.parse(Data("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n".utf8)) else { Issue.record("expected invalid chunk size"); return }
        guard case .invalid = TeamServer.parse(Data("POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n".utf8)) else { Issue.record("expected invalid encoding"); return }
        // HTTP/1.0 closes unless asked to keep alive.
        guard case .request(_, _, _, _, _, let keep10) = TeamServer.parse(Data("GET / HTTP/1.0\r\n\r\n".utf8)) else { Issue.record("expected request"); return }
        #expect(!keep10)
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

    // MARK: Roles, access, rollback

    @Test func rolesAndProjectAccess() async throws {
        let (server, token) = try await Self.server()
        defer { server.stop() }
        let s = server.store
        try s.addUser("rita", token: "rita-token-0123456789")
        try s.addUser("root", token: "root-token-0123456789")
        try s.setRole("rita", .reader)
        try s.setRole("root", .admin)
        #expect(s.users().first { $0.name == "rita" }?.role == .reader)
        #expect(throws: SeeError.self) { try s.setRole("nobody", .writer) }
        #expect(throws: SeeError.self) { try s.setRole("rita", .none) }
        let alice = try Self.client(server, token), bob = try Self.client(server, "bob-token-0123456789")
        let rita = try Self.client(server, "rita-token-0123456789"), root = try Self.client(server, "root-token-0123456789")
        #expect(try await rita.status().role == "reader")

        _ = try await alice.push([Self.record(Self.shaA, 0x1000, seed: 1, name: "open_a"), Self.record(Self.shaB, 0x1000, seed: 1, name: "secret_b")])
        // A reader may query and read, not push or publish.
        await #expect(throws: SeeError.self) { try await rita.push([Self.record(Self.shaA, 0x2000, seed: 2, name: "x")]) }
        await #expect(throws: SeeError.self) { try await rita.publish(binarySha256: Self.shaA, client: "r", events: [TeamEventInput(kind: .rename, address: 1, value: "x")]) }
        #expect(try await rita.records(binarySha256: Self.shaA).count == 1)

        // Restrict project B to alice: bob no longer sees it anywhere; the admin still does.
        try s.grant(binarySha256: Self.shaB, user: "alice", level: .writer)
        #expect(s.access(binarySha256: Self.shaB) == ["alice": .writer])
        await #expect(throws: SeeError.self) { try await bob.records(binarySha256: Self.shaB) }
        await #expect(throws: SeeError.self) { try await bob.events(binarySha256: Self.shaB, since: 0) }
        #expect(try await bob.records(exactHash: Self.features(0, seed: 1).exactHash).map(\.binarySha256) == [Self.shaA])
        let q = TeamQueryRequest(functions: [TeamQueryFunction(key: "k", binarySha256: nil, architecture: "arm64", features: Self.features(0x9000, seed: 1))])
        #expect(try await bob.query(q).results[0].matches.map(\.record.name) == ["open_a"])
        #expect(Set(try await alice.query(q).results[0].matches.map(\.record.name)) == ["open_a", "secret_b"])
        #expect(try await root.records(binarySha256: Self.shaB).count == 1)
        let bp = try await bob.push([Self.record(Self.shaB, 0x1000, seed: 1, name: "bob_was_here")])
        #expect(bp.updated == 0 && bp.rejected.count == 1)
        // A reader grant caps alice at reading; revoking the last grant opens the project again.
        try s.grant(binarySha256: Self.shaB, user: "alice", level: .reader)
        #expect(try await alice.push([Self.record(Self.shaB, 0x1000, seed: 1, name: "again")]).rejected.count == 1)
        try s.grant(binarySha256: Self.shaB, user: "alice", level: nil)
        #expect(s.access(binarySha256: Self.shaB).isEmpty)
        #expect(try await bob.records(binarySha256: Self.shaB).count == 1)
        // The router answers 403 (not 401) for a known user without permission.
        try s.grant(binarySha256: Self.shaA, user: "alice", level: .writer)
        let auth = ["authorization": "Bearer bob-token-0123456789"]
        #expect(await server.handle(method: "GET", target: "/v1/binaries/\(Self.shaA)/functions", headers: auth, body: Data()).status == 403)
    }

    @Test func rollbackRestoresAnEarlierVersion() async throws {
        let (server, token) = try await Self.server()
        defer { server.stop() }
        let alice = try Self.client(server, token)
        _ = try await alice.push([Self.record(Self.shaA, 0x1000, seed: 1, name: "v1")])
        _ = try await alice.push([Self.record(Self.shaA, 0x1000, seed: 1, name: "v2")])
        _ = try await alice.push([Self.record(Self.shaA, 0x1000, seed: 1, name: "v3")])
        let restored = try await alice.rollback(binarySha256: Self.shaA, architecture: "arm64", address: 0x1000, version: 0)
        #expect(restored.name == "v1")
        #expect(try await alice.records(binarySha256: Self.shaA).first?.name == "v1")
        #expect(server.store.history(binarySha256: Self.shaA, architecture: "arm64", address: 0x1000).map(\.name) == ["v1", "v2", "v3"])
        _ = try server.store.rollback(binarySha256: Self.shaA, architecture: "arm64", address: 0x1000, user: "admin")
        #expect(server.store.records(binarySha256: Self.shaA).first?.name == "v3")
        await #expect(throws: SeeError.self) { try await alice.rollback(binarySha256: Self.shaA, architecture: "arm64", address: 0x5000) }
        #expect(throws: SeeError.self) { try server.store.rollback(binarySha256: Self.shaA, architecture: "arm64", address: 0x1000, version: 99, user: "x") }
    }

    // MARK: Batched and cross-version queries

    @Test func batchedQueryMatchesSingleQueries() throws {
        let s = try Self.store()
        var records: [TeamFunctionRecord] = []
        for i in 0..<60 { records.append(Self.record(Self.shaA, 0x1000 + UInt64(i) * 0x100, seed: UInt64(i + 1), name: "f\(i)")) }
        #expect(s.push(records, user: "alice").created == 60)
        var qs: [TeamQueryFunction] = []
        for i in 0..<60 {
            let address: Address = 0x1000 + UInt64(i) * 0x100
            let sha: String = i % 3 == 0 ? Self.shaA : Self.shaB
            let f = Self.features(address, seed: UInt64(i + 1), extra: i % 2 == 0 ? 0 : 3)
            qs.append(TeamQueryFunction(key: "\(i)", binarySha256: sha, architecture: "arm64", features: f))
        }
        let batched = s.query(TeamQueryRequest(functions: qs, topK: 3, minSimilarity: 0.3))
        for (i, q) in qs.enumerated() {
            let single = s.query(TeamQueryRequest(functions: [q], topK: 3, minSimilarity: 0.3))
            #expect(batched.results[i].matches.map(\.record.id) == single.results[0].matches.map(\.record.id))
            #expect(batched.results[i].matches.first?.record.name == "f\(i)")
        }
    }

    @Test func otherFeatureVersionsCompareSharedCategories() throws {
        #expect(FeatureSchemes.shared(1, 1) == Set(FeatureCategory.allCases))
        #expect(FeatureSchemes.shared(1, 99).isEmpty)
        let v = Self.features(0, seed: 5, extra: 10).vector
        let r = v.restricted(to: [.dataflow])
        #expect(r.ids.allSatisfy { $0 >> 24 == UInt32(FeatureCategory.dataflow.rawValue) })
        #expect(abs(r.weights.reduce(0) { $0 + $1 * $1 } - 1) < 1e-4)
        #expect(v.coverage(of: Set(FeatureCategory.allCases)) > 0.999 && v.coverage(of: [.dataflow]) < 1)

        // A version-2 extractor that changed only the opcode hashing.
        let saved = FeatureSchemes.table
        defer { FeatureSchemes.table = saved }
        var v2 = Dictionary(uniqueKeysWithValues: FeatureCategory.allCases.map { ($0, 1) })
        v2[.opcodes] = 2
        FeatureSchemes.table[2] = v2
        #expect(FeatureSchemes.shared(1, 2) == Set(FeatureCategory.allCases).subtracting([.opcodes]))
        let s = try Self.store()
        var old = Self.record(Self.shaA, 0x1000, seed: 7, name: "old_extractor", extra: 5)
        old.featureVersion = 2
        var unknown = Self.record(Self.shaA, 0x2000, seed: 7, name: "future_extractor", extra: 5)
        unknown.featureVersion = 99
        _ = s.push([old, unknown], user: "alice")
        let q = TeamQueryFunction(key: "k", binarySha256: Self.shaB, architecture: "arm64", features: Self.features(0x9000, seed: 7, extra: 5))
        let m = s.query(TeamQueryRequest(functions: [q])).results[0].matches
        #expect(m.map(\.record.name) == ["old_extractor"])
        #expect(m.first?.partial == true && m.first?.exact == false && (m.first?.similarity ?? 0) > 0.8)
        // Same vector, same version: full confidence is higher than the partial one.
        old.featureVersion = 1
        let s2 = try Self.store()
        _ = s2.push([old], user: "alice")
        let full = s2.query(TeamQueryRequest(functions: [q])).results[0].matches.first
        #expect(full?.partial == nil && (full?.confidence ?? 0) > (m.first?.confidence ?? 1))
    }

    // MARK: Connections

    /// Send raw bytes on one TCP connection and read until the server closes it.
    static func raw(_ port: UInt16, _ bytes: Data) async throws -> String {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        try #require(ok == 0)
        var tv = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = bytes.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = recv(fd, &buf, buf.count, 0)
            if n <= 0 { break }
            out.append(contentsOf: buf[0..<n])
        }
        return String(decoding: out, as: UTF8.self)
    }

    @Test func keepAliveAndChunkedBodies() async throws {
        let (server, token) = try await Self.server()
        defer { server.stop() }
        let auth = "Authorization: Bearer \(token)\r\n"
        let body = try TeamWire.encoder.encode(TeamPushRequest(functions: [Self.record(Self.shaA, 0x1000, seed: 1, name: "chunky")]))
        let mid = body.count / 2
        var chunked = Data("POST /v1/functions/push HTTP/1.1\r\nHost: x\r\n\(auth)Transfer-Encoding: chunked\r\n\r\n".utf8)
        chunked.append(Data("\(String(mid, radix: 16))\r\n".utf8)); chunked.append(body.prefix(mid)); chunked.append(Data("\r\n".utf8))
        chunked.append(Data("\(String(body.count - mid, radix: 16))\r\n".utf8)); chunked.append(body.suffix(from: mid)); chunked.append(Data("\r\n0\r\n\r\n".utf8))
        // Three requests on one connection: status, a chunked push, and status with Connection: close.
        var bytes = Data("GET /v1/status HTTP/1.1\r\nHost: x\r\n\(auth)\r\n".utf8)
        bytes.append(chunked)
        bytes.append(Data("GET /v1/status HTTP/1.1\r\nHost: x\r\n\(auth)Connection: close\r\n\r\n".utf8))
        let text = try await Self.raw(server.port, bytes)
        #expect(text.components(separatedBy: "HTTP/1.1 200 OK").count - 1 == 3, "\(text.prefix(600))")
        #expect(text.contains("Connection: keep-alive") && text.contains("Connection: close"))
        #expect(text.contains("\"created\":1"))
        #expect(server.store.records(binarySha256: Self.shaA).first?.name == "chunky")

        // A large push is streamed by the client (chunked) and accepted.
        let client = try Self.client(server, token)
        let many = (0..<1800).map { Self.record(Self.shaB, 0x10_0000 + UInt64($0) * 16, seed: UInt64($0 + 100), name: "big_\($0)") }
        #expect(try TeamWire.encoder.encode(TeamPushRequest(functions: Array(many.prefix(2000)))).count > TeamClient.streamThreshold)
        #expect(try await client.push(many).created == 1800)
    }

    @Test func oldClientsOnlyGetOriginalEventKinds() async throws {
        let (server, token) = try await Self.server()
        defer { server.stop() }
        let alice = try Self.client(server, token)
        _ = try await alice.publish(binarySha256: Self.shaA, client: "a", events: [
            TeamEventInput(kind: .rename, address: 0x10, value: "r"),
            TeamEventInput(kind: .bookmark, address: 0x20, value: "{\"note\":\"n\",\"tags\":[]}"),
            TeamEventInput(kind: .local, address: 0x10, name: "uVar1", value: "count"),
        ])
        let auth = ["authorization": "Bearer \(token)"]
        let old = await server.handle(method: "GET", target: "/v1/projects/\(Self.shaA)/events?since=0", headers: auth, body: Data())
        let oldEvents = try TeamWire.decoder.decode(TeamEventsResponse.self, from: old.body)
        #expect(oldEvents.events.map(\.kind) == [.rename] && oldEvents.latest == 3)
        #expect(try await alice.events(binarySha256: Self.shaA, since: 0).events.map(\.kind) == [.rename, .bookmark, .local])
        // A filtered-out tail still advances `latest`, and does not hold a long-poll.
        let start = Date()
        let tail = await server.handle(method: "GET", target: "/v1/projects/\(Self.shaA)/events?since=1&wait=10", headers: auth, body: Data())
        #expect(try TeamWire.decoder.decode(TeamEventsResponse.self, from: tail.body).latest == 3)
        #expect(Date().timeIntervalSince(start) < 5)
    }

    @Test func builtInTLSWithPinnedCertificate() async throws {
        let openssl = ["/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "/usr/bin/openssl"].first { FileManager.default.isExecutableFile(atPath: $0) }
        guard let openssl else { return }
        let dir = Self.dir.appendingPathComponent("tls-\(UUID().uuidString.prefix(6))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        func run(_ args: [String]) -> Bool {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: openssl)
            p.arguments = args
            p.currentDirectoryURL = dir
            p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
            guard (try? p.run()) != nil else { return false }
            p.waitUntilExit()
            return p.terminationStatus == 0
        }
        guard run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem", "-days", "2",
                   "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"]) else { return }
        var identity: TeamTLSIdentity?
        // Modern PKCS#12 first, then the 3DES/SHA-1 encoding older Security frameworks need.
        for extra in [[String](), ["-certpbe", "PBE-SHA1-3DES", "-keypbe", "PBE-SHA1-3DES", "-macalg", "sha1"], ["-legacy"]] where identity == nil {
            guard run(["pkcs12", "-export", "-inkey", "k.pem", "-in", "c.pem", "-out", "s.p12", "-passout", "pass:see-test"] + extra) else { continue }
            identity = try? TeamTLSIdentity(p12: dir.appendingPathComponent("s.p12"), password: "see-test")
        }
        let tls = try #require(identity)
        #expect(throws: SeeError.self) { try TeamTLSIdentity(p12: dir.appendingPathComponent("s.p12"), password: "wrong") }
        #expect(tls.fingerprint.count == 64)

        let s = try Self.store()
        let token = try s.addUser("alice")
        let server = TeamServer(store: s)
        try await server.start(host: "127.0.0.1", port: 0, tls: tls)
        defer { server.stop() }
        let url = "https://127.0.0.1:\(server.port)"
        let pinned = try TeamClient(TeamServerConfiguration(url: url, token: token, pinnedCertificateSHA256: tls.fingerprint.uppercased()))
        #expect(try await pinned.status().user == "alice")
        #expect(try await pinned.push([Self.record(Self.shaA, 0x1000, seed: 1, name: "over_tls")]).created == 1)
        let wrong = try TeamClient(TeamServerConfiguration(url: url, token: token, pinnedCertificateSHA256: String(repeating: "0", count: 64)))
        await #expect(throws: SeeError.self) { try await wrong.status() }
        // Without a pin the self-signed certificate is not trusted.
        let unpinned = try TeamClient(TeamServerConfiguration(url: url, token: token))
        await #expect(throws: SeeError.self) { try await unpinned.status() }
        // Pins need https and 64 hex digits.
        #expect(throws: SeeError.self) { try TeamServerConfiguration(url: "http://127.0.0.1:1", token: "t", pinnedCertificateSHA256: tls.fingerprint).validatedURL() }
        #expect(throws: SeeError.self) { try TeamServerConfiguration(url: url, token: "t", pinnedCertificateSHA256: "abc").validatedURL() }
    }

    // MARK: Wider sharing, journal, rebuilt binaries

    @Test func projectSharingCoversFramesDataBookmarksTagsAndJournal() async throws {
        let fx = try SimilarityTests.fixture()
        let (server, token) = try await Self.server()
        defer { server.stop() }
        let a = try SignatureTests.analysed(fx.named)
        let b = try SignatureTests.analysed(fx.named)
        let syncA = TeamProjectSync(program: a, client: try Self.client(server, token))
        let syncB = TeamProjectSync(program: b, client: try Self.client(server, "bob-token-0123456789"))
        let f = try #require(a.resolve("lib_checksum"))
        let g = try #require(a.resolve("lib_driver"))
        let dataAddr = try #require(a.image.sections.first { ($0.kind == .data || $0.kind == .constData) && $0.size >= 0x40 }).address + 0x10

        a.apply(.renameLocal(function: f, original: "uVar1", name: "total"))
        try TypeArchive.forProgram(a).setLocalType(.int(size: 4, signed: false), function: f, variable: "uVar1")
        try StackFrames.forProgram(a).setMember(function: f, offset: -0x18, name: "buffer", size: 16, comment: "scratch")
        a.apply(.bookmark(g, BookmarkEntry(note: "check", tags: ["todo"])))
        FunctionTags.forProgram(a).set(["crypto", "hot"], on: f)
        ListingAnnotationEditor.setComment(a, at: g, kind: .pre, text: "above")
        let items = DataItems.forProgram(a)
        _ = try items.define(try items.parse("dword", count: 2, at: dataAddr), at: dataAddr)
        let ra = try await syncA.tick()
        #expect(ra.published >= 7)
        let rb = try await syncB.tick()
        #expect(rb.conflicts.isEmpty)
        #expect(b.allLocalNames()[f]?["uVar1"] == "total")
        #expect(TypeArchive.forProgram(b).localTypes(function: f)["uVar1"] == .int(size: 4, signed: false))
        let member = StackFrames.forProgram(b).overrides(function: f)[-0x18]
        #expect(member?.name == "buffer" && member?.comment == "scratch")
        #expect(b.bookmark(at: g) == BookmarkEntry(note: "check", tags: ["todo"]))
        #expect(FunctionTags.forProgram(b).tags(of: f) == ["crypto", "hot"])
        #expect(ListingAnnotationEditor.comment(b, at: g, kind: .pre) == "above")
        #expect(DataItems.forProgram(b).item(containing: dataAddr)?.address == dataAddr)
        #expect(try await syncB.tick().published == 0)

        // Removals travel too.
        a.apply(.bookmark(g, nil))
        FunctionTags.forProgram(a).set([], on: f)
        _ = try await syncA.tick()
        _ = try await syncB.tick()
        #expect(b.bookmark(at: g) == nil && FunctionTags.forProgram(b).tags(of: f).isEmpty)

        // Per-edit journal: two renames between syncs are two events, in order.
        a.apply(.rename(g, "first_name"))
        try await Task.sleep(for: .milliseconds(300))
        #expect(syncA.journal.map(\.value) == ["first_name"])
        a.apply(.rename(g, "second_name"))
        let rj = try await syncA.tick()
        #expect(rj.published == 2)
        let history = try await syncB.client.events(binarySha256: syncA.identity.sha256, since: rj.latest - 2)
        #expect(history.events.filter { $0.kind == .rename && $0.address == g }.map(\.value) == ["first_name", "second_name"])
        _ = try await syncB.tick()
        #expect(b.name(at: g) == "second_name")
    }

    @Test func linkMapTranslatesAddresses() {
        let remote = [Self.record(Self.shaA, 0x1000, seed: 1, name: "a"), Self.record(Self.shaA, 0x2000, seed: 2, name: "b"),
                      Self.record(Self.shaA, 0x3000, seed: 3, name: "c", extra: 4)]
        let local = [Self.features(0x5000, seed: 1), Self.features(0x6000, seed: 2), Self.features(0x7000, seed: 3, extra: 5, hash: 999)]
        let map = TeamProjectSync.linkMap(remote: remote, local: local, minSimilarity: 0.8)
        #expect(map.functions == [0x1000: 0x5000, 0x2000: 0x6000, 0x3000: 0x7000])
        #expect(map.exact == [0x1000, 0x2000])
        #expect(map.translate(0x1000, kind: .rename) == 0x5000)
        #expect(map.translate(0x1010, kind: .listingComment) == 0x5010)  // inside an exact match
        #expect(map.translate(0x3010, kind: .listingComment) == nil)     // inside a similar-only match
        #expect(map.translate(0x500, kind: .data) == nil)
        #expect(map.translate(0, kind: .types) == 0)
    }

    @Test func rebuiltBinarySharesEditsThroughLink() async throws {
        let fx = try SimilarityTests.fixture()
        let (server, token) = try await Self.server()
        defer { server.stop() }
        let named = try SignatureTests.analysed(fx.named)
        let rebuilt = try SignatureTests.analysed(fx.strippedO2)
        let alice = try Self.client(server, token)
        _ = try await alice.push(TeamSync.pushRecords(named))
        let syncA = TeamProjectSync(program: named, client: alice)
        let syncB = TeamProjectSync(program: rebuilt, client: try Self.client(server, "bob-token-0123456789"))
        let shaA = syncA.identity.sha256
        let mapped = try await syncB.link(to: shaA, minSimilarity: 0.5)
        #expect(mapped >= 5)
        #expect(try await alice.links(binarySha256: shaA) == [syncB.identity.sha256])
        let map = try #require(syncB.links[shaA])
        let f = try #require(map.functions.keys.sorted().first { named.function(at: $0) != nil })
        let local = try #require(map.functions[f])
        named.apply(.rename(f, "renamed_in_named"))
        named.apply(.comment(f, "from the other build"))
        _ = try await syncA.tick()
        let r = try await syncB.tick()
        #expect(r.applied.count >= 2)
        #expect(rebuilt.name(at: local) == "renamed_in_named" && rebuilt.comment(at: local) == "from the other build")
        // Edits on the rebuilt side go to its own project, not the linked one.
        #expect(try await syncB.tick().published == 0)
        await #expect(throws: SeeError.self) { try await syncB.link(to: String(repeating: "c", count: 64)) }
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
