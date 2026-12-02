import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeePDB
@testable import SeeDWARF
@testable import SeeTools

/// Symbol servers without the network: servers are file:// URLs or directories laid out like a
/// symsrv / debuginfod store, and every fetch goes to a fresh cache directory.
@Suite(.serialized) struct SymbolServerTests {
    static func tempDir(_ tag: String) throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("see-sym-\(tag)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    static func put(_ bytes: [UInt8], at path: String, in root: URL) throws {
        let u = root.appendingPathComponent(path)
        try FileManager.default.createDirectory(at: u.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(bytes).write(to: u)
    }

    /// The symsrv key for the PDB test fixture (GUID without dashes + age 2).
    static var pdbKey: String { PELoader.formatGUID(PDBTests.guid).replacingOccurrences(of: "-", with: "") + "2" }

    /// A one-file cabinet. `chunk` > 0 compresses with MSZIP in blocks of that many bytes;
    /// 0 stores the data uncompressed.
    static func cabinet(_ data: [UInt8], name: String, chunk: Int) throws -> [UInt8] {
        var blocks: [[UInt8]] = []
        var uncompressedSizes: [Int] = []
        let size = chunk > 0 ? chunk : 32768
        var o = 0
        repeat {
            let piece = Array(data[o..<min(data.count, o + size)])
            if chunk > 0 {
                let deflated = try (Data(piece) as NSData).compressed(using: .zlib) as Data
                blocks.append([0x43, 0x4b] + Array(deflated))
            } else {
                blocks.append(piece)
            }
            uncompressedSizes.append(piece.count)
            o += size
        } while o < data.count
        var w = PDBTests.W()
        let filesOffset = 36 + 8
        let dataStart = filesOffset + 16 + name.utf8.count + 1
        let total = dataStart + blocks.reduce(0) { $0 + 8 + $1.count }
        w.raw(Array("MSCF".utf8)); w.u32(0); w.u32(UInt32(total)); w.u32(0); w.u32(UInt32(filesOffset)); w.u32(0)
        w.u8(3); w.u8(1); w.u16(1); w.u16(1); w.u16(0); w.u16(0); w.u16(0)
        w.u32(UInt32(dataStart)); w.u16(UInt16(blocks.count)); w.u16(chunk > 0 ? 1 : 0)
        w.u32(UInt32(data.count)); w.u32(0); w.u16(0); w.u16(0); w.u16(0); w.u16(0x20); w.str(name)
        for (b, n) in zip(blocks, uncompressedSizes) { w.u32(0); w.u16(UInt16(b.count)); w.u16(UInt16(n)); w.raw(b) }
        #expect(w.count == total)
        return w.b
    }

    // MARK: Parsing

    @Test func symbolPathParsing() {
        let s = SymbolPath.parse("srv*C:\\symbols*https://msdl.microsoft.com/download/symbols; cache*/tmp/c ;srv*https://example.test/sym;/opt/pdbs;symsrv*symsrv.dll*/x*https://y.test")
        #expect(s.count == 5)
        #expect(s[0].url == "https://msdl.microsoft.com/download/symbols" && s[0].cache == "C:\\symbols" && s[0].kind == .symsrv)
        #expect(s[1].url == "/tmp/c" && s[1].cache == nil)
        #expect(s[2].url == "https://example.test/sym" && s[2].cache == "/tmp/c", "cache* sets the store of later srv entries")
        #expect(s[3].url == "/opt/pdbs" && !s[3].isRemote)
        #expect(s[4].url == "https://y.test" && s[4].cache == "/x")
        #expect(s.allSatisfy { $0.enabled })
        let d = SymbolPath.parseDebuginfod(" https://a.test  https://b.test\n")
        #expect(d.map(\.url) == ["https://a.test", "https://b.test"] && d.allSatisfy { $0.kind == .debuginfod })
        #expect(SymbolPath.format([s[0], s[3]]) == "srv*C:\\symbols*https://msdl.microsoft.com/download/symbols;/opt/pdbs")
    }

    @Test func defaultsAreOffAndRequestsAreSanitised() {
        let d = SymbolServerSettings()
        #expect(d.servers.count == 1 && d.servers[0].url == SymbolServer.microsoftURL && !d.servers[0].enabled)
        #expect(!d.isEnabled, "network fetching is opt-in")
        let defaults = UserDefaults(suiteName: "see-sym-tests-\(UUID().uuidString)")!
        #expect(SymbolServerSettings.load(defaults) == d)
        var on = d
        on.servers[0].enabled = true
        on.save(defaults)
        #expect(SymbolServerSettings.load(defaults).isEnabled)

        func cv(_ path: String) -> PELoader.CodeViewRecord {
            PELoader.CodeViewRecord(format: "RSDS", guid: PELoader.formatGUID(PDBTests.guid), guidBytes: PDBTests.guid, age: 0x1a, path: path)
        }
        #expect(SymbolRequest.pdb(codeView: cv("C:\\b\\x.pdb")) == .pdb(name: "x.pdb", key: Self.pdbKey.dropLast() + "1A"))
        #expect(SymbolRequest.pdb(codeView: cv("C:\\b\\..")) == nil)
        #expect(SymbolRequest.pdb(codeView: cv("")) == nil)
        #expect(SymbolRequest.buildID(hex: "DEADBEEF") == .buildID("deadbeef"))
        #expect(SymbolRequest.buildID(hex: "../etc") == nil)
        #expect(SymbolFetcher.join("https://h.test/s/", "a b.pdb/K/a b.pdb") == "https://h.test/s/a%20b.pdb/K/a%20b.pdb")
    }

    // MARK: Cabinets

    @Test func inflateAndCabinets() throws {
        // Stored deflate block.
        var out: [UInt8] = []
        try Inflate.inflate([0x01, 0x03, 0x00, 0xfc, 0xff, 0x61, 0x62, 0x63][...], into: &out)
        #expect(out == Array("abc".utf8))
        // Fixed and dynamic Huffman blocks from Apple's encoder.
        let text = Array((0..<4000).map { "line \($0 % 97) of the symbol server test\n" }.joined().utf8)
        for input in [Array("hello hello hello".utf8), text] {
            let deflated = try (Data(input) as NSData).compressed(using: .zlib) as Data
            var o: [UInt8] = []
            try Inflate.inflate(Array(deflated)[...], into: &o)
            #expect(o == input)
        }
        for chunk in [0, 1000, 32768] {
            let cab = try Self.cabinet(text, name: "notes.txt", chunk: chunk)
            #expect(try Cabinet.files(cab).map(\.name) == ["notes.txt"])
            let (name, data) = try Cabinet.extract(cab)
            #expect(name == "notes.txt" && data == text, "chunk \(chunk)")
        }
        #expect(throws: SeeError.self) { try Cabinet.extract(Array("MSCF".utf8) + [UInt8](repeating: 0, count: 10)) }
        var bad = try Self.cabinet(text, name: "n", chunk: 1000)
        bad[bad.count - 20] ^= 0xff
        #expect(throws: SeeError.self) { try Cabinet.extract(bad) }
    }

    // MARK: PE / symsrv

    @Test func fetchesPDBFromSymsrvStoreAndApplies() async throws {
        let d = try PDBTests.dir(exe: PDBTests.pePDB(), pdb: nil)
        let server = try Self.tempDir("server"), cache = try Self.tempDir("cache")
        defer { for u in [d, server, cache] { try? FileManager.default.removeItem(at: u) } }
        try Self.put(PDBTests.pdb(), at: "fixture.pdb/\(Self.pdbKey)/fixture.pdb", in: server)

        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await reg.call("open_binary", arguments: ["path": .string(d.appendingPathComponent("app.exe").path), "wait_seconds": 60])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let s = try #require(reg.workspace.session(id))

        // No servers: only the cache is consulted, and nothing is there.
        await #expect(throws: SeeError.self) {
            try await reg.call("fetch_symbols", arguments: ["binary_id": .string(id), "use_settings": false, "cache_dir": .string(cache.path)])
        }

        let out = try await reg.call("fetch_symbols", arguments: [
            "binary_id": .string(id), "use_settings": false, "cache_dir": .string(cache.path),
            "servers": [.string("srv*" + server.absoluteString)],
        ])
        let cached = cache.appendingPathComponent("fixture.pdb/\(Self.pdbKey)/fixture.pdb").path
        #expect(out.structured["path"]?.stringValue == cached, "\(out.structured)")
        #expect(out.structured["from_cache"]?.boolValue == false)
        #expect(out.structured["functions_renamed"]?.intValue == 3, "\(out.structured)")
        #expect(s.program.resolve("compute") == PDBTests.base + 0x1020)
        #expect(FileManager.default.fileExists(atPath: cached))

        // Second time: straight from the cache, no server needed.
        let again = try await reg.call("fetch_symbols", arguments: ["binary_id": .string(id), "use_settings": false, "cache_dir": .string(cache.path)])
        #expect(again.structured["from_cache"]?.boolValue == true && again.structured["already_named"]?.intValue ?? 0 >= 3)

        // The PDB locator searches the cache, so the pdb_* tools find it without pdb_path.
        let cv = try #require(PELoader.debugHeaders(file: s.image.file)?.codeView)
        #expect(PDBLocator.candidates(for: s.program.url, codeView: cv, symbolStores: [cache]).map(\.path).contains(cached))
    }

    @Test func fetchesCompressedAndPointerVariants() async throws {
        let image = try Loader.load(url: try PDBTests.dir(exe: PDBTests.pePDB(), pdb: nil).appendingPathComponent("app.exe"))
        let request = try #require(SymbolRequest.forImage(image))
        #expect(request == .pdb(name: "fixture.pdb", key: Self.pdbKey))

        // .pd_ (cabinet, MSZIP) only.
        let server = try Self.tempDir("server"), cache = try Self.tempDir("cache"), elsewhere = try Self.tempDir("ptr")
        defer { for u in [server, cache, elsewhere] { try? FileManager.default.removeItem(at: u) } }
        try Self.put(try Self.cabinet(PDBTests.pdb(), name: "fixture.pdb", chunk: 2048), at: "fixture.pdb/\(Self.pdbKey)/fixture.pd_", in: server)
        let progress = ProgressLog()
        let r = try await SymbolFetcher(servers: SymbolPath.parse(server.path), cacheDirectory: cache).fetch(request) { progress.add($0.bytes) }
        #expect(r.decompressed && !r.fromCache)
        #expect(try Data(contentsOf: URL(fileURLWithPath: r.path)) == Data(PDBTests.pdb()))
        #expect(r.attempts.first?.contains("404") == true, "the plain name was tried first: \(r.attempts)")
        #expect(!progress.values.isEmpty)
        _ = try PDBDebugInfo.open(path: r.path, for: image)

        // file.ptr pointing at a local file; the downstream store from srv*cache*url is used.
        let store = try Self.tempDir("store")
        defer { try? FileManager.default.removeItem(at: store) }
        try Self.put(PDBTests.pdb(), at: "real/fixture.pdb", in: elsewhere)
        let ptrServer = try Self.tempDir("ptrserver")
        defer { try? FileManager.default.removeItem(at: ptrServer) }
        try Self.put(Array("PATH:\(elsewhere.appendingPathComponent("real/fixture.pdb").path)".utf8), at: "fixture.pdb/\(Self.pdbKey)/file.ptr", in: ptrServer)
        let p = try await SymbolFetcher(servers: SymbolPath.parse("srv*\(store.path)*\(ptrServer.absoluteString)"), cacheDirectory: ptrServer.appendingPathComponent("unused")).fetch(request)
        #expect(!p.fromCache && p.attempts.last?.hasSuffix("fixture.pdb") == true, "\(p.attempts)")
        #expect(p.path == store.appendingPathComponent("fixture.pdb/\(Self.pdbKey)/fixture.pdb").path, "\(p)")

        // A server answering with something that is not a PDB is rejected; nothing is cached.
        let junk = try Self.tempDir("junk"), cache2 = try Self.tempDir("cache2")
        defer { for u in [junk, cache2] { try? FileManager.default.removeItem(at: u) } }
        try Self.put(Array("<html>not found</html>".utf8), at: "fixture.pdb/\(Self.pdbKey)/fixture.pdb", in: junk)
        do {
            _ = try await SymbolFetcher(servers: SymbolPath.parse(junk.path), cacheDirectory: cache2).fetch(request)
            Issue.record("junk accepted")
        } catch {
            #expect(error.message.contains("not a PDB"), "\(error)")
        }
        #expect(SymbolCache.cachedFile(for: request, in: [cache2]) == nil)
        // A disabled server is never asked.
        var off = SymbolPath.parse(server.path)[0]
        off.enabled = false
        await #expect(throws: SeeError.capabilityUnavailable("no symbol (symsrv) server is enabled; enable one in Settings ▸ Symbols, set _NT_SYMBOL_PATH, or pass servers")) {
            try await SymbolFetcher(servers: [off], cacheDirectory: cache2).fetch(request)
        }
    }

    // MARK: ELF / debuginfod

    @Test func fetchesELFDebugInfoByBuildID() async throws {
        // The debug file: the same image (same build id) with DWARF sections.
        let debugImage = try DWARFTests.image(DWARFTests.program())
        let debug = try DWARFDebugInfo.load(for: debugImage).debugImage
        var full = ELFFixture.x86_64PIE()
        full.debugSections = debug.sections.filter { $0.segment == "__DWARF" && $0.size > 0 }.map { section in
            let offset = debug.sliceOffset + Int(section.fileOffset)
            return ("." + String(section.name.dropFirst(2)), Array(UnsafeRawBufferPointer(start: debug.file.base.advanced(by: offset), count: Int(section.size))))
        }
        let stripped = ELFFixture.x86_64PIE()
        let server = try Self.tempDir("debuginfod"), cache = try Self.tempDir("cache")
        defer { for u in [server, cache] { try? FileManager.default.removeItem(at: u) } }
        let id = stripped.buildID.map { String(format: "%02x", $0) }.joined()
        try Self.put(full.build(), at: "buildid/\(id)/debuginfo", in: server)
        let binary = try stripped.write("sym-stripped")

        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await reg.call("open_binary", arguments: ["path": .string(binary.path), "wait_seconds": 60])
        let bid = try #require(open.structured["binary_id"]?.stringValue)
        let s = try #require(reg.workspace.session(bid))
        #expect(SymbolFetchQueries.request(s) == .buildID(id))
        #expect(SymbolFetchQueries.servers(for: .buildID(id), settings: false, extra: [server.absoluteString]).map(\.kind) == [.debuginfod])

        let out = try await reg.call("fetch_symbols", arguments: [
            "binary_id": .string(bid), "use_settings": false, "cache_dir": .string(cache.path),
            "servers": [.string(server.absoluteString)],
        ])
        let cached = cache.appendingPathComponent("buildid/\(id)/debuginfo").path
        #expect(out.structured["path"]?.stringValue == cached, "\(out.structured)")
        #expect(out.structured["functions_renamed"] != nil, "applied")

        // The DWARF locator searches the cache by build id.
        #expect(DSYMLocator.separateDebugCandidates(for: s.image, symbolStores: [cache]).first?.path == cached)
        let info = try DWARFDebugInfo.loadDSYM(path: cached, for: s.image)
        #expect(info.origin.uuidMatch == true)
        #expect(!info.units.isEmpty)
    }

    // MARK: HTTP

    @Test func downloadsOverHTTPWithProgress() async throws {
        let image = try Loader.load(url: try PDBTests.dir(exe: PDBTests.pePDB(), pdb: nil).appendingPathComponent("app.exe"))
        let request = try #require(SymbolRequest.forImage(image))
        let cache = try Self.tempDir("cache")
        defer { try? FileManager.default.removeItem(at: cache) }
        let pdb = Data(PDBTests.pdb())
        StubServer.reset(["/symbols/fixture.pdb/\(Self.pdbKey)/fixture.pdb": pdb])
        Download.testProtocols = [StubServer.self]
        defer { Download.testProtocols = [] }

        let progress = ProgressLog()
        let servers = SymbolPath.parse("srv*https://empty.symbols.test/symbols;srv*https://symbols.test/symbols")
        let r = try await SymbolFetcher(servers: servers, cacheDirectory: cache).fetch(request) { progress.add($0.bytes) }
        #expect(!r.fromCache && r.source == "https://symbols.test/symbols/fixture.pdb/\(Self.pdbKey)/fixture.pdb", "\(r)")
        #expect(try Data(contentsOf: URL(fileURLWithPath: r.path)) == pdb)
        #expect(progress.values.last == Int64(pdb.count))
        // The first server was asked for the plain, compressed and pointer forms (404 each).
        #expect(StubServer.requests.prefix(3).map { ($0 as NSString).lastPathComponent } == ["fixture.pdb", "fixture.pd_", "file.ptr"])
        #expect(r.attempts.filter { $0.hasSuffix("HTTP 404") }.count == 3)
        let n = StubServer.requests.count
        _ = try await SymbolFetcher(servers: servers, cacheDirectory: cache).fetch(request)
        #expect(StubServer.requests.count == n, "cache hits make no requests")
    }

    /// Serves fixed paths on *.symbols.test; everything else is 404.
    final class StubServer: URLProtocol, @unchecked Sendable {
        nonisolated(unsafe) static var routes: [String: Data] = [:]
        nonisolated(unsafe) static var log: [String] = []
        static let lock = NSLock()
        static func reset(_ r: [String: Data]) { lock.withLock { routes = r; log = [] } }
        static var requests: [String] { lock.withLock { log } }

        override class func canInit(with request: URLRequest) -> Bool { request.url?.host?.hasSuffix("symbols.test") == true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
        override func startLoading() {
            let url = request.url!
            let body = Self.lock.withLock { () -> Data? in
                Self.log.append(url.absoluteString)
                return url.host == "symbols.test" ? Self.routes[url.path] : nil
            }
            let status = body == nil ? 404 : 200
            let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1",
                                           headerFields: ["Content-Length": String(body?.count ?? 0)])!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            if let body {
                let half = body.count / 2
                client?.urlProtocol(self, didLoad: body.prefix(half))
                client?.urlProtocol(self, didLoad: body.dropFirst(half))
            }
            client?.urlProtocolDidFinishLoading(self)
        }
        override func stopLoading() {}
    }

    final class ProgressLog: @unchecked Sendable {
        private let lock = NSLock()
        private var v: [Int64] = []
        func add(_ x: Int64) { lock.withLock { v.append(x) } }
        var values: [Int64] { lock.withLock { v } }
    }
}
