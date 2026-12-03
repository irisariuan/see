public import SeeCore
public import Foundation
import Network
import Security
import CryptoKit
import Synchronization

/// An HTTP response from the team server router.
public struct TeamHTTPResponse: Sendable {
    public var status: Int
    public var body: Data
    public init(status: Int, body: Data) {
        self.status = status
        self.body = body
    }
}

/// A server certificate and private key for built-in TLS, loaded from a PKCS#12 (`.p12`) file.
public struct TeamTLSIdentity: @unchecked Sendable {
    public let identity: SecIdentity
    /// SHA-256 of the DER certificate, lowercase hex (what clients pin).
    public let fingerprint: String

    public init(p12 data: Data, password: String) throws(SeeError) {
        var items: CFArray?
        let options: [String: Any] = [kSecImportExportPassphrase as String: password, kSecImportToMemoryOnly as String: true]
        let status = SecPKCS12Import(data as CFData, options as CFDictionary, &items)
        guard status == errSecSuccess, let list = items as? [[String: Any]], let first = list.first,
              let raw = first[kSecImportItemIdentity as String] else {
            throw .invalidArgument(field: "tls", message: status == errSecAuthFailed ? "wrong PKCS#12 password" : "cannot read the PKCS#12 file (OSStatus \(status))")
        }
        let identity = raw as! SecIdentity  // CFTypeRef bridging: the import returns a SecIdentity here.
        var cert: SecCertificate?
        guard SecIdentityCopyCertificate(identity, &cert) == errSecSuccess, let cert else { throw .invalidArgument(field: "tls", message: "the PKCS#12 file has no certificate") }
        self.identity = identity
        fingerprint = Self.fingerprint(SecCertificateCopyData(cert) as Data)
    }

    public init(p12 url: URL, password: String) throws(SeeError) {
        guard let d = try? Data(contentsOf: url) else { throw .io("cannot read \(url.path)") }
        try self.init(p12: d, password: password)
    }

    public static func fingerprint(_ der: Data) -> String {
        SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    }
}

/// The team function-metadata server: a small HTTP/1.1 JSON server on Network.framework over a
/// `TeamStore`. Every request needs `Authorization: Bearer <token>`; the token names the user
/// recorded on what they push, and the user's role and the project's access list decide what
/// they may do. Connections are kept alive (idle timeout 30 s); request bodies may be chunked.
/// With a `TeamTLSIdentity` the server speaks HTTPS (TLS 1.2+).
///
/// Routes (docs/team-server.md):
/// - `GET  /v1/status`
/// - `POST /v1/functions/push` — `TeamPushRequest` → `TeamPushResponse`
/// - `POST /v1/functions/query` — `TeamQueryRequest` → `TeamQueryResponse`
/// - `GET  /v1/functions?exact_hash=HEX` — `[TeamFunctionRecord]`
/// - `GET  /v1/binaries/{sha256}/functions` — `[TeamFunctionRecord]`
/// - `GET  /v1/binaries/{sha256}/history?architecture=A&address=HEX` — `[TeamFunctionRecord]`
/// - `POST /v1/binaries/{sha256}/rollback` — `TeamRollbackRequest` → `TeamFunctionRecord`
/// - `GET|POST /v1/projects/{sha256}/links` — rebuilt binaries sharing the project
/// - `POST /v1/projects/{sha256}/events` — `TeamPublishRequest` → `TeamEventsResponse`
/// - `GET  /v1/projects/{sha256}/events?since=N&wait=S&kinds=K,…` — long-poll up to S seconds
///   (max 60); without `kinds` only the protocol-1 kinds are returned
public final class TeamServer: @unchecked Sendable {
    public let store: TeamStore
    public static let maxBody = 64 << 20
    private let queue = DispatchQueue(label: "see.team-server", attributes: .concurrent)
    private var listener: NWListener?
    private let log: @Sendable (String) -> Void
    /// Bumped on every published event so long-polls wake early.
    private let eventGeneration = Atomic<Int>(0)

    public init(store: TeamStore, log: @escaping @Sendable (String) -> Void = { _ in }) {
        self.store = store
        self.log = log
    }

    /// The port being listened on (after `start`).
    public private(set) var port: UInt16 = 0

    /// Start listening. `host` "127.0.0.1" (the default) accepts only local clients; "0.0.0.0"
    /// accepts any. Port 0 picks a free port (see `port`).
    public func start(host: String = "127.0.0.1", port: UInt16 = TeamWire.defaultPort, tls: TeamTLSIdentity? = nil) async throws(SeeError) {
        let params: NWParameters
        if let tls {
            let options = NWProtocolTLS.Options()
            guard let identity = sec_identity_create(tls.identity) else { throw .invalidArgument(field: "tls", message: "cannot use the TLS identity") }
            sec_protocol_options_set_local_identity(options.securityProtocolOptions, identity)
            sec_protocol_options_set_min_tls_protocol_version(options.securityProtocolOptions, .TLSv12)
            params = NWParameters(tls: options, tcp: NWProtocolTCP.Options())
        } else {
            params = NWParameters.tcp
        }
        params.allowLocalEndpointReuse = true
        guard let p = NWEndpoint.Port(rawValue: port) else { throw .invalidArgument(field: "port", message: "invalid port \(port)") }
        if host != "0.0.0.0" && host != "::" && !host.isEmpty {
            params.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(host), port: p)
        }
        let l: NWListener
        do { l = try (params.requiredLocalEndpoint != nil ? NWListener(using: params) : NWListener(using: params, on: p)) } catch {
            throw .io("cannot listen on \(host):\(port): \(error)")
        }
        listener = l
        l.newConnectionHandler = { [weak self] c in self?.accept(c) }
        let result: Result<UInt16, SeeError> = await withCheckedContinuation { cont in
            let once = Mutex(false)
            l.stateUpdateHandler = { state in
                let fire: (Result<UInt16, SeeError>) -> Void = { r in
                    if once.withLock({ let was = $0; $0 = true; return !was }) { cont.resume(returning: r) }
                }
                switch state {
                case .ready: fire(.success(l.port?.rawValue ?? port))
                case .failed(let e): fire(.failure(.io("cannot listen on \(host):\(port): \(e)")))
                case .cancelled: fire(.failure(.io("listener cancelled")))
                default: break
                }
            }
            l.start(queue: queue)
        }
        switch result {
        case .success(let p): self.port = p
        case .failure(let e): l.cancel(); listener = nil; throw e
        }
    }

    public func stop() {
        listener?.cancel()
        listener = nil
    }

    // MARK: Connections

    /// Seconds an idle keep-alive connection stays open.
    public static let idleTimeout: Double = 30
    /// Requests served on one connection before it is closed.
    public static let maxRequestsPerConnection = 1000

    private final class Buffer: @unchecked Sendable {
        var data = Data()
        var served = 0
        /// Bumped on every receive; the idle timer closes the connection only if it is unchanged.
        var activity = 0
    }

    private func accept(_ c: NWConnection) {
        c.start(queue: queue)
        let buf = Buffer()
        armIdleTimer(c, buf)
        receive(c, buf)
    }

    private func armIdleTimer(_ c: NWConnection, _ buf: Buffer) {
        let mark = buf.activity
        queue.asyncAfter(deadline: .now() + Self.idleTimeout) {
            if buf.activity == mark { c.cancel() }
        }
    }

    private func receive(_ c: NWConnection, _ buf: Buffer) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { [weak self] data, _, complete, error in
            guard let self else { c.cancel(); return }
            buf.activity += 1
            if let data { buf.data.append(data) }
            if buf.data.isEmpty && (complete || error != nil) { c.cancel(); return }
            self.process(c, buf, complete: complete || error != nil)
        }
    }

    /// Serve the request at the front of the buffer, then the next one (keep-alive).
    private func process(_ c: NWConnection, _ buf: Buffer, complete: Bool) {
        switch Self.parse(buf.data) {
        case .incomplete where !complete && buf.data.count <= Self.maxBody + 65_536:
            receive(c, buf)
        case .request(let method, let target, let headers, let body, let consumed, let keepAlive):
            buf.data = Data(buf.data.dropFirst(consumed))
            buf.served += 1
            let keep = keepAlive && !complete && buf.served < Self.maxRequestsPerConnection
            Task {
                let r = await self.handle(method: method, target: target, headers: headers, body: body)
                self.send(c, r, keepAlive: keep) {
                    guard keep else { return }
                    buf.activity += 1
                    self.armIdleTimer(c, buf)
                    if buf.data.isEmpty { self.receive(c, buf) } else { self.process(c, buf, complete: false) }
                }
            }
        default:
            send(c, Self.error(400, "malformed request"), keepAlive: false) {}
        }
    }

    private func send(_ c: NWConnection, _ r: TeamHTTPResponse, keepAlive: Bool, then: @escaping @Sendable () -> Void) {
        let reason = [200: "OK", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
                      413: "Payload Too Large", 500: "Internal Server Error"][r.status] ?? "Status"
        let conn = keepAlive ? "keep-alive\r\nKeep-Alive: timeout=\(Int(Self.idleTimeout))" : "close"
        let head = "HTTP/1.1 \(r.status) \(reason)\r\nContent-Type: application/json\r\nContent-Length: \(r.body.count)\r\nConnection: \(conn)\r\n\r\n"
        var out = Data(head.utf8)
        out.append(r.body)
        c.send(content: out, completion: .contentProcessed { error in
            if keepAlive && error == nil { then() } else { c.cancel() }
        })
    }

    enum Parsed {
        case incomplete, invalid
        /// `consumed` bytes from the start of the buffer make up this request; the rest belongs
        /// to the next one (pipelining / keep-alive).
        case request(method: String, target: String, headers: [String: String], body: Data, consumed: Int, keepAlive: Bool)
    }

    static func parse(_ d: Data) -> Parsed {
        guard let end = d.range(of: Data("\r\n\r\n".utf8)) else { return d.count > 65_536 ? .invalid : .incomplete }
        guard let head = String(data: d[d.startIndex..<end.lowerBound], encoding: .utf8) else { return .invalid }
        let lines = head.components(separatedBy: "\r\n")
        let first = lines[0].split(separator: " ")
        guard first.count == 3, first[2].hasPrefix("HTTP/1.") else { return .invalid }
        var headers: [String: String] = [:]
        for l in lines.dropFirst() {
            guard let i = l.firstIndex(of: ":") else { continue }
            headers[l[..<i].trimmingCharacters(in: .whitespaces).lowercased()] = l[l.index(after: i)...].trimmingCharacters(in: .whitespaces)
        }
        let connection = headers["connection"]?.lowercased() ?? ""
        let keepAlive = first[2] == "HTTP/1.0" ? connection.contains("keep-alive") : !connection.contains("close")
        let bodyStart = end.upperBound
        let req = { (body: Data, endIndex: Int) in
            Parsed.request(method: String(first[0]), target: String(first[1]), headers: headers, body: body,
                           consumed: endIndex - d.startIndex, keepAlive: keepAlive)
        }
        if let te = headers["transfer-encoding"]?.lowercased() {
            guard te == "chunked" else { return .invalid }
            return chunked(d, from: bodyStart).map { r in
                switch r {
                case .incomplete: .incomplete
                case .invalid: .invalid
                case .done(let body, let endIndex): req(body, endIndex)
                }
            } ?? .invalid
        }
        let length = Int(headers["content-length"] ?? "0") ?? -1
        guard length >= 0, length <= maxBody else { return .invalid }
        guard d.count - (bodyStart - d.startIndex) >= length else { return .incomplete }
        return req(Data(d[bodyStart..<bodyStart + length]), bodyStart + length)
    }

    enum Chunked { case incomplete, invalid, done(Data, Int) }

    /// Decode a chunked body starting at `start`: hex size lines (extensions ignored), data,
    /// CRLF, a zero chunk, optional trailers and the closing CRLF.
    static func chunked(_ d: Data, from start: Int) -> Chunked? {
        let crlf = Data("\r\n".utf8)
        var i = start
        var body = Data()
        while true {
            guard let lineEnd = d.range(of: crlf, in: i..<d.endIndex) else { return d.endIndex - i > 1024 ? .invalid : .incomplete }
            guard let line = String(data: d[i..<lineEnd.lowerBound], encoding: .ascii) else { return .invalid }
            let hex = line.split(separator: ";", maxSplits: 1).first.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
            guard let size = Int(hex, radix: 16), size >= 0 else { return .invalid }
            i = lineEnd.upperBound
            if size == 0 {
                // Trailers until an empty line.
                while true {
                    guard let e = d.range(of: crlf, in: i..<d.endIndex) else { return .incomplete }
                    let empty = e.lowerBound == i
                    i = e.upperBound
                    if empty { return .done(body, i) }
                }
            }
            guard body.count + size <= maxBody else { return .invalid }
            guard d.endIndex - i >= size + 2 else { return .incomplete }
            body.append(d[i..<i + size])
            i += size
            guard d[i..<i + 2] == crlf else { return .invalid }
            i += 2
        }
    }

    // MARK: Routing

    static func json(_ v: some Encodable) -> TeamHTTPResponse {
        TeamHTTPResponse(status: 200, body: (try? TeamWire.encoder.encode(v)) ?? Data("{}".utf8))
    }

    static func error(_ status: Int, _ message: String) -> TeamHTTPResponse {
        TeamHTTPResponse(status: status, body: (try? TeamWire.encoder.encode(TeamErrorBody(error: message))) ?? Data())
    }

    private func decode<T: Decodable>(_ t: T.Type, _ body: Data) -> T? { try? TeamWire.decoder.decode(t, from: body) }

    private static func isSHA(_ s: String) -> Bool { s.count == 64 && s.allSatisfy(\.isHexDigit) }

    /// Route one request. Public so tests and embedders can drive the server without sockets.
    public func handle(method: String, target: String, headers: [String: String], body: Data) async -> TeamHTTPResponse {
        let comps = URLComponents(string: target)
        let path = (comps?.path ?? target).split(separator: "/").map(String.init)
        var query: [String: String] = [:]
        for i in comps?.queryItems ?? [] { query[i.name] = i.value ?? "" }
        let auth = headers["authorization"] ?? ""
        guard auth.hasPrefix("Bearer "), let user = store.user(token: String(auth.dropFirst(7)).trimmingCharacters(in: .whitespaces)) else {
            log("\(method) \(comps?.path ?? target) 401")
            return Self.error(401, "missing or unknown token")
        }
        guard let access = store.access(for: user) else { return Self.error(401, "unknown user") }
        let r = await route(method, path, query, body, access)
        log("\(user) \(method) \(comps?.path ?? target) \(r.status)")
        return r
    }

    static func forbidden(_ what: String) -> TeamHTTPResponse { error(403, "not allowed to \(what)") }

    private func route(_ method: String, _ path: [String], _ query: [String: String], _ body: Data, _ access: TeamStore.Access) async -> TeamHTTPResponse {
        guard path.first == "v1" else { return Self.error(404, "unknown route") }
        let user = access.user
        let p = Array(path.dropFirst())
        switch (method, p.count) {
        case ("GET", 1) where p[0] == "status":
            return Self.json(store.status(user: user))
        case ("POST", 2) where p == ["functions", "push"]:
            guard let req = decode(TeamPushRequest.self, body) else { return Self.error(400, "body is not a push request") }
            guard access.role >= .writer else { return Self.forbidden("push (role \(access.role.rawValue))") }
            let allowed = req.functions.filter { access.canWrite($0.binarySha256) }
            var r = store.push(allowed, user: user)
            r.rejected += req.functions.filter { !access.canWrite($0.binarySha256) }.map { "\($0.id): no write access to this project" }
            r.replaced = r.replaced.filter { access.canRead($0.previous.binarySha256) }
            return Self.json(r)
        case ("POST", 2) where p == ["functions", "query"]:
            guard let req = decode(TeamQueryRequest.self, body) else { return Self.error(400, "body is not a query request") }
            return Self.json(store.query(req, access: access))
        case ("GET", 1) where p[0] == "functions":
            guard let h = query["exact_hash"].flatMap(TeamWire.parseHex) else { return Self.error(400, "exact_hash is required") }
            return Self.json(store.records(exactHash: h).filter { access.canRead($0.binarySha256) })
        case ("GET", 3) where p[0] == "binaries" && p[2] == "functions":
            guard Self.isSHA(p[1]) else { return Self.error(400, "not a SHA-256") }
            guard access.canRead(p[1]) else { return Self.forbidden("read this project") }
            return Self.json(store.records(binarySha256: p[1]))
        case ("GET", 3) where p[0] == "binaries" && p[2] == "history":
            guard Self.isSHA(p[1]), let arch = query["architecture"], let a = query["address"].flatMap(TeamWire.parseHex) else {
                return Self.error(400, "need a SHA-256, architecture and address")
            }
            guard access.canRead(p[1]) else { return Self.forbidden("read this project") }
            return Self.json(store.history(binarySha256: p[1], architecture: arch, address: a))
        case ("POST", 3) where p[0] == "binaries" && p[2] == "rollback":
            guard Self.isSHA(p[1]), let req = decode(TeamRollbackRequest.self, body) else { return Self.error(400, "body is not a rollback request") }
            guard access.canWrite(p[1]) else { return Self.forbidden("write this project") }
            do throws(SeeError) {
                return Self.json(try store.rollback(binarySha256: p[1], architecture: req.architecture, address: req.address, version: req.version ?? -1, user: user))
            } catch { return Self.error(error.code == "not_found" ? 404 : 400, error.message) }
        case ("GET", 3) where p[0] == "projects" && p[2] == "links":
            guard Self.isSHA(p[1]) else { return Self.error(400, "not a SHA-256") }
            guard access.canRead(p[1]) else { return Self.forbidden("read this project") }
            return Self.json(TeamLinksResponse(links: store.links(binarySha256: p[1]).filter { access.canRead($0) }))
        case ("POST", 3) where p[0] == "projects" && p[2] == "links":
            guard Self.isSHA(p[1]), let req = decode(TeamLinkRequest.self, body) else { return Self.error(400, "body is not a link request") }
            guard access.canWrite(p[1]), access.canRead(req.other) else { return Self.forbidden("link these projects") }
            do throws(SeeError) { try store.link(binarySha256: p[1], to: req.other, user: user) } catch { return Self.error(400, error.message) }
            return Self.json(TeamLinksResponse(links: store.links(binarySha256: p[1]).filter { access.canRead($0) }))
        case ("POST", 3) where p[0] == "projects" && p[2] == "events":
            guard Self.isSHA(p[1]) else { return Self.error(400, "not a SHA-256") }
            guard let req = decode(TeamPublishRequest.self, body) else { return Self.error(400, "body is not a publish request") }
            guard access.canWrite(p[1]) else { return Self.forbidden("write this project") }
            let events = store.publish(binarySha256: p[1], req, user: user)
            eventGeneration.add(1, ordering: .sequentiallyConsistent)
            return Self.json(TeamEventsResponse(events: events, latest: events.last?.seq ?? 0))
        case ("GET", 3) where p[0] == "projects" && p[2] == "events":
            guard Self.isSHA(p[1]) else { return Self.error(400, "not a SHA-256") }
            guard access.canRead(p[1]) else { return Self.forbidden("read this project") }
            let since = Int64(query["since"] ?? "0") ?? 0
            let wait = min(60, max(0, Double(query["wait"] ?? "0") ?? 0))
            // Old clients fail on kinds they do not know, so they only get the original ones.
            let kinds = query["kinds"].map { Set($0.split(separator: ",").compactMap { TeamEventKind(rawValue: String($0)) }) } ?? TeamEventKind.original
            let deadline = Date().addingTimeInterval(wait)
            var r = store.events(binarySha256: p[1], since: since, kinds: kinds)
            while r.events.isEmpty && r.latest <= since && Date() < deadline {
                let gen = eventGeneration.load(ordering: .sequentiallyConsistent)
                while gen == eventGeneration.load(ordering: .sequentiallyConsistent) && Date() < deadline {
                    try? await Task.sleep(for: .milliseconds(100))
                }
                r = store.events(binarySha256: p[1], since: since, kinds: kinds)
            }
            return Self.json(r)
        default:
            return Self.error(path.isEmpty ? 404 : 405, "unknown route \(method) /\(path.joined(separator: "/"))")
        }
    }
}
