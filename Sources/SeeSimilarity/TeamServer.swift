public import SeeCore
public import Foundation
import Network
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

/// The team function-metadata server: a small HTTP/1.1 JSON server on Network.framework over a
/// `TeamStore`. Every request needs `Authorization: Bearer <token>`; the token names the user
/// recorded on what they push. One request per connection (`Connection: close`).
///
/// Routes (docs/team-server.md):
/// - `GET  /v1/status`
/// - `POST /v1/functions/push` — `TeamPushRequest` → `TeamPushResponse`
/// - `POST /v1/functions/query` — `TeamQueryRequest` → `TeamQueryResponse`
/// - `GET  /v1/functions?exact_hash=HEX` — `[TeamFunctionRecord]`
/// - `GET  /v1/binaries/{sha256}/functions` — `[TeamFunctionRecord]`
/// - `GET  /v1/binaries/{sha256}/history?architecture=A&address=HEX` — `[TeamFunctionRecord]`
/// - `POST /v1/projects/{sha256}/events` — `TeamPublishRequest` → `TeamEventsResponse`
/// - `GET  /v1/projects/{sha256}/events?since=N&wait=S` — long-poll up to S seconds (max 60)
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
    public func start(host: String = "127.0.0.1", port: UInt16 = TeamWire.defaultPort) async throws(SeeError) {
        let params = NWParameters.tcp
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

    private final class Buffer: @unchecked Sendable { var data = Data() }

    private func accept(_ c: NWConnection) {
        c.start(queue: queue)
        receive(c, Buffer())
    }

    private func receive(_ c: NWConnection, _ buf: Buffer) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { [weak self] data, _, complete, error in
            guard let self else { c.cancel(); return }
            if let data { buf.data.append(data) }
            switch Self.parse(buf.data) {
            case .incomplete where !complete && error == nil && buf.data.count <= Self.maxBody + 65_536:
                self.receive(c, buf)
            case .request(let method, let target, let headers, let body):
                Task {
                    let r = await self.handle(method: method, target: target, headers: headers, body: body)
                    self.send(c, r)
                }
            default:
                self.send(c, Self.error(400, "malformed request"))
            }
        }
    }

    private func send(_ c: NWConnection, _ r: TeamHTTPResponse) {
        let reason = [200: "OK", 400: "Bad Request", 401: "Unauthorized", 404: "Not Found", 405: "Method Not Allowed",
                      413: "Payload Too Large", 500: "Internal Server Error"][r.status] ?? "Status"
        let head = "HTTP/1.1 \(r.status) \(reason)\r\nContent-Type: application/json\r\nContent-Length: \(r.body.count)\r\nConnection: close\r\n\r\n"
        var out = Data(head.utf8)
        out.append(r.body)
        c.send(content: out, completion: .contentProcessed { _ in c.cancel() })
    }

    enum Parsed {
        case incomplete, invalid
        case request(method: String, target: String, headers: [String: String], body: Data)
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
        if headers["transfer-encoding"] != nil { return .invalid }
        let length = Int(headers["content-length"] ?? "0") ?? -1
        guard length >= 0, length <= maxBody else { return .invalid }
        let bodyStart = end.upperBound
        guard d.count - (bodyStart - d.startIndex) >= length else { return .incomplete }
        return .request(method: String(first[0]), target: String(first[1]), headers: headers, body: Data(d[bodyStart..<bodyStart + length]))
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
        let r = await route(method, path, query, body, user)
        log("\(user) \(method) \(comps?.path ?? target) \(r.status)")
        return r
    }

    private func route(_ method: String, _ path: [String], _ query: [String: String], _ body: Data, _ user: String) async -> TeamHTTPResponse {
        guard path.first == "v1" else { return Self.error(404, "unknown route") }
        let p = Array(path.dropFirst())
        switch (method, p.count) {
        case ("GET", 1) where p[0] == "status":
            return Self.json(store.status(user: user))
        case ("POST", 2) where p == ["functions", "push"]:
            guard let req = decode(TeamPushRequest.self, body) else { return Self.error(400, "body is not a push request") }
            return Self.json(store.push(req.functions, user: user))
        case ("POST", 2) where p == ["functions", "query"]:
            guard let req = decode(TeamQueryRequest.self, body) else { return Self.error(400, "body is not a query request") }
            return Self.json(store.query(req))
        case ("GET", 1) where p[0] == "functions":
            guard let h = query["exact_hash"].flatMap(TeamWire.parseHex) else { return Self.error(400, "exact_hash is required") }
            return Self.json(store.records(exactHash: h))
        case ("GET", 3) where p[0] == "binaries" && p[2] == "functions":
            guard Self.isSHA(p[1]) else { return Self.error(400, "not a SHA-256") }
            return Self.json(store.records(binarySha256: p[1]))
        case ("GET", 3) where p[0] == "binaries" && p[2] == "history":
            guard Self.isSHA(p[1]), let arch = query["architecture"], let a = query["address"].flatMap(TeamWire.parseHex) else {
                return Self.error(400, "need a SHA-256, architecture and address")
            }
            return Self.json(store.history(binarySha256: p[1], architecture: arch, address: a))
        case ("POST", 3) where p[0] == "projects" && p[2] == "events":
            guard Self.isSHA(p[1]) else { return Self.error(400, "not a SHA-256") }
            guard let req = decode(TeamPublishRequest.self, body) else { return Self.error(400, "body is not a publish request") }
            let events = store.publish(binarySha256: p[1], req, user: user)
            eventGeneration.add(1, ordering: .sequentiallyConsistent)
            return Self.json(TeamEventsResponse(events: events, latest: events.last?.seq ?? 0))
        case ("GET", 3) where p[0] == "projects" && p[2] == "events":
            guard Self.isSHA(p[1]) else { return Self.error(400, "not a SHA-256") }
            let since = Int64(query["since"] ?? "0") ?? 0
            let wait = min(60, max(0, Double(query["wait"] ?? "0") ?? 0))
            let deadline = Date().addingTimeInterval(wait)
            var r = store.events(binarySha256: p[1], since: since)
            while r.events.isEmpty && Date() < deadline {
                let gen = eventGeneration.load(ordering: .sequentiallyConsistent)
                while gen == eventGeneration.load(ordering: .sequentiallyConsistent) && Date() < deadline {
                    try? await Task.sleep(for: .milliseconds(100))
                }
                r = store.events(binarySha256: p[1], since: since)
            }
            return Self.json(r)
        default:
            return Self.error(path.isEmpty ? 404 : 405, "unknown route \(method) /\(path.joined(separator: "/"))")
        }
    }
}
