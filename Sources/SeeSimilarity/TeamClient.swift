public import SeeCore
public import Foundation

/// Where a client finds its team server. Network use is opt-in: with no configuration file and
/// no `SEE_TEAM_SERVER` variable, `load()` returns nil and nothing is ever sent.
///
/// Stored as JSON (mode 0600) at `~/Library/Application Support/See/team-server.json`, or at
/// `$SEE_TEAM_CONFIG`. `SEE_TEAM_SERVER` + `SEE_TEAM_TOKEN` override the file.
public struct TeamServerConfiguration: Codable, Sendable, Hashable {
    public var url: String
    public var token: String
    /// Allow plain http:// to a host other than this machine (the token travels in clear).
    public var allowInsecure: Bool
    /// Sync renames, comments and types of open binaries with others on the same file.
    public var projectSharing: Bool
    /// Seconds between project-sharing polls (each poll is a long-poll of up to this long).
    public var pollInterval: Double

    public init(url: String, token: String, allowInsecure: Bool = false, projectSharing: Bool = false, pollInterval: Double = 10) {
        self.url = url
        self.token = token
        self.allowInsecure = allowInsecure
        self.projectSharing = projectSharing
        self.pollInterval = pollInterval
    }

    enum CodingKeys: String, CodingKey { case url, token, allowInsecure = "allow_insecure", projectSharing = "project_sharing", pollInterval = "poll_interval" }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        url = try c.decode(String.self, forKey: .url)
        token = try c.decode(String.self, forKey: .token)
        allowInsecure = try c.decodeIfPresent(Bool.self, forKey: .allowInsecure) ?? false
        projectSharing = try c.decodeIfPresent(Bool.self, forKey: .projectSharing) ?? false
        pollInterval = try c.decodeIfPresent(Double.self, forKey: .pollInterval) ?? 10
    }

    public static var fileURL: URL {
        if let p = ProcessInfo.processInfo.environment["SEE_TEAM_CONFIG"], !p.isEmpty {
            return URL(fileURLWithPath: (p as NSString).expandingTildeInPath)
        }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appending(path: "Library/Application Support")
        return base.appending(path: "See/team-server.json")
    }

    /// The configured server, or nil when none is configured (network disabled).
    public static func load() -> TeamServerConfiguration? {
        let env = ProcessInfo.processInfo.environment
        if let u = env["SEE_TEAM_SERVER"], !u.isEmpty {
            return TeamServerConfiguration(url: u, token: env["SEE_TEAM_TOKEN"] ?? "",
                                           allowInsecure: env["SEE_TEAM_ALLOW_INSECURE"] == "1")
        }
        guard let d = try? Data(contentsOf: fileURL), let c = try? JSONDecoder().decode(Self.self, from: d), !c.url.isEmpty else { return nil }
        return c
    }

    /// Write the configuration file (owner read/write only).
    public func save() throws(SeeError) {
        let url = Self.fileURL
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        do {
            let d = try e.encode(self)
            FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
            try d.write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            throw .io("cannot write \(url.path): \(error.localizedDescription)")
        }
    }

    /// Delete the configuration file (turns network use off).
    public static func remove() { try? FileManager.default.removeItem(at: fileURL) }

    /// The server's base URL, after checking it is safe to send the token there.
    public func validatedURL() throws(SeeError) -> URL {
        guard let u = URL(string: url.trimmingCharacters(in: .whitespaces)), let scheme = u.scheme?.lowercased(),
              scheme == "http" || scheme == "https", let host = u.host, !host.isEmpty else {
            throw .invalidArgument(field: "url", message: "team server URL must be http(s)://host[:port]")
        }
        if scheme == "http" && !allowInsecure && !Self.isLoopback(host) {
            throw .invalidArgument(field: "url", message: "refusing to send the token over plain http to \(host); use https or allow insecure connections")
        }
        guard !token.isEmpty else { throw .invalidArgument(field: "token", message: "no team server token configured") }
        return u
    }

    static func isLoopback(_ host: String) -> Bool {
        ["localhost", "127.0.0.1", "::1", "[::1]"].contains(host.lowercased()) || host.hasPrefix("127.")
    }
}

/// HTTP client of a team server. Every call is explicit; nothing runs in the background.
public struct TeamClient: Sendable {
    public let configuration: TeamServerConfiguration
    let base: URL
    let session: URLSession

    public init(_ configuration: TeamServerConfiguration) throws(SeeError) {
        self.configuration = configuration
        base = try configuration.validatedURL()
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = 120
        c.httpCookieStorage = nil
        c.urlCache = nil
        session = URLSession(configuration: c)
    }

    /// A client for the configured server; throws when none is configured.
    public static func configured() throws(SeeError) -> TeamClient {
        guard let c = TeamServerConfiguration.load() else {
            throw .unsupported("no team server is configured; set one with `see server login`, the app's Settings, or SEE_TEAM_SERVER")
        }
        return try TeamClient(c)
    }

    private func request<T: Decodable>(_ method: String, _ path: String, query: [URLQueryItem] = [], body: (some Encodable)? = Optional<Int>.none,
                                       as: T.Type, timeout: TimeInterval = 120) async throws(SeeError) -> T {
        var comps = URLComponents(url: base.appending(path: path), resolvingAgainstBaseURL: false)
        if !query.isEmpty { comps?.queryItems = query }
        guard let url = comps?.url else { throw .invalidArgument(field: "url", message: "bad team server URL") }
        var req = URLRequest(url: url, timeoutInterval: timeout)
        req.httpMethod = method
        req.setValue("Bearer \(configuration.token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            do { req.httpBody = try TeamWire.encoder.encode(body) } catch { throw .engine("cannot encode request: \(error)") }
        }
        let data: Data, response: URLResponse
        do { (data, response) = try await session.data(for: req) } catch {
            throw .io("team server \(base.absoluteString) unreachable: \(error.localizedDescription)")
        }
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else {
            let msg = (try? TeamWire.decoder.decode(TeamErrorBody.self, from: data))?.error ?? "HTTP \(status)"
            if status == 401 { throw .invalidArgument(field: "token", message: "team server rejected the token: \(msg)") }
            throw .io("team server: \(msg)")
        }
        do { return try TeamWire.decoder.decode(T.self, from: data) } catch {
            throw .malformed("unexpected team server response: \(error)")
        }
    }

    public func status() async throws(SeeError) -> TeamStatus {
        try await request("GET", "v1/status", as: TeamStatus.self)
    }

    public func push(_ records: [TeamFunctionRecord]) async throws(SeeError) -> TeamPushResponse {
        var total = TeamPushResponse(created: 0, updated: 0, unchanged: 0, rejected: [], replaced: [])
        var i = 0
        repeat {
            let part = Array(records[i..<min(records.count, i + 2000)])
            i += part.count
            let r = try await request("POST", "v1/functions/push", body: TeamPushRequest(functions: part), as: TeamPushResponse.self)
            total.created += r.created; total.updated += r.updated; total.unchanged += r.unchanged
            total.rejected += r.rejected; total.replaced += r.replaced
        } while i < records.count
        return total
    }

    public func query(_ request: TeamQueryRequest) async throws(SeeError) -> TeamQueryResponse {
        var all: [TeamQueryResult] = []
        var i = 0
        repeat {
            var part = request
            part.functions = Array(request.functions[i..<min(request.functions.count, i + 1000)])
            i += part.functions.count
            all += try await self.request("POST", "v1/functions/query", body: part, as: TeamQueryResponse.self).results
        } while i < request.functions.count
        return TeamQueryResponse(results: all)
    }

    public func records(exactHash: UInt64) async throws(SeeError) -> [TeamFunctionRecord] {
        try await request("GET", "v1/functions", query: [URLQueryItem(name: "exact_hash", value: TeamWire.hex(exactHash))], as: [TeamFunctionRecord].self)
    }

    public func records(binarySha256: String) async throws(SeeError) -> [TeamFunctionRecord] {
        try await request("GET", "v1/binaries/\(binarySha256)/functions", as: [TeamFunctionRecord].self)
    }

    public func history(binarySha256: String, architecture: String, address: UInt64) async throws(SeeError) -> [TeamFunctionRecord] {
        try await request("GET", "v1/binaries/\(binarySha256)/history",
                          query: [URLQueryItem(name: "architecture", value: architecture), URLQueryItem(name: "address", value: TeamWire.hex(address))],
                          as: [TeamFunctionRecord].self)
    }

    public func publish(binarySha256: String, client: String, events: [TeamEventInput]) async throws(SeeError) -> [TeamEvent] {
        guard !events.isEmpty else { return [] }
        return try await request("POST", "v1/projects/\(binarySha256)/events", body: TeamPublishRequest(client: client, events: events),
                                 as: TeamEventsResponse.self).events
    }

    /// Events after `since`; with `wait` > 0 the server holds the request until one arrives.
    public func events(binarySha256: String, since: Int64, wait: Double = 0) async throws(SeeError) -> TeamEventsResponse {
        try await request("GET", "v1/projects/\(binarySha256)/events",
                          query: [URLQueryItem(name: "since", value: String(since)), URLQueryItem(name: "wait", value: String(Int(wait)))],
                          as: TeamEventsResponse.self, timeout: wait + 30)
    }
}
