public import Foundation

/// A source map (revision 3), including index maps with `sections`.
public struct JSSourceMap: Sendable {
    public struct Mapping: Sendable, Hashable {
        /// 0-based generated line and column.
        public var generatedLine: Int
        public var generatedColumn: Int
        public var source: Int?
        /// 0-based original line and column.
        public var originalLine: Int
        public var originalColumn: Int
        public var name: Int?
    }

    public var file: String?
    public var sourceRoot: String?
    public var sources: [String]
    public var sourcesContent: [String?]
    public var names: [String]
    /// Sorted by generated position.
    public var mappings: [Mapping]
    /// Where the map came from ("inline", or the map file path).
    public var origin: String = ""

    public init(file: String? = nil, sourceRoot: String? = nil, sources: [String], sourcesContent: [String?], names: [String], mappings: [Mapping]) {
        self.file = file
        self.sourceRoot = sourceRoot
        self.sources = sources
        self.sourcesContent = sourcesContent
        self.names = names
        self.mappings = mappings
    }

    // MARK: Parsing

    public static func parse(_ data: Data) throws -> JSSourceMap {
        // Some servers prefix maps with ")]}'" to defeat JSON hijacking.
        var d = data
        if let s = String(data: d.prefix(5), encoding: .utf8), s.hasPrefix(")]}") {
            if let nl = d.firstIndex(of: 0x0A) { d = d.suffix(from: d.index(after: nl)) }
        }
        guard let obj = try JSONSerialization.jsonObject(with: d) as? [String: Any] else { throw JSError.io("source map is not a JSON object") }
        return try parse(obj)
    }

    static func parse(_ obj: [String: Any]) throws -> JSSourceMap {
        if let sections = obj["sections"] as? [[String: Any]] {
            var out = JSSourceMap(file: obj["file"] as? String, sources: [], sourcesContent: [], names: [], mappings: [])
            for sec in sections {
                guard let off = sec["offset"] as? [String: Any], let map = sec["map"] as? [String: Any] else { continue }
                let line = off["line"] as? Int ?? 0, col = off["column"] as? Int ?? 0
                let sub = try parse(map)
                let srcBase = out.sources.count, nameBase = out.names.count
                out.sources += sub.resolvedSources
                out.sourcesContent += sub.sourcesContent
                out.names += sub.names
                for var m in sub.mappings {
                    if m.generatedLine == 0 { m.generatedColumn += col }
                    m.generatedLine += line
                    m.source = m.source.map { $0 + srcBase }
                    m.name = m.name.map { $0 + nameBase }
                    out.mappings.append(m)
                }
            }
            out.mappings.sort { ($0.generatedLine, $0.generatedColumn) < ($1.generatedLine, $1.generatedColumn) }
            return out
        }
        guard let mappings = obj["mappings"] as? String else { throw JSError.io("source map has no mappings") }
        let sources = (obj["sources"] as? [Any])?.map { $0 as? String ?? "" } ?? []
        var content = (obj["sourcesContent"] as? [Any])?.map { $0 as? String } ?? []
        if content.count < sources.count { content += Array(repeating: nil, count: sources.count - content.count) }
        let names = (obj["names"] as? [Any])?.map { $0 as? String ?? "" } ?? []
        return JSSourceMap(file: obj["file"] as? String, sourceRoot: obj["sourceRoot"] as? String, sources: sources,
                           sourcesContent: content, names: names, mappings: decodeMappings(mappings))
    }

    /// Sources with `sourceRoot` applied.
    public var resolvedSources: [String] {
        guard let root = sourceRoot, !root.isEmpty else { return sources }
        return sources.map { $0.hasPrefix("/") || $0.contains("://") ? $0 : (root.hasSuffix("/") ? root : root + "/") + $0 }
    }

    static let base64: [Int8] = {
        var t = [Int8](repeating: -1, count: 128)
        for (i, c) in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8.enumerated() { t[Int(c)] = Int8(i) }
        return t
    }()

    /// Decode the VLQ `mappings` string.
    public static func decodeMappings(_ s: String) -> [Mapping] {
        var out: [Mapping] = []
        var line = 0, col = 0, src = 0, oLine = 0, oCol = 0, name = 0
        var fields: [Int] = []
        fields.reserveCapacity(5)
        var value = 0, shift = 0
        func flush() {
            guard !fields.isEmpty else { return }
            col += fields[0]
            var m = Mapping(generatedLine: line, generatedColumn: col, source: nil, originalLine: 0, originalColumn: 0, name: nil)
            if fields.count >= 4 {
                src += fields[1]; oLine += fields[2]; oCol += fields[3]
                m.source = src; m.originalLine = oLine; m.originalColumn = oCol
                if fields.count >= 5 { name += fields[4]; m.name = name }
            }
            out.append(m)
            fields.removeAll(keepingCapacity: true)
        }
        for c in s.utf8 {
            switch c {
            case 0x3B: // ;
                flush(); line += 1; col = 0
            case 0x2C: // ,
                flush()
            default:
                guard c < 128 else { continue }
                let digit = Int(base64[Int(c)])
                guard digit >= 0 else { continue }
                value += (digit & 31) << shift
                if digit & 32 != 0 { shift += 5 } else {
                    let v = value & 1 == 1 ? -(value >> 1) : value >> 1
                    fields.append(v)
                    value = 0; shift = 0
                }
            }
        }
        flush()
        return out
    }

    // MARK: Lookup

    public struct OriginalPosition: Sendable, Hashable, Codable {
        public var source: String
        /// 1-based line, 0-based column.
        public var line: Int
        public var column: Int
        public var name: String?
    }

    /// The original position for a generated position (1-based line, 0-based column): the closest
    /// mapping at or before it on the same line.
    public func originalPosition(line: Int, column: Int) -> OriginalPosition? {
        let gl = line - 1
        var lo = 0, hi = mappings.count
        while lo < hi {
            let mid = (lo + hi) / 2
            let m = mappings[mid]
            if (m.generatedLine, m.generatedColumn) <= (gl, column) { lo = mid + 1 } else { hi = mid }
        }
        guard lo > 0 else { return nil }
        let m = mappings[lo - 1]
        guard m.generatedLine == gl, let s = m.source, s < sources.count else { return nil }
        return OriginalPosition(source: resolvedSources[s], line: m.originalLine + 1, column: m.originalColumn,
                                name: m.name.flatMap { $0 < names.count ? names[$0] : nil })
    }

    /// Original names attached to generated positions, keyed by generated (1-based line, column).
    public var namedMappings: [JSPosition: String] {
        var out: [JSPosition: String] = [:]
        for m in mappings { if let n = m.name, n < names.count { out[JSPosition(line: m.generatedLine + 1, column: m.generatedColumn)] = names[n] } }
        return out
    }

    // MARK: Discovery

    /// The `//# sourceMappingURL=` (or legacy `//@`) value from a script's trailing comments.
    public static func mappingURL(in comments: [JSComment]) -> String? {
        for c in comments.reversed() {
            let t = c.text.trimmingCharacters(in: .whitespaces)
            for prefix in ["# sourceMappingURL=", "@ sourceMappingURL="] where t.hasPrefix(prefix) {
                return String(t.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        return nil
    }

    /// Find and load the map for a script: inline `data:` URL, or a file beside it through the provider.
    public static func load(for scriptPath: String, comments: [JSComment], provider: any JSFileProvider) -> (map: JSSourceMap?, url: String?, error: String?) {
        var url = mappingURL(in: comments)
        if url == nil, provider.data(at: scriptPath + ".map") != nil { url = (scriptPath as NSString).lastPathComponent + ".map" }
        guard let u = url else { return (nil, nil, nil) }
        do {
            if u.hasPrefix("data:") {
                guard let comma = u.firstIndex(of: ",") else { return (nil, u, "malformed data URL") }
                let header = u[..<comma], payload = String(u[u.index(after: comma)...])
                let data = header.hasSuffix(";base64") ? Data(base64Encoded: payload, options: .ignoreUnknownCharacters)
                    : payload.removingPercentEncoding.map { Data($0.utf8) }
                guard let d = data else { return (nil, "inline", "undecodable inline source map") }
                var m = try parse(d)
                m.origin = "inline"
                return (m, "inline", nil)
            }
            if u.contains("://") { return (nil, u, "remote source map not fetched") }
            let path = JSFiles.join(JSFiles.directory(of: scriptPath), u.components(separatedBy: "?")[0])
            guard let d = provider.data(at: path) else { return (nil, path, "source map file not found") }
            var m = try parse(d)
            m.origin = path
            return (m, path, nil)
        } catch {
            return (nil, u.hasPrefix("data:") ? "inline" : u, "invalid source map: \(error)")
        }
    }
}
