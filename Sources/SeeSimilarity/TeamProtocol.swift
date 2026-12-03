public import Foundation

/// Wire format of the team function-metadata server (`see server`, docs/team-server.md).
/// JSON over HTTP, snake_case keys. 64-bit hashes travel as 16-digit hex strings because JSON
/// numbers lose precision past 2^53.
public enum TeamWire {
    /// Protocol version, reported by `GET /v1/status`. Bumped on incompatible changes.
    public static let protocolVersion = 1
    /// Default TCP port of `see server serve`.
    public static let defaultPort: UInt16 = 7878

    public static var encoder: JSONEncoder {
        let e = JSONEncoder()
        e.keyEncodingStrategy = .convertToSnakeCase
        e.outputFormatting = [.sortedKeys]
        return e
    }

    public static var decoder: JSONDecoder {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return d
    }

    public static func hex(_ v: UInt64) -> String {
        let s = String(v, radix: 16)
        return String(repeating: "0", count: max(0, 16 - s.count)) + s
    }

    public static func parseHex(_ s: String) -> UInt64? {
        UInt64(s.hasPrefix("0x") ? String(s.dropFirst(2)) : s, radix: 16)
    }

    static func now() -> String { ISO8601DateFormatter().string(from: Date()) }
}

/// A sparse feature vector as JSON (`ids` ascending, one weight each).
public struct TeamVector: Codable, Sendable, Hashable {
    public var ids: [UInt32]
    public var weights: [Float]

    public init(_ v: SparseVector) {
        ids = v.ids
        weights = v.weights
    }

    public var sparse: SparseVector {
        // Never trust a peer's ordering or lengths: the cosine walk assumes both.
        let n = min(ids.count, weights.count)
        let pairs = (0..<n).map { (ids[$0], weights[$0]) }.sorted { $0.0 < $1.0 }
        return SparseVector(ids: pairs.map(\.0), weights: pairs.map(\.1))
    }
}

/// One function's shareable metadata plus what identifies and matches it.
public struct TeamFunctionRecord: Codable, Sendable, Hashable, Identifiable {
    public var id: String { "\(binarySha256):\(architecture):\(TeamWire.hex(address))" }
    /// SHA-256 of the file the function came from.
    public var binarySha256: String
    public var binaryName: String?
    /// `CPUArchitecture` raw value.
    public var architecture: String
    public var address: UInt64
    /// `FunctionFeatures.exactHash`, hex.
    public var exactHash: String
    public var instructions: Int
    public var blocks: Int
    public var featureVersion: Int
    public var vector: TeamVector
    public var name: String
    public var prototype: String?
    public var comment: String?
    /// C definitions of the user types the prototype refers to.
    public var types: String?
    /// Set by the server: who pushed this version and when (ISO 8601).
    public var user: String?
    public var updated: String?

    public init(binarySha256: String, binaryName: String?, architecture: String, features f: FunctionFeatures,
                name: String? = nil, prototype: String? = nil, comment: String? = nil, types: String? = nil) {
        self.binarySha256 = binarySha256
        self.binaryName = binaryName
        self.architecture = architecture
        address = f.address
        exactHash = TeamWire.hex(f.exactHash)
        instructions = f.instructions
        blocks = f.blocks
        featureVersion = SeeSimilarityModule.featureVersion
        vector = TeamVector(f.vector)
        self.name = name ?? f.name
        self.prototype = prototype
        self.comment = comment
        self.types = types
    }

    public var exactHashValue: UInt64 { TeamWire.parseHex(exactHash) ?? 0 }

    /// Whether the user-visible metadata (name, prototype, comment, types) is the same.
    public func sameMetadata(_ o: TeamFunctionRecord) -> Bool {
        name == o.name && prototype == o.prototype && comment == o.comment && types == o.types
    }
}

public struct TeamPushRequest: Codable, Sendable {
    public var functions: [TeamFunctionRecord]
    public init(functions: [TeamFunctionRecord]) { self.functions = functions }
}

/// A pushed function overwrote someone else's different metadata (last writer wins).
public struct TeamReplacement: Codable, Sendable, Hashable, Identifiable {
    public var id: String { previous.id }
    public var previous: TeamFunctionRecord
    public var name: String
}

public struct TeamPushResponse: Codable, Sendable {
    public var created: Int
    public var updated: Int
    public var unchanged: Int
    public var rejected: [String]
    public var replaced: [TeamReplacement]
}

public struct TeamQueryFunction: Codable, Sendable, Hashable {
    /// Caller's key, echoed in the result (usually the function's hex address).
    public var key: String
    public var binarySha256: String?
    public var address: UInt64?
    public var architecture: String
    public var exactHash: String
    public var instructions: Int
    public var featureVersion: Int
    public var vector: TeamVector

    public init(key: String, binarySha256: String?, architecture: String, features f: FunctionFeatures) {
        self.key = key
        self.binarySha256 = binarySha256
        address = f.address
        self.architecture = architecture
        exactHash = TeamWire.hex(f.exactHash)
        instructions = f.instructions
        featureVersion = SeeSimilarityModule.featureVersion
        vector = TeamVector(f.vector)
    }
}

public struct TeamQueryRequest: Codable, Sendable {
    public var functions: [TeamQueryFunction]
    public var topK: Int
    public var minSimilarity: Double
    public var crossArchitecture: Bool

    public init(functions: [TeamQueryFunction], topK: Int = 5, minSimilarity: Double = 0.5, crossArchitecture: Bool = false) {
        self.functions = functions
        self.topK = topK
        self.minSimilarity = minSimilarity
        self.crossArchitecture = crossArchitecture
    }
}

public struct TeamMatch: Codable, Sendable, Hashable, Identifiable {
    public var id: String { record.id }
    public var record: TeamFunctionRecord
    public var similarity: Double
    public var confidence: Double
    /// Same register-abstracted p-code, or the very same function of the same file.
    public var exact: Bool
    /// The record is this function of this file (same SHA-256 and address).
    public var sameFunction: Bool
    /// The record came from another extractor version: only the feature categories both versions
    /// hash the same way were compared, and the confidence is lowered.
    public var partial: Bool?
}

public struct TeamQueryResult: Codable, Sendable, Hashable {
    public var key: String
    public var matches: [TeamMatch]
}

public struct TeamQueryResponse: Codable, Sendable {
    public var results: [TeamQueryResult]
}

public struct TeamStatus: Codable, Sendable, Hashable {
    public var protocolVersion: Int
    public var featureVersion: Int
    public var user: String
    public var functions: Int
    public var binaries: Int
    public var users: Int
    public var latestEvent: Int64
    /// The caller's global role (admin, writer, reader).
    public var role: String?
}

/// `POST /v1/binaries/{sha256}/rollback`.
public struct TeamRollbackRequest: Codable, Sendable {
    public var architecture: String
    public var address: UInt64
    /// Index into the history, oldest first; −1 (the default) is the newest earlier version.
    public var version: Int?
    public init(architecture: String, address: UInt64, version: Int? = nil) {
        self.architecture = architecture
        self.address = address
        self.version = version
    }
}

/// `POST /v1/projects/{sha256}/links`: mark `other` as a rebuild of this file.
public struct TeamLinkRequest: Codable, Sendable {
    public var other: String
    public init(other: String) { self.other = other }
}

public struct TeamLinksResponse: Codable, Sendable {
    public var links: [String]
}

// MARK: Project sharing

/// What a project event changes.
public enum TeamEventKind: String, Codable, Sendable, CaseIterable {
    /// Function or label name (`value` nil removes the user name).
    case rename
    /// Function comment.
    case comment
    /// Function prototype (C text).
    case prototype
    /// One C type definition (`name` is the type, `address` 0, `value` its C source; nil removes it).
    case types
    /// Decompiler local variable name (`address` the function, `name` the original name).
    case local
    /// Decompiler local variable type (`address` the function, `name` the original name, `value` C type).
    case localType = "local_type"
    /// Stack frame member (`address` the function, `name` the entry-SP offset as decimal,
    /// `value` JSON `{"name","type","size","comment"}`; nil deletes the override).
    case stackVar = "stack_var"
    /// Data definition (`value` the C type; nil undefines).
    case data
    /// Bookmark (`value` JSON `{"note","tags"}`; nil removes).
    case bookmark
    /// Function tags (`value` the tags, comma-separated; nil or empty clears).
    case tag
    /// Listing comment (`name` the kind: regular, repeatable, pre, post, plate; nil value removes).
    case listingComment = "listing_comment"

    /// Kinds every protocol-1 client understands; servers send only these unless the client
    /// lists the kinds it supports.
    public static let original: Set<TeamEventKind> = [.rename, .comment, .prototype, .types]
}

public struct TeamEventInput: Codable, Sendable, Hashable {
    public var kind: TeamEventKind
    public var address: UInt64
    /// Type name for `.types` events.
    public var name: String?
    public var value: String?
    public init(kind: TeamEventKind, address: UInt64, name: String? = nil, value: String?) {
        self.kind = kind
        self.address = address
        self.name = name
        self.value = value
    }
}

/// One change to a shared project, in server order.
public struct TeamEvent: Codable, Sendable, Hashable, Identifiable {
    public var id: Int64 { seq }
    public var seq: Int64
    public var binarySha256: String
    public var kind: TeamEventKind
    public var address: UInt64
    public var name: String?
    public var value: String?
    public var user: String
    /// Random id of the client session that sent it (so a client can skip its own echoes).
    public var client: String
    public var time: String
}

public struct TeamPublishRequest: Codable, Sendable {
    public var client: String
    public var events: [TeamEventInput]
    public init(client: String, events: [TeamEventInput]) {
        self.client = client
        self.events = events
    }
}

public struct TeamEventsResponse: Codable, Sendable {
    public var events: [TeamEvent]
    /// Highest sequence number for this project (pass it as `since` next time).
    public var latest: Int64
}

public struct TeamErrorBody: Codable, Sendable {
    public var error: String
}
