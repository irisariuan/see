public import SeeCore
import Foundation
public import SeeLoaders

/// A basic block. Instruction boundaries are stored as one byte per instruction (lengths),
/// which keeps millions of instructions cheap while still allowing exact listings.
public struct BasicBlock: Sendable, Codable, Hashable {
    public var start: Address
    public var lengths: [UInt8]
    public var successors: [Address]
    public var size: UInt64 { lengths.reduce(0) { $0 + UInt64($1) } }
    public var end: Address { start + size }
    public var instructionCount: Int { lengths.count }

    public init(start: Address, lengths: [UInt8], successors: [Address]) {
        self.start = start
        self.lengths = lengths
        self.successors = successors
    }

    /// Start addresses of each instruction in the block.
    public var instructionAddresses: [Address] {
        var out: [Address] = []
        out.reserveCapacity(lengths.count)
        var a = start
        for l in lengths { out.append(a); a += UInt64(l) }
        return out
    }
}

public struct FunctionInfo: Sendable, Codable, Hashable, Identifiable {
    public enum Kind: String, Sendable, Codable { case normal, importStub, thunk }
    public var id: Address { address }
    public var address: Address
    public var kind: Kind
    public var blocks: [BasicBlock]
    public var callees: [Address]
    public var isNoReturn: Bool
    public var hasIndirectJumps: Bool
    /// Import name for stubs.
    public var importName: String?

    public var instructionCount: Int { blocks.reduce(0) { $0 + $1.instructionCount } }
    public var lowAddress: Address { blocks.map(\.start).min() ?? address }
    public var highAddress: Address { blocks.map(\.end).max() ?? address }
    public var byteSize: UInt64 { blocks.reduce(0) { $0 + $1.size } }
}

public enum XRefKind: String, Sendable, Codable, CaseIterable {
    case call, jump, read, write, addressOf = "address_of", pointer
    public var isCode: Bool { self == .call || self == .jump }
}

public struct XRef: Sendable, Codable, Hashable {
    public var from: Address
    public var to: Address
    public var kind: XRefKind

    public init(from: Address, to: Address, kind: XRefKind) {
        self.from = from
        self.to = to
        self.kind = kind
    }
}

public struct StringLiteral: Sendable, Codable, Hashable {
    public enum Encoding: String, Sendable, Codable { case utf8, utf16, cfstring }
    public var address: Address
    /// Byte length excluding terminator.
    public var length: Int
    public var encoding: Encoding
    public var value: String
    public var section: String
}

public enum SymbolSource: String, Sendable, Codable {
    case user, symbolTable = "symbol", objc, importStub = "import", entry, auto
    /// Applied from a signature database (`signatures_apply`); ranks below user and symbol-table names.
    case signature
}

public struct NamedAddress: Sendable, Codable, Hashable {
    public var address: Address
    public var name: String
    public var displayName: String
    public var source: SymbolSource
    public var isFunction: Bool
}

/// Bookmark payload: a note plus free-form tags (lower-cased, deduplicated).
public struct BookmarkEntry: Sendable, Codable, Hashable {
    public var note: String
    public var tags: [String]
    public init(note: String = "", tags: [String] = []) {
        self.note = note
        self.tags = BookmarkEntry.normalize(tags)
    }
    public static func normalize(_ tags: [String]) -> [String] {
        var seen = Set<String>()
        return tags.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().replacingOccurrences(of: " ", with: "-") }
            .filter { !$0.isEmpty && seen.insert($0).inserted }
    }
}

public struct Bookmark: Sendable, Codable, Hashable {
    public var address: Address
    public var note: String
    public var tags: [String]
}

public enum AnalysisPhase: String, Sendable, Codable {
    case queued, seeding, functions, references, strings, finalizing, complete, failed
}

public struct AnalysisStatus: Sendable, Codable, Hashable {
    public var phase: AnalysisPhase
    public var fraction: Double
    public var message: String
    public var functionCount: Int
    public var elapsed: Double
    public var isComplete: Bool { phase == .complete || phase == .failed }
}
