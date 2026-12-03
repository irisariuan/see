public import SeeCore
public import Foundation

// MARK: - Correlators and matches

/// A correlator proposes pairs (source → destination). Several correlators can propose the
/// same pair; the match then lists all of them and keeps the best confidence.
public enum VTCorrelator: String, Sendable, Codable, CaseIterable, Hashable {
    /// Byte-identical functions (unmasked), unique on both sides.
    case exactBytes = "exact_bytes"
    /// Identical instructions after masking relocatable operands, unique on both sides.
    case exactInstructions = "exact_instructions"
    /// The same non-automatic symbol name, unique on both sides (functions and data).
    case symbolName = "symbol_name"
    /// Data: the same string literal, unique on both sides.
    case dataMatch = "data_match"
    /// Neighbours of accepted matches: callees at the same call sites, and the sole referrers
    /// of accepted data matches.
    case referencePropagation = "reference_propagation"
    /// The BinDiff-style function matcher of SeeDiff (all its passes).
    case seeDiff = "see_diff"

    /// Base confidence of a pair proposed by this correlator alone.
    public var baseConfidence: Double {
        switch self {
        case .exactBytes: 1.0
        case .exactInstructions: 0.98
        case .symbolName: 0.95
        case .dataMatch: 0.9
        case .referencePropagation: 0.7
        case .seeDiff: 0.6
        }
    }

    /// The correlators `vt_correlate` runs when none are named (reference propagation needs
    /// accepted matches, so it runs too and simply finds nothing on a fresh session).
    public static let defaults: [VTCorrelator] = [.exactBytes, .exactInstructions, .symbolName, .dataMatch, .seeDiff, .referencePropagation]
}

public enum VTMatchKind: String, Sendable, Codable, CaseIterable, Hashable {
    case function, data
}

/// Ghidra's match states. `blocked` is derived: an available match that shares its source or
/// destination with an accepted match.
public enum VTMatchStatus: String, Sendable, Codable, CaseIterable, Hashable {
    case available, accepted, rejected, blocked
}

public struct VTMatch: Sendable, Codable, Hashable, Identifiable {
    public var id: Int
    public var kind: VTMatchKind
    public var source: Address
    public var destination: Address
    public var sourceName: String
    public var destinationName: String
    /// Every correlator that proposed this pair, in the order they ran.
    public var correlators: [VTCorrelator]
    /// Feature similarity of the two functions (1 = identical); 1 for data with equal values.
    public var similarity: Double
    /// How sure the correlators are that the pair is the same item (0…1).
    public var confidence: Double
    /// Stored status (`available`, `accepted` or `rejected`); see `VTSession.status(of:)`.
    public var stored: VTMatchStatus
    /// Sizes: instructions for functions, bytes for data.
    public var sourceLength: Int
    public var destinationLength: Int
    /// Markup items already applied to the destination (item ids).
    public var applied: [String]

    /// Ghidra-style score: similarity weighted by confidence.
    public var score: Double { (similarity * 0.5 + confidence * 0.5) }
}

// MARK: - Markup

public enum VTMarkupKind: String, Sendable, Codable, CaseIterable, Hashable {
    case functionName = "function_name"
    case signature
    case localName = "local_name"
    case localType = "local_type"
    case comment
    case inlineComment = "inline_comment"
    case bookmark
    case label
    case dataType = "data_type"
    /// A structure/union/enum/typedef the transferred types refer to.
    case structType = "struct_type"
}

public enum VTMarkupStatus: String, Sendable, Codable, CaseIterable, Hashable {
    /// The destination has nothing there yet: applying adds it.
    case new
    /// The destination already has a different user value: applying replaces it (needs `overwrite`).
    case conflict
    /// The destination already has the same value.
    case same
    /// Applied by this session and still in place.
    case applied
    /// The source address has no counterpart in the destination function (code changed there).
    case unmapped
}

public struct VTMarkupItem: Sendable, Codable, Hashable, Identifiable {
    /// Stable id: kind, source address and key.
    public var id: String
    public var matchID: Int
    public var kind: VTMarkupKind
    public var sourceAddress: Address
    /// Nil when `status == .unmapped`.
    public var destinationAddress: Address?
    /// Variable name (locals), type name (struct types); empty otherwise.
    public var key: String
    /// Locals: the destination's decompiler name for the same storage when it differs from
    /// `key` (matched by parameter index or by the mapped defining instruction).
    public var destinationKey: String? = nil
    public var sourceValue: String
    public var destinationValue: String?
    public var status: VTMarkupStatus

    public var canApply: Bool { status == .new || status == .conflict }
}

// MARK: - Session state (persisted as .seevt)

/// Where one side of a session comes from: a `.seeproj` project file, or a binary (whose
/// annotations live in its automatic project).
public struct VTProgramReference: Sendable, Codable, Hashable {
    public var path: String
    public var projectFile: String?
    public var architecture: String?
    public init(path: String, projectFile: String? = nil, architecture: String? = nil) {
        self.path = path
        self.projectFile = projectFile
        self.architecture = architecture
    }
    /// What to open: the project when there is one, otherwise the binary.
    public var openPath: String { projectFile ?? path }
}

public struct VTSessionState: Sendable, Codable {
    public static let formatVersion = 1
    public var version = VTSessionState.formatVersion
    public var name: String
    public var source: VTProgramReference
    public var destination: VTProgramReference
    public var matches: [VTMatch] = []
    public var correlatorsRun: [VTCorrelator] = []
    public var nextID = 1
    public var created = Date()
    public var modified = Date()

    public init(name: String, source: VTProgramReference, destination: VTProgramReference) {
        self.name = name
        self.source = source
        self.destination = destination
    }
}

/// Counts for a session summary.
public struct VTSummary: Sendable, Codable, Hashable {
    public var matches = 0
    public var functionMatches = 0
    public var dataMatches = 0
    public var accepted = 0
    public var rejected = 0
    public var blocked = 0
    public var available = 0
    public var conflicted = 0
    public var markupApplied = 0
    public var perCorrelator: [String: Int] = [:]
}
