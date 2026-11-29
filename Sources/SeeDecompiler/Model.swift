public import SeeCore

/// Engine-neutral decompiler output. Every backend (Ghidra today, a custom engine later)
/// produces this model, so the UI, CLI and MCP never depend on a specific decompiler.
public enum CodeTokenKind: String, Sendable, Codable, Hashable {
    case text, keyword, variable, parameter, global, function, type, field, comment, label, constant, error
}

public struct CodeToken: Sendable, Codable, Hashable {
    public var kind: CodeTokenKind
    public var text: String
    /// Instruction address this token was produced from (links pseudocode ↔ listing).
    public var address: Address?
    /// Referenced address (callee, label, global).
    public var target: Address?
    /// The backend's own name when the user renamed this token (locals are keyed by it).
    public var originalText: String?
    /// Set on end-of-line comment tokens: the instruction the comment is attached to.
    public var inlineCommentAnchor: Address?

    public init(kind: CodeTokenKind, text: String, address: Address? = nil, target: Address? = nil, originalText: String? = nil) {
        self.kind = kind
        self.text = text
        self.address = address
        self.target = target
        self.originalText = originalText
    }

    /// Tokens the pseudocode editor lets the user rename. Everything else is generated text.
    public var isRenamable: Bool {
        switch kind {
        case .variable, .parameter: true
        case .global, .function, .label: target != nil
        default: false
        }
    }
    /// Name used as the key for local renames.
    public var baseName: String { originalText ?? text }
}

public struct CodeLine: Sendable, Codable, Hashable {
    public var indent: Int
    public var tokens: [CodeToken]
    public var text: String { String(repeating: " ", count: indent) + tokens.map(\.text).joined() }
    /// Instruction addresses referenced on this line.
    public var addresses: [Address] { Array(Set(tokens.compactMap(\.address))).sorted() }
}

public struct DecompiledFunction: Sendable, Codable, Hashable {
    public var address: Address
    public var name: String
    public var backend: String
    public var lines: [CodeLine]
    /// Optional intermediate representation dump (Ghidra: high p-code in SSA form).
    public var ir: String?
    public var warnings: [String]
    /// Addresses whose names/types this output depends on (for incremental invalidation).
    public var dependencies: [Address]
    public var elapsed: Double

    public var text: String { lines.map(\.text).joined(separator: "\n") }
}

public struct DecompileOptions: Sendable, Hashable {
    public var includeIR: Bool
    public init(includeIR: Bool = false) { self.includeIR = includeIR }
}

/// Inputs a backend may read: names, comments and analysis facts for the program.
/// Implemented by SeeAnalysis.Program through `ProgramDecompilerContext`.
public protocol DecompilerContext: Sendable {
    var annotationRevision: Int { get }
}

/// A pluggable decompiler engine. Implementations must be safe to call concurrently.
public protocol DecompilerBackend: Sendable {
    /// Stable identifier, e.g. "ghidra".
    var identifier: String { get }
    var displayName: String { get }
    func decompile(function address: Address, options: DecompileOptions) throws(SeeError) -> DecompiledFunction
}
