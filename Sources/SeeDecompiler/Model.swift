public import SeeCore
public import SeeAnalysis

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
    /// Identifies editable integer literals independently of their display format.
    public var constantSite: ConstantSite?
    /// Data-flow links (decompiled with `includeDataFlow`): the high SSA varnode and p-code op
    /// this token was printed from, as indices into `DecompiledFunction.dataFlow`.
    public var dataFlowVarnode: Int32?
    public var dataFlowOp: Int32?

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
    /// High SSA def-use graph (only with `DecompileOptions.includeDataFlow` on a backend that
    /// exports one). Tokens link into it through `dataFlowVarnode` / `dataFlowOp`.
    public var dataFlow: DataFlowGraph? = nil
    /// What the deobfuscation passes changed (only when `DecompileOptions.deobfuscation` asked
    /// for some and the backend runs them).
    public var deobfuscation: DeobfuscationReport? = nil

    public var text: String { lines.map(\.text).joined(separator: "\n") }
}

/// Where a decompilation is. Backends report what they can; the facade adds cache hits.
public enum DecompileStage: Sendable, Equatable {
    /// All engines are busy with other functions.
    case waitingForEngine
    /// Mirroring names, comments and types into the engine.
    case syncingSymbols
    /// The engine is running (no finer progress is available from inside it).
    case decompiling(instructions: Int, blocks: Int)
    /// Converting engine output to tokens and applying user annotations.
    case building
    case done(cached: Bool)

    public var title: String {
        switch self {
        case .waitingForEngine: "Waiting for a decompiler engine"
        case .syncingSymbols: "Syncing symbols"
        case .decompiling: "Running decompiler actions"
        case .building: "Building pseudocode"
        case .done(let cached): cached ? "Loaded from cache" : "Done"
        }
    }
}

/// Scheduling priority of a decompilation. When every engine is busy, the next free engine goes
/// to the highest-priority request: the function on screen (`.interactive`) jumps ahead of tool
/// calls (`.normal`), which jump ahead of batch work such as decompile-all (`.background`).
public enum DecompilePriority: Int, Sendable, Hashable, Comparable {
    case background = 0, normal = 1, interactive = 2
    public static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
}

public struct DecompileOptions: Sendable, Hashable {
    public var includeIR: Bool
    /// Export the def-use graph (`DecompiledFunction.dataFlow`) for slicing. Part of the cache key.
    public var includeDataFlow: Bool = false
    /// Optional stage callback (called on the decompiling thread). Ignored by equality.
    public var progress: (@Sendable (DecompileStage) -> Void)?
    /// Queue position when engines are busy. Ignored by equality (not part of the cache key).
    public var priority: DecompilePriority
    /// Deobfuscation passes to run (native backend only; off by default). Part of the cache key.
    public var deobfuscation: DeobfuscationOptions = []
    public init(includeIR: Bool = false, includeDataFlow: Bool = false, progress: (@Sendable (DecompileStage) -> Void)? = nil,
                priority: DecompilePriority = .normal, deobfuscation: DeobfuscationOptions = []) {
        self.includeIR = includeIR
        self.includeDataFlow = includeDataFlow
        self.progress = progress
        self.priority = priority
        self.deobfuscation = deobfuscation
    }
    public static func == (a: Self, b: Self) -> Bool {
        a.includeIR == b.includeIR && a.includeDataFlow == b.includeDataFlow && a.deobfuscation == b.deobfuscation
    }
    public func hash(into h: inout Hasher) { h.combine(includeIR); h.combine(includeDataFlow); h.combine(deobfuscation) }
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

/// A backend that can wait for an engine without blocking a thread (and stop waiting when the
/// task is cancelled). The facade's async entry points use it when available.
public protocol AsyncDecompilerBackend: DecompilerBackend {
    func decompileAsync(function address: Address, options: DecompileOptions) async throws(SeeError) -> DecompiledFunction
}
