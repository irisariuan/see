public import SeeCore
public import Foundation

/// MCP-style tool annotations (all tools set these honestly).
public struct ToolAnnotations: Sendable, Hashable {
    public var readOnly: Bool
    public var destructive: Bool
    public var idempotent: Bool
    public var openWorld: Bool = false
}

/// Result of a tool call: structured JSON for machines, a one-line summary for humans/logs,
/// and provenance (whether the payload contains text that came from the analysed binary).
public struct ToolOutput: Sendable {
    public var structured: JSONValue
    public var summary: String
    public var untrustedContent: Bool
    public var nextCursor: String?

    public init(_ structured: JSONValue, summary: String, untrusted: Bool = false, nextCursor: String? = nil) {
        self.structured = structured
        self.summary = summary
        self.untrustedContent = untrusted
        self.nextCursor = nextCursor
    }
}

public struct ToolSpec: Sendable {
    public var name: String
    public var title: String
    public var description: String
    public var inputSchema: JSONValue
    public var annotations: ToolAnnotations
    /// Whether results can include strings/code/names from the target (prompt-injection surface).
    public var returnsTargetContent: Bool
    public var handler: @Sendable (ToolArguments) async throws(SeeError) -> ToolOutput
}

/// Typed accessors over the JSON arguments with uniform validation errors.
public struct ToolArguments: Sendable {
    public let raw: [String: JSONValue]
    public let workspace: Workspace

    public init(_ raw: [String: JSONValue], workspace: Workspace) {
        self.raw = raw
        self.workspace = workspace
    }

    public func string(_ key: String) throws(SeeError) -> String {
        guard let v = raw[key]?.stringValue, !v.isEmpty else { throw .invalidArgument(field: key, message: "required string") }
        return v
    }
    public func optionalString(_ key: String) -> String? { raw[key]?.stringValue.flatMap { $0.isEmpty ? nil : $0 } }
    public func int(_ key: String, default d: Int, min lo: Int = .min, max hi: Int = .max) throws(SeeError) -> Int {
        guard let v = raw[key] else { return d }
        guard let i = v.intValue else { throw .invalidArgument(field: key, message: "expected integer") }
        guard i >= lo, i <= hi else { throw .invalidArgument(field: key, message: "must be between \(lo) and \(hi)") }
        return i
    }
    public func bool(_ key: String, default d: Bool) -> Bool { raw[key]?.boolValue ?? d }
    public func array(_ key: String) throws(SeeError) -> [JSONValue] {
        guard let a = raw[key]?.arrayValue else { throw .invalidArgument(field: key, message: "required array") }
        return a
    }

    /// The session named by `binary_id` (required on every per-binary tool).
    public func session() throws(SeeError) -> Session {
        let id = try string("binary_id")
        guard let s = workspace.session(id) else {
            let open = workspace.sessions().map(\.id)
            throw .invalidArgument(field: "binary_id", message: "unknown binary_id '\(id)'" + (open.isEmpty ? "; call open_binary first" : " (open: \(open.joined(separator: ", ")))"))
        }
        return s
    }

    /// Resolve an address field (hex string or symbol name).
    public func address(_ key: String = "address", in s: Session) throws(SeeError) -> Address {
        let text = try string(key)
        guard let a = s.program.resolve(text) else {
            throw .invalidArgument(field: key, message: "'\(text)' is neither an address (0x…) nor a known symbol; use search tools to find names")
        }
        return a
    }

    public func optionalAddress(_ key: String, in s: Session) throws(SeeError) -> Address? {
        guard optionalString(key) != nil else { return nil }
        return try address(key, in: s)
    }

    /// Cursor-based pagination (opaque offset string).
    public func page(defaultLimit: Int = 100, maxLimit: Int = 1000) throws(SeeError) -> (offset: Int, limit: Int) {
        let limit = try int("limit", default: defaultLimit, min: 1, max: maxLimit)
        var offset = 0
        if let c = optionalString("cursor") {
            guard let o = Int(c), o >= 0 else { throw .invalidArgument(field: "cursor", message: "invalid cursor; pass next_cursor from a previous result") }
            offset = o
        }
        return (offset, limit)
    }
}

/// Paginate a collection and build the standard list envelope.
func paginate<T: Encodable>(_ items: [T], offset: Int, limit: Int, key: String, extra: [String: JSONValue] = [:]) -> (JSONValue, String?) {
    let slice = offset < items.count ? Array(items[offset..<min(items.count, offset + limit)]) : []
    let next = offset + slice.count < items.count ? String(offset + slice.count) : nil
    var obj = extra
    obj[key] = JSONValue.from(slice)
    obj["total"] = .int(Int64(items.count))
    obj["offset"] = .int(Int64(offset))
    obj["returned"] = .int(Int64(slice.count))
    obj["next_cursor"] = next.map { .string($0) } ?? .null
    return (.object(obj), next)
}

/// Schema helpers.
enum Schema {
    static func object(_ props: [String: JSONValue], required: [String] = []) -> JSONValue {
        ["type": "object", "properties": .object(props), "required": .array(required.map { .string($0) }), "additionalProperties": false]
    }
    static func string(_ desc: String) -> JSONValue { ["type": "string", "description": .string(desc)] }
    static func integer(_ desc: String, min: Int? = nil, max: Int? = nil, default d: Int? = nil) -> JSONValue {
        var o: [String: JSONValue] = ["type": "integer", "description": .string(desc)]
        if let min { o["minimum"] = .int(Int64(min)) }
        if let max { o["maximum"] = .int(Int64(max)) }
        if let d { o["default"] = .int(Int64(d)) }
        return .object(o)
    }
    static func boolean(_ desc: String, default d: Bool? = nil) -> JSONValue {
        var o: [String: JSONValue] = ["type": "boolean", "description": .string(desc)]
        if let d { o["default"] = .bool(d) }
        return .object(o)
    }
    static func enumeration(_ desc: String, _ values: [String]) -> JSONValue {
        ["type": "string", "description": .string(desc), "enum": .array(values.map { .string($0) })]
    }
    static func array(_ desc: String, items: JSONValue, maxItems: Int? = nil) -> JSONValue {
        var o: [String: JSONValue] = ["type": "array", "description": .string(desc), "items": items]
        if let maxItems { o["maxItems"] = .int(Int64(maxItems)) }
        return .object(o)
    }

    static let binaryID = string("Handle returned by open_binary (e.g. \"b1\"). Required on every per-binary call.")
    static let address = string("Address as hex string (\"0x100003f20\") or a symbol name (\"main\", \"-[AppDelegate init]\").")
    static let limit = integer("Maximum items to return.", min: 1, max: 1000, default: 100)
    static let cursor = string("Pagination cursor from a previous result's next_cursor.")
}

/// The single registry of operations shared by the CLI, MCP server and GUI command palette.
public struct ToolCallRecord: Sendable, Identifiable {
    public let id = UUID()
    public var tool: String
    public var binaryID: String?
    public var arguments: [String: JSONValue]
    public var summary: String
    public var isError: Bool
    public var duration: Double
    public var date: Date
}

public final class ToolRegistry: Sendable {
    public let workspace: Workspace
    /// Built-in tools plus tools registered at runtime (plugins), sorted by name.
    public var tools: [ToolSpec] {
        let extra = dynamic.withLock { Array($0.values) }
        return extra.isEmpty ? builtin : (builtin + extra).sorted { $0.name < $1.name }
    }
    private let builtin: [ToolSpec]
    private let byName: [String: ToolSpec]
    /// Tools added after init (`register`), keyed by name. See docs/plugins.md.
    private let dynamic = Locked<[String: ToolSpec]>([:])
    private let observers = Locked<[UUID: @Sendable (ToolCallRecord) -> Void]>([:])

    /// Observe every tool call (the GUI's agent activity strip uses this).
    @discardableResult
    public func observeCalls(_ body: @escaping @Sendable (ToolCallRecord) -> Void) -> UUID {
        let id = UUID()
        observers.withLock { $0[id] = body }
        return id
    }

    private func record(_ name: String, _ args: [String: JSONValue], _ summary: String, _ isError: Bool, _ start: Date) {
        let r = ToolCallRecord(tool: name, binaryID: args["binary_id"]?.stringValue, arguments: args, summary: summary,
                               isError: isError, duration: Date().timeIntervalSince(start), date: start)
        let obs = observers.withLock { Array($0.values) }
        for o in obs { o(r) }
    }

    public init(workspace: Workspace, extra: [ToolSpec] = []) {
        self.workspace = workspace
        let all = SessionTools.specs + OverviewTools.specs + CodeTools.specs + XRefTools.specs + DataTools.specs
            + AppleTools.specs + EditTools.specs + UtilityTools.specs
            + EmulatorTools.specs + EmulatorWorkflowTools.specs + PatchTools.specs + SignatureTools.specs + SimilarityTools.specs + DiffTools.specs + VersionTrackingTools.specs + TeamServerTools.specs
            + DebuggerTools.specs + DebuggerRemoteTools.specs + ScriptTools.specs + SharedCacheTools.specs + FormatTools.specs
            + TypeTools.specs + TypeLibraryTools.specs + DWARFTools.specs + PDBTools.specs + GraphTools.specs + DataItemTools.specs
            + AnalysisTools.specs + GoRustTools.specs + DecompilerControlTools.specs + LanguageTools.specs + CXXTools.specs
            + StackFrameTools.specs + AnnotationTools.specs + MemoryMapTools.specs + SymbolServerTools.specs + SlicingTools.specs + ExceptionTools.specs + ManagedTools.specs + DotNetTools.specs + extra + InteropTools.specs + ScanTools.specs + SymbolicTools.specs + ProTools.specs
            + ElectronTools.specs + JavaScriptTools.specs
        builtin = all.sorted { $0.name < $1.name }
        byName = Dictionary(uniqueKeysWithValues: all.map { ($0.name, $0) })
    }

    public func spec(_ name: String) -> ToolSpec? { byName[name] ?? dynamic.withLock { $0[name] } }

    /// Add a tool at runtime (plugin tools). Fails if the name is taken by a built-in tool;
    /// replaces an earlier runtime tool of the same name.
    public func register(_ spec: ToolSpec) throws(SeeError) {
        guard byName[spec.name] == nil else {
            throw .invalidArgument(field: "name", message: "tool '\(spec.name)' already exists as a built-in tool")
        }
        dynamic.withLock { $0[spec.name] = spec }
    }

    /// Remove a runtime tool. Built-in tools cannot be removed.
    public func unregister(_ name: String) { _ = dynamic.withLock { $0.removeValue(forKey: name) } }

    public func call(_ name: String, arguments: [String: JSONValue]) async throws(SeeError) -> ToolOutput {
        let start = Date()
        do throws(SeeError) {
            let out = try await callUnobserved(name, arguments: arguments)
            record(name, arguments, out.summary, false, start)
            return out
        } catch {
            record(name, arguments, error.description, true, start)
            throw error
        }
    }

    private func callUnobserved(_ name: String, arguments: [String: JSONValue]) async throws(SeeError) -> ToolOutput {
        guard let spec = spec(name) else {
            let near = tools.map(\.name).filter { $0.contains(name) || name.contains($0) }.prefix(5)
            throw .invalidArgument(field: "name", message: "unknown tool '\(name)'" + (near.isEmpty ? "" : "; did you mean \(near.joined(separator: ", "))?"))
        }
        if let props = spec.inputSchema["properties"]?.objectValue {
            for key in arguments.keys where props[key] == nil {
                throw .invalidArgument(field: key, message: "unexpected argument for \(name); allowed: \(props.keys.sorted().joined(separator: ", "))")
            }
        }
        var out = try await spec.handler(ToolArguments(arguments, workspace: workspace))
        out.untrustedContent = out.untrustedContent || spec.returnsTargetContent
        return out
    }
}
