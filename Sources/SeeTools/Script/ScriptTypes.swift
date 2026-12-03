public import Foundation

/// Settings for one script run.
public struct ScriptOptions: Sendable {
    /// Wall-clock limit. When it passes, the next call the script makes into `see`/`console`
    /// throws a `timeout` exception; a tool call in flight is abandoned at once.
    public var timeout: TimeInterval
    /// Cap on captured console output plus the JSON return value, in UTF-8 bytes.
    public var maxOutputBytes: Int
    /// Exposed to the script as `see.binary`; also the default `binary_id` for `see.call`.
    public var binaryID: String?
    /// Static cursor address captured at the start of a GUI console run.
    public var selectedAddress: String?
    /// Exposed to the script as `see.args`.
    public var args: JSONValue
    /// Name shown in stack traces (`sourceURL`).
    public var sourceName: String
    /// Called on the script thread for every console line as it is produced (before capping).
    public var onLog: (@Sendable (ScriptLogEntry) -> Void)?
    /// Notebook session: runs with the same key share one JavaScript context, so globals
    /// (`var`, `let`, `const`, functions, `globalThis.x`) persist from cell to cell. nil = a fresh
    /// context per run. `ScriptEngine.resetSession(_:)` discards one.
    public var session: String?

    public init(timeout: TimeInterval = 30, maxOutputBytes: Int = 1_000_000, binaryID: String? = nil,
                selectedAddress: String? = nil,
                args: JSONValue = .array([]), sourceName: String = "script.js",
                onLog: (@Sendable (ScriptLogEntry) -> Void)? = nil, session: String? = nil) {
        self.timeout = timeout
        self.maxOutputBytes = maxOutputBytes
        self.binaryID = binaryID
        self.selectedAddress = selectedAddress
        self.args = args
        self.sourceName = sourceName
        self.onLog = onLog
        self.session = session
    }
}

public struct ScriptLogEntry: Sendable, Hashable, Codable {
    public enum Level: String, Sendable, Codable { case log, info, warn, error, debug }
    public var level: Level
    public var message: String
    /// Seconds since the run started.
    public var time: Double
}

/// A script failure: an uncaught JS exception, a tool error that escaped, a timeout or a cancel.
public struct ScriptFailure: Error, Sendable, Hashable, Codable {
    /// `syntax_error`, `exception`, `timeout`, `cancelled`, or the SeeError code of an escaped tool error.
    public var code: String
    public var message: String
    public var remediation: String?
    public var name: String?
    public var stack: String?
    public var line: Int?
    public var column: Int?
}

public struct ScriptResult: Sendable {
    public var logs: [ScriptLogEntry]
    /// The script's result as JSON: the completion value of the last statement, or the value of a
    /// top-level `return`, or what a returned Promise resolved to. `null` for undefined.
    public var value: JSONValue
    public var error: ScriptFailure?
    public var duration: TimeInterval
    public var toolCalls: Int
    /// Some logs were dropped or the value was replaced because `maxOutputBytes` was hit.
    public var truncated: Bool
    /// A tool the script called returned target-derived content (strings, names, code).
    public var untrustedContent: Bool

    public var succeeded: Bool { error == nil }

    /// The envelope `run_script` returns.
    public var json: JSONValue {
        var o: [String: JSONValue] = [
            "ok": .bool(error == nil),
            "logs": .from(logs.map { ["level": $0.level.rawValue, "message": $0.message] }),
            "value": value,
            "duration_ms": .int(Int64((duration * 1000).rounded())),
            "tool_calls": .int(Int64(toolCalls)),
            "truncated": .bool(truncated),
        ]
        o["error"] = error.map { .from($0) } ?? .null
        return .object(o)
    }
}
