/// Typed errors shared by the engine, the CLI and MCP. Each case maps to a stable code that
/// agents can branch on (see `code`), with a human-readable message and optional remediation.
public enum SeeError: Error, Sendable, Equatable, CustomStringConvertible {
    case invalidArgument(field: String, message: String)
    case notFound(String)
    case analysisPending(String)
    case timeout(String)
    case capabilityUnavailable(String)
    case malformed(String)
    case unsupported(String)
    case io(String)
    case engine(String)

    public var code: String {
        switch self {
        case .invalidArgument: "invalid_argument"
        case .notFound: "not_found"
        case .analysisPending: "analysis_pending"
        case .timeout: "timeout"
        case .capabilityUnavailable: "capability_unavailable"
        case .malformed: "malformed_input"
        case .unsupported: "unsupported"
        case .io: "io_error"
        case .engine: "engine_error"
        }
    }

    public var message: String {
        switch self {
        case .invalidArgument(let field, let message): "\(field): \(message)"
        case .notFound(let m), .analysisPending(let m), .timeout(let m), .capabilityUnavailable(let m),
             .malformed(let m), .unsupported(let m), .io(let m), .engine(let m): m
        }
    }

    /// Whether repeating the identical call can succeed.
    public var retryable: Bool {
        switch self {
        case .analysisPending, .timeout: true
        default: false
        }
    }

    public var remediation: String? {
        switch self {
        case .analysisPending: "Call wait_for_analysis, or retry after analysis_status reports complete."
        case .timeout: "Retry with a larger timeout, or narrow the request."
        case .invalidArgument: "Fix the named field and retry."
        case .notFound: "Use list/search tools to discover valid names or addresses."
        default: nil
        }
    }

    public var description: String { "\(code): \(message)" }
}
