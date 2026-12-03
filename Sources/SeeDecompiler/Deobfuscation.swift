public import SeeCore
import Foundation

/// Deobfuscation passes of the native decompiler (see docs/deobfuscation.md). Each is off by
/// default and switched on separately.
public struct DeobfuscationOptions: OptionSet, Sendable, Hashable, Codable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    /// Mixed Boolean-Arithmetic simplification (linear MBA by signature vectors, polynomial MBA
    /// by basis expansion and rewrite rules).
    public static let mba = DeobfuscationOptions(rawValue: 1 << 0)
    /// Branches whose condition is constant under known-bits / range / modular analysis.
    public static let opaquePredicates = DeobfuscationOptions(rawValue: 1 << 1)
    /// Control-flow flattening recovery (dispatcher loop over a state variable).
    public static let flattening = DeobfuscationOptions(rawValue: 1 << 2)

    public static let all: DeobfuscationOptions = [.mba, .opaquePredicates, .flattening]

    /// Stable names used by tools, the CLI and UserDefaults.
    public static let names: [(name: String, option: DeobfuscationOptions)] = [
        ("mba", .mba), ("opaque_predicates", .opaquePredicates), ("flattening", .flattening),
    ]

    /// Parses names (`mba`, `opaque_predicates` / `opaque`, `flattening` / `cff`, `all`).
    /// Throws `.invalidArgument` naming the first unknown entry.
    public static func parse(_ list: [String], field: String = "deobfuscate") throws(SeeError) -> DeobfuscationOptions {
        var o: DeobfuscationOptions = []
        for raw in list {
            let n = raw.trimmingCharacters(in: .whitespaces).lowercased().replacingOccurrences(of: "-", with: "_")
            switch n {
            case "": continue
            case "all": o.formUnion(.all)
            case "none": continue
            case "mba": o.insert(.mba)
            case "opaque_predicates", "opaque", "opaque_predicate": o.insert(.opaquePredicates)
            case "flattening", "cff", "control_flow_flattening", "unflatten": o.insert(.flattening)
            default:
                throw .invalidArgument(field: field, message: "unknown deobfuscation pass '\(raw)' (use mba, opaque_predicates, flattening or all)")
            }
        }
        return o
    }

    public var nameList: [String] { Self.names.filter { contains($0.option) }.map(\.name) }
}

/// What the deobfuscation passes changed in one function.
public struct DeobfuscationReport: Sendable, Codable, Hashable {
    public struct Change: Sendable, Codable, Hashable {
        /// `mba`, `opaque_predicates` or `flattening`.
        public var pass: String
        /// Instruction the change is attributed to.
        public var address: Address
        public var detail: String
        public init(pass: String, address: Address, detail: String) {
            self.pass = pass
            self.address = address
            self.detail = detail
        }
    }

    /// A control-flow edge the passes changed, in binary addresses (for listing annotations and
    /// cross references, see `annotate_deobfuscation`).
    public struct ControlEdge: Sendable, Codable, Hashable {
        public enum Kind: String, Sendable, Codable, Hashable {
            /// The instruction at `from` really continues at `to` (flattening: dispatcher skipped).
            case recovered
            /// The branch at `from` never goes to `to` (opaque predicate).
            case neverTaken = "never_taken"
        }
        public var pass: String
        public var kind: Kind
        public var from: Address
        public var to: Address
        public init(pass: String, kind: Kind, from: Address, to: Address) {
            self.pass = pass
            self.kind = kind
            self.from = from
            self.to = to
        }
    }

    /// Passes that ran.
    public var passes: [String] = []
    /// Edges recovered or proven dead (nil in reports made before this field existed).
    public var edges: [ControlEdge]? = nil
    /// MBA expressions replaced by a simpler equivalent.
    public var mbaSimplified = 0
    /// Conditional branches folded because their condition is constant.
    public var opaquePredicatesRemoved = 0
    /// Dispatcher loops removed.
    public var dispatchersRemoved = 0
    /// Edges into a dispatcher redirected to the case block their state value selects.
    public var stateTransitionsRecovered = 0
    /// Blocks that became unreachable and were removed (dead arms, dispatcher blocks).
    public var blocksRemoved = 0
    public var changes: [Change] = []

    public init() {}

    public var isEmpty: Bool { mbaSimplified == 0 && opaquePredicatesRemoved == 0 && stateTransitionsRecovered == 0 && blocksRemoved == 0 }

    /// One line for logs and the app.
    public var summary: String {
        var parts: [String] = []
        if mbaSimplified > 0 { parts.append("\(mbaSimplified) MBA expression\(mbaSimplified == 1 ? "" : "s") simplified") }
        if opaquePredicatesRemoved > 0 { parts.append("\(opaquePredicatesRemoved) opaque predicate\(opaquePredicatesRemoved == 1 ? "" : "s") removed") }
        if dispatchersRemoved > 0 || stateTransitionsRecovered > 0 {
            parts.append("\(dispatchersRemoved) flattening dispatcher\(dispatchersRemoved == 1 ? "" : "s") removed, \(stateTransitionsRecovered) transition\(stateTransitionsRecovered == 1 ? "" : "s") recovered")
        }
        if blocksRemoved > 0 { parts.append("\(blocksRemoved) block\(blocksRemoved == 1 ? "" : "s") removed") }
        return parts.isEmpty ? "no changes" : parts.joined(separator: ", ")
    }
}
