public import SeeCore
public import SeeLoaders
public import Foundation
import Synchronization

// MARK: Stages

/// Where an analyzer runs in the pipeline. Stages run in this order; inside a stage analyzers
/// run by `priority` (lower first), then `id`, with `after` dependencies honoured.
///
/// Between stages the runner commits what the previous stage produced, so each stage sees the
/// program in a defined state:
/// - `seeding`: build `context.names` and `context.functionSeeds` from metadata. Nothing is
///   committed yet; names and stub functions are committed when the stage ends.
/// - `disassembly`: recursive descent turns seeds into functions (`context.functionResults`).
/// - `functions`: whole-function passes over descent results (non-returning propagation).
/// - `data`: data passes such as strings. They run on a second thread while the reference
///   index is committed, so they must not read cross references.
/// - `late`: everything above is committed. Use the `Program` API (functions, references,
///   strings, names) and the context's `add…` helpers. Plugin, type and RTTI analyzers go here.
public enum AnalysisStage: Int, Sendable, Codable, CaseIterable, Comparable {
    case seeding, disassembly, functions, data, late

    public static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }

    public var title: String {
        switch self {
        case .seeding: "Seeding"
        case .disassembly: "Disassembly"
        case .functions: "Function analysis"
        case .data: "Data"
        case .late: "Late"
        }
    }

    /// Stable name used in tool output and docs.
    public var key: String {
        switch self {
        case .seeding: "seeding"
        case .disassembly: "disassembly"
        case .functions: "functions"
        case .data: "data"
        case .late: "late"
        }
    }
}

// MARK: Options

/// The value of one analyzer option. JSON form is the plain scalar (`true`, `4`, `0.5`, `"x"`).
public enum AnalyzerOptionValue: Sendable, Hashable, Codable, CustomStringConvertible {
    case bool(Bool)
    case int(Int)
    case double(Double)
    case string(String)

    public init(from decoder: any Decoder) throws {
        let c = try decoder.singleValueContainer()
        if let b = try? c.decode(Bool.self) { self = .bool(b) }
        else if let i = try? c.decode(Int.self) { self = .int(i) }
        else if let d = try? c.decode(Double.self) { self = .double(d) }
        else { self = .string(try c.decode(String.self)) }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .bool(let b): try c.encode(b)
        case .int(let i): try c.encode(i)
        case .double(let d): try c.encode(d)
        case .string(let s): try c.encode(s)
        }
    }

    public var boolValue: Bool? { if case .bool(let b) = self { b } else { nil } }
    public var intValue: Int? {
        switch self {
        case .int(let i): i
        case .double(let d) where d == d.rounded(): Int(exactly: d)
        default: nil
        }
    }
    public var doubleValue: Double? {
        switch self {
        case .double(let d): d
        case .int(let i): Double(i)
        default: nil
        }
    }
    public var stringValue: String? { if case .string(let s) = self { s } else { nil } }

    public var description: String {
        switch self {
        case .bool(let b): String(b)
        case .int(let i): String(i)
        case .double(let d): String(d)
        case .string(let s): s
        }
    }
}

/// A typed, user-visible analyzer setting (Ghidra's analyzer options).
public struct AnalyzerOption: Sendable, Identifiable, Hashable {
    public enum Kind: String, Sendable, Codable { case bool, int, double, string, choice }
    public var id: String { key }
    public var key: String
    public var name: String
    public var summary: String
    public var kind: Kind
    public var defaultValue: AnalyzerOptionValue
    /// Inclusive bounds for `int` and `double`.
    public var range: ClosedRange<Double>?
    /// Allowed values for `choice`.
    public var choices: [String]

    public static func bool(_ key: String, _ name: String, default d: Bool, _ summary: String) -> Self {
        .init(key: key, name: name, summary: summary, kind: .bool, defaultValue: .bool(d), range: nil, choices: [])
    }
    public static func int(_ key: String, _ name: String, default d: Int, range: ClosedRange<Int>, _ summary: String) -> Self {
        .init(key: key, name: name, summary: summary, kind: .int, defaultValue: .int(d),
              range: Double(range.lowerBound)...Double(range.upperBound), choices: [])
    }
    public static func double(_ key: String, _ name: String, default d: Double, range: ClosedRange<Double>, _ summary: String) -> Self {
        .init(key: key, name: name, summary: summary, kind: .double, defaultValue: .double(d), range: range, choices: [])
    }
    public static func string(_ key: String, _ name: String, default d: String, _ summary: String) -> Self {
        .init(key: key, name: name, summary: summary, kind: .string, defaultValue: .string(d), range: nil, choices: [])
    }
    public static func choice(_ key: String, _ name: String, default d: String, _ choices: [String], _ summary: String) -> Self {
        .init(key: key, name: name, summary: summary, kind: .choice, defaultValue: .string(d), range: nil, choices: choices)
    }

    /// The value coerced to this option's kind, or an error message.
    public func validate(_ v: AnalyzerOptionValue) -> Result<AnalyzerOptionValue, SeeError> {
        func bad(_ m: String) -> Result<AnalyzerOptionValue, SeeError> { .failure(.invalidArgument(field: key, message: m)) }
        switch kind {
        case .bool:
            if let b = v.boolValue { return .success(.bool(b)) }
            if let s = v.stringValue?.lowercased(), ["true", "false", "yes", "no", "1", "0", "on", "off"].contains(s) {
                return .success(.bool(["true", "yes", "1", "on"].contains(s)))
            }
            if let i = v.intValue, i == 0 || i == 1 { return .success(.bool(i == 1)) }
            return bad("expected true or false")
        case .int:
            guard let i = v.intValue ?? v.stringValue.flatMap({ Int($0) }) else { return bad("expected an integer") }
            if let r = range, !r.contains(Double(i)) { return bad("must be between \(Int(r.lowerBound)) and \(Int(r.upperBound))") }
            return .success(.int(i))
        case .double:
            guard let d = v.doubleValue ?? v.stringValue.flatMap({ Double($0) }) else { return bad("expected a number") }
            if let r = range, !r.contains(d) { return bad("must be between \(r.lowerBound) and \(r.upperBound)") }
            return .success(.double(d))
        case .string:
            return .success(.string(v.stringValue ?? v.description))
        case .choice:
            let s = v.stringValue ?? v.description
            guard choices.contains(s) else { return bad("must be one of \(choices.joined(separator: ", "))") }
            return .success(.string(s))
        }
    }
}

// MARK: Descriptor

/// One analyzer: identity, defaults, ordering, applicability, options and its entry point.
/// Register it with `AnalyzerRegistry.register(_:)`. See docs/analysis.md.
public struct AnalyzerDescriptor: Sendable, Identifiable {
    /// Stable id, kebab-case (`"strings"`, `"cpp-rtti"`). Used in options, tools and CLI flags.
    public var id: String
    public var name: String
    public var summary: String
    public var stage: AnalysisStage
    /// Order inside the stage; lower runs first. Built-ins use multiples of 100.
    public var priority: Int
    /// Analyzers (same or earlier stage) that must run before this one when both run.
    public var after: [String]
    public var defaultEnabled: Bool
    /// Formats this analyzer applies to; nil means every format.
    public var formats: Set<BinaryFormat>?
    /// Architectures this analyzer applies to; nil means every architecture.
    public var architectures: Set<CPUArchitecture>?
    /// Extra applicability test (e.g. "has Objective-C metadata"); nil means applicable.
    public var isApplicable: (@Sendable (LoadedImage) -> Bool)?
    public var options: [AnalyzerOption]
    /// Whether the analyzer can be restricted to a selection or function. Analyzers without
    /// scope support are skipped by scoped re-runs.
    public var supportsScope: Bool
    /// The work. Check `context.isCancelled` between chunks of work.
    public var run: @Sendable (AnalysisContext) -> Void

    public init(id: String, name: String, summary: String, stage: AnalysisStage, priority: Int = 1000,
                after: [String] = [], defaultEnabled: Bool = true, formats: Set<BinaryFormat>? = nil,
                architectures: Set<CPUArchitecture>? = nil, isApplicable: (@Sendable (LoadedImage) -> Bool)? = nil,
                options: [AnalyzerOption] = [], supportsScope: Bool = false,
                run: @escaping @Sendable (AnalysisContext) -> Void) {
        self.id = id
        self.name = name
        self.summary = summary
        self.stage = stage
        self.priority = priority
        self.after = after
        self.defaultEnabled = defaultEnabled
        self.formats = formats
        self.architectures = architectures
        self.isApplicable = isApplicable
        self.options = options
        self.supportsScope = supportsScope
        self.run = run
    }

    /// Whether this analyzer can run on `image` (format, architecture and its own test).
    public func applies(to image: LoadedImage) -> Bool {
        if let formats, !formats.contains(image.format) { return false }
        if let architectures, !architectures.contains(image.architecture) { return false }
        return isApplicable?(image) ?? true
    }

    public func option(_ key: String) -> AnalyzerOption? { options.first { $0.key == key } }
}

// MARK: Registry

/// Every analyzer known to the process. Built-ins (`BuiltinAnalyzers`) are always present; other
/// modules add theirs with `register(_:)` before analysis starts (registering later only
/// affects later runs). Thread-safe.
public enum AnalyzerRegistry {
    private static let state = Mutex<[String: AnalyzerDescriptor]>(
        Dictionary(uniqueKeysWithValues: BuiltinAnalyzers.all.map { ($0.id, $0) }))
    private static let generationCounter = Atomic<Int>(0)

    /// Add an analyzer, or replace the one with the same id.
    public static func register(_ analyzer: AnalyzerDescriptor) {
        state.withLock { $0[analyzer.id] = analyzer }
        generationCounter.add(1, ordering: .relaxed)
    }

    /// Remove an analyzer (built-ins included; tests use this). Returns whether it existed.
    @discardableResult
    public static func unregister(_ id: String) -> Bool {
        let removed = state.withLock { $0.removeValue(forKey: id) } != nil
        if removed { generationCounter.add(1, ordering: .relaxed) }
        return removed
    }

    /// Bumped by every register/unregister (UIs refresh their lists from it).
    public static var generation: Int { generationCounter.load(ordering: .relaxed) }

    public static func analyzer(_ id: String) -> AnalyzerDescriptor? { state.withLock { $0[id] } }

    /// All analyzers in run order.
    public static var all: [AnalyzerDescriptor] { order(Array(state.withLock { $0.values })) }

    /// Run order: by stage, then a stable topological order of `after` edges where ties go
    /// to the lower (priority, id). A dependency on a later stage, or a cycle, is ignored.
    static func order(_ list: [AnalyzerDescriptor]) -> [AnalyzerDescriptor] {
        var out: [AnalyzerDescriptor] = []
        for stage in AnalysisStage.allCases {
            var pending = list.filter { $0.stage == stage }.sorted { ($0.priority, $0.id) < ($1.priority, $1.id) }
            let ids = Set(pending.map(\.id))
            var done = Set<String>()
            while !pending.isEmpty {
                let i = pending.firstIndex { d in d.after.allSatisfy { !ids.contains($0) || done.contains($0) } } ?? 0
                let d = pending.remove(at: i)
                done.insert(d.id)
                out.append(d)
            }
        }
        return out
    }

    /// The analyzers one run executes, in order. `only` (one-shot runs) bypasses the enabled
    /// state but not applicability; nil runs every enabled analyzer.
    public static func plan(for image: LoadedImage, options: AnalysisOptions, only: Set<String>? = nil) -> [AnalyzerDescriptor] {
        all.filter { d in
            guard d.applies(to: image) else { return false }
            if let only { return only.contains(d.id) }
            return options.isEnabled(d)
        }
    }

    /// Unknown ids in `ids`, for error messages.
    public static func unknown(_ ids: some Sequence<String>) -> [String] {
        let known = state.withLock { Set($0.keys) }
        return ids.filter { !known.contains($0) }
    }
}

// MARK: Per-project options

/// Which analyzers run and their option values. Only differences from the registry defaults
/// are stored, so new analyzers and changed defaults take effect in old projects, and ids of
/// analyzers that are not registered in this process (plugins) are kept as they are.
public struct AnalysisOptions: Sendable, Hashable, Codable {
    /// Enabled-state overrides by analyzer id.
    public var enabled: [String: Bool]
    /// Option overrides: analyzer id → option key → value.
    public var values: [String: [String: AnalyzerOptionValue]]

    public init(enabled: [String: Bool] = [:], values: [String: [String: AnalyzerOptionValue]] = [:]) {
        self.enabled = enabled
        self.values = values
    }

    public static let defaults = AnalysisOptions()

    public var isDefault: Bool { enabled.isEmpty && values.allSatisfy { $0.value.isEmpty } }

    public func isEnabled(_ d: AnalyzerDescriptor) -> Bool { enabled[d.id] ?? d.defaultEnabled }

    public func isEnabled(_ id: String) -> Bool {
        if let e = enabled[id] { return e }
        return AnalyzerRegistry.analyzer(id)?.defaultEnabled ?? false
    }

    /// The effective value of an option (the override, else the default).
    public func value(_ analyzer: String, _ key: String) -> AnalyzerOptionValue? {
        if let v = values[analyzer]?[key] { return v }
        return AnalyzerRegistry.analyzer(analyzer)?.option(key)?.defaultValue
    }

    /// Enable or disable an analyzer; storing the default removes the override.
    public mutating func setEnabled(_ id: String, _ on: Bool) {
        if let d = AnalyzerRegistry.analyzer(id), d.defaultEnabled == on { enabled.removeValue(forKey: id) } else { enabled[id] = on }
    }

    /// Set an option after validating it against the registry.
    public mutating func setValue(_ analyzer: String, _ key: String, _ value: AnalyzerOptionValue) throws(SeeError) {
        guard let d = AnalyzerRegistry.analyzer(analyzer) else {
            throw .invalidArgument(field: analyzer, message: "unknown analyzer '\(analyzer)'; see list_analyzers")
        }
        guard let opt = d.option(key) else {
            let keys = d.options.map(\.key)
            throw .invalidArgument(field: "\(analyzer).\(key)", message: "\(analyzer) has no option '\(key)'" + (keys.isEmpty ? "" : " (options: \(keys.joined(separator: ", ")))"))
        }
        let v = try opt.validate(value).get()
        if v == opt.defaultValue { values[analyzer]?.removeValue(forKey: key) } else { values[analyzer, default: [:]][key] = v }
        if values[analyzer]?.isEmpty == true { values.removeValue(forKey: analyzer) }
    }

    /// Options with exactly `ids` enabled (CLI `--analyzers`). Every registered analyzer gets
    /// an explicit state, so the result also wins when layered over other options.
    public static func only(_ ids: some Sequence<String>, base: AnalysisOptions = .defaults) -> AnalysisOptions {
        var o = base
        let set = Set(ids)
        for d in AnalyzerRegistry.all { o.enabled[d.id] = set.contains(d.id) }
        return o
    }

    /// Apply `id.key=value` (CLI `--analysis-option`).
    public mutating func apply(assignment: String) throws(SeeError) {
        guard let eq = assignment.firstIndex(of: "="), let dot = assignment[..<eq].firstIndex(of: ".") else {
            throw .invalidArgument(field: "analysis-option", message: "expected analyzer.option=value, got '\(assignment)'")
        }
        let id = String(assignment[..<dot]), key = String(assignment[assignment.index(after: dot)..<eq])
        try setValue(id, key, .string(String(assignment[assignment.index(after: eq)...])))
    }

    public func encoded() -> String {
        let e = JSONEncoder()
        e.outputFormatting = .sortedKeys
        return (try? String(decoding: e.encode(self), as: UTF8.self)) ?? "{}"
    }

    public static func decode(_ json: String) -> AnalysisOptions? {
        try? JSONDecoder().decode(AnalysisOptions.self, from: Data(json.utf8))
    }

    /// `self` layered over `base`: overrides here win (used for per-open CLI/tool overrides).
    public func layered(over base: AnalysisOptions) -> AnalysisOptions {
        var o = base
        for (k, v) in enabled { o.enabled[k] = v }
        for (a, kv) in values { for (k, v) in kv { o.values[a, default: [:]][k] = v } }
        return o
    }
}

// MARK: Scope

/// What a run covers: the whole program, or address ranges (a selection or functions).
public enum AnalysisScope: Sendable, Hashable {
    case program
    case ranges([Range<Address>])

    public var isProgram: Bool { if case .program = self { true } else { false } }

    public func contains(_ a: Address) -> Bool {
        switch self {
        case .program: true
        case .ranges(let rs): rs.contains { $0.contains(a) }
        }
    }

    func overlaps(_ f: FunctionInfo) -> Bool {
        switch self {
        case .program: return true
        case .ranges(let rs):
            return rs.contains { r in r.contains(f.address) || f.blocks.contains { $0.start < r.upperBound && r.lowerBound < $0.end } }
        }
    }

    public var ranges: [Range<Address>] {
        if case .ranges(let rs) = self { rs } else { [] }
    }
}
