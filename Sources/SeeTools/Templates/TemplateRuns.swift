public import SeeCore
public import SeeAnalysis
public import Foundation
import Synchronization

/// The last result of each template run on a program, kept in the project (`ProjectStore`, one
/// JSON meta value) so the template panel shows the tree again after it closes or the project
/// reopens, and `run_template` can return it with `saved: true`.
public final class TemplateRuns: @unchecked Sendable {
    public struct Run: Sendable, Codable {
        public var template: String
        public var scope: BinaryTemplateInfo.Scope
        /// Address of offset 0 (memory scope).
        public var start: Address?
        public var result: TemplateResult
        public var date: Date

        public init(template: String, scope: BinaryTemplateInfo.Scope, start: Address?, result: TemplateResult, date: Date = Date()) {
            self.template = template
            self.scope = scope
            self.start = start
            self.result = result
            self.date = date
        }
    }

    /// Runs with more fields than this are not saved (the project would grow too much).
    public static let maxSavedFields = 50_000
    /// Runs kept per program (the most recent ones).
    public static let maxRuns = 16

    private let runs = Mutex<[String: Run]>([:])
    private let persistence = Mutex<(@Sendable (String?) -> Void)?>(nil)

    init() {}

    private struct WeakEntry: @unchecked Sendable {
        weak var program: Program?
        let store: TemplateRuns
    }
    private static let registry = Mutex<[ObjectIdentifier: WeakEntry]>([:])

    public static func forProgram(_ program: Program) -> TemplateRuns {
        registry.withLock { r in
            if let e = r[ObjectIdentifier(program)], e.program === program { return e.store }
            r = r.filter { $0.value.program != nil }
            let s = TemplateRuns()
            r[ObjectIdentifier(program)] = WeakEntry(program: program, store: s)
            return s
        }
    }

    /// The saved run of `template`, if any.
    public func run(named template: String) -> Run? { runs.withLock { $0[template] } }

    /// Every saved run, newest first.
    public func all() -> [Run] { runs.withLock { Array($0.values) }.sorted { $0.date > $1.date } }

    /// Save a run (replacing the template's previous one). Returns false when it is too big.
    @discardableResult
    public func record(_ run: Run) -> Bool {
        guard run.result.allFields.count <= Self.maxSavedFields else { return false }
        runs.withLock { r in
            r[run.template] = run
            if r.count > Self.maxRuns, let oldest = r.values.min(by: { $0.date < $1.date }) { r.removeValue(forKey: oldest.template) }
        }
        persist()
        return true
    }

    public func remove(_ template: String) {
        runs.withLock { _ = $0.removeValue(forKey: template) }
        persist()
    }

    // MARK: Persistence

    public func setPersistence(_ body: (@Sendable (String?) -> Void)?) { persistence.withLock { $0 = body } }

    private func persist() {
        guard let body = persistence.withLock({ $0 }) else { return }
        body(json())
    }

    public func json() -> String? {
        let all = runs.withLock { $0 }
        guard !all.isEmpty else { return nil }
        return (try? JSONEncoder().encode(all)).map { String(decoding: $0, as: UTF8.self) }
    }

    /// Replace the contents (loading a project; not persisted back).
    public func restore(json: String?) {
        let decoded = json.flatMap { try? JSONDecoder().decode([String: Run].self, from: Data($0.utf8)) } ?? [:]
        runs.withLock { $0 = decoded }
    }
}
