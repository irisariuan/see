public import SeeCore
public import Foundation
import Synchronization

/// One change to a function's tags (the undo payload of `FunctionTags`).
public struct FunctionTagOp: Sendable, Codable, Hashable {
    public var function: Address
    /// The function's complete tag set after the op (empty removes every tag).
    public var tags: [String]
    public init(function: Address, tags: [String]) {
        self.function = function
        self.tags = tags
    }
}

/// User-defined tags on functions ("crypto", "network", "todo"): Binary Ninja's tags and IDA's
/// folders, as a flat label set per function. Edits go through the program's undo stack as
/// `Edit.external(domain: "function-tags", …)`, are persisted by `ProjectStore` (one JSON meta
/// value) and filter the navigator (`tag:crypto`), the `list_functions_by_tag` tool and the CLI.
///
/// Tags are normalised like bookmark tags: trimmed, lower-cased, spaces become dashes.
public final class FunctionTags: @unchecked Sendable {
    public static let editDomain = "function-tags"

    struct State {
        var tags: [Address: [String]] = [:]
        var revision = 0
    }
    private let state = Mutex(State())
    private let persistence = Mutex<(@Sendable (String?) -> Void)?>(nil)
    weak var program: Program?

    init(program: Program?) { self.program = program }

    /// A store without a program (tests): edits apply directly, without undo.
    public static func detached() -> FunctionTags { FunctionTags(program: nil) }

    private struct WeakEntry: @unchecked Sendable {
        weak var program: Program?
        let store: FunctionTags
    }
    private static let registry = Mutex<[ObjectIdentifier: WeakEntry]>([:])
    private static let handlerInstalled: Void = {
        Program.registerExternalEditHandler(domain: FunctionTags.editDomain) { program, payload in
            FunctionTags.forProgram(program).applyPayload(payload)
        }
    }()

    /// The store of `program`, created on first use (also installs the undo handler).
    public static func forProgram(_ program: Program) -> FunctionTags {
        _ = handlerInstalled
        return registry.withLock { r in
            if let e = r[ObjectIdentifier(program)], e.program === program { return e.store }
            r = r.filter { $0.value.program != nil }
            let s = FunctionTags(program: program)
            r[ObjectIdentifier(program)] = WeakEntry(program: program, store: s)
            return s
        }
    }

    /// The store if one exists (readers that must not create one).
    public static func existing(for program: Program) -> FunctionTags? {
        registry.withLock { r in
            guard let e = r[ObjectIdentifier(program)], e.program === program else { return nil }
            return e.store
        }
    }

    /// Normalise tags: trimmed, lower-cased, inner whitespace to dashes, empties dropped,
    /// duplicates removed, sorted.
    public static func normalize(_ tags: [String]) -> [String] {
        let cleaned = tags.map { t in
            t.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                .split(whereSeparator: { $0.isWhitespace }).joined(separator: "-")
        }
        return Array(Set(cleaned.filter { !$0.isEmpty })).sorted()
    }

    // MARK: Reading

    public var revision: Int { state.withLock { $0.revision } }
    public var isEmpty: Bool { state.withLock { $0.tags.isEmpty } }

    /// Tags of one function (sorted; empty when it has none).
    public func tags(of function: Address) -> [String] { state.withLock { $0.tags[function] ?? [] } }

    /// Every tagged function and its tags.
    public func all() -> [Address: [String]] { state.withLock { $0.tags } }

    /// Every tag in use, with how many functions carry it, by name.
    public func tagCounts() -> [(tag: String, count: Int)] {
        var counts: [String: Int] = [:]
        for tags in state.withLock({ Array($0.tags.values) }) { for t in tags { counts[t, default: 0] += 1 } }
        return counts.sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
    }

    /// Functions carrying every tag in `all` and, when `any` is non-empty, at least one of `any`;
    /// ascending by address. Each entry is a pattern: `*` matches any run of characters and `?`
    /// one character (so `crypto*` is a prefix match); an entry without wildcards matches a whole tag.
    public func functions(withAll all: [String], any: [String] = []) -> [Address] {
        let want = Self.normalize(all), some = Self.normalize(any)
        return state.withLock { s in
            s.tags.filter { _, tags in
                want.allSatisfy { p in tags.contains { Self.tag($0, matches: p) } }
                    && (some.isEmpty || tags.contains { t in some.contains { Self.tag(t, matches: $0) } })
            }.keys.sorted()
        }
    }

    /// Whether `tag` matches `pattern` (`*` = any run, `?` = one character; otherwise exact).
    public static func tag(_ tag: String, matches pattern: String) -> Bool {
        guard pattern.contains("*") || pattern.contains("?") else { return tag == pattern }
        let t = Array(tag), p = Array(pattern)
        var ti = 0, pi = 0, star = -1, mark = 0
        while ti < t.count {
            if pi < p.count, p[pi] == "?" || p[pi] == t[ti] { ti += 1; pi += 1 }
            else if pi < p.count, p[pi] == "*" { star = pi; mark = ti; pi += 1 }
            else if star >= 0 { pi = star + 1; mark += 1; ti = mark }
            else { return false }
        }
        while pi < p.count, p[pi] == "*" { pi += 1 }
        return pi == p.count
    }

    // MARK: Editing

    /// Replace a function's tags (one undoable edit). Returns the normalised tags.
    @discardableResult
    public func set(_ tags: [String], on function: Address) -> [String] {
        let t = Self.normalize(tags)
        perform([FunctionTagOp(function: function, tags: t)])
        return t
    }

    /// Add tags to several functions as one undoable edit.
    public func add(_ tags: [String], to functions: [Address]) {
        let add = Self.normalize(tags)
        guard !add.isEmpty else { return }
        perform(functions.map { FunctionTagOp(function: $0, tags: Self.normalize(self.tags(of: $0) + add)) })
    }

    /// Remove tags from several functions as one undoable edit.
    public func remove(_ tags: [String], from functions: [Address]) {
        let drop = Set(Self.normalize(tags))
        guard !drop.isEmpty else { return }
        perform(functions.map { FunctionTagOp(function: $0, tags: self.tags(of: $0).filter { !drop.contains($0) }) })
    }

    /// Rename a tag on every function that carries it (one undoable edit). Returns how many
    /// functions changed.
    @discardableResult
    public func rename(_ old: String, to new: String) -> Int {
        guard let o = Self.normalize([old]).first, let n = Self.normalize([new]).first, o != n else { return 0 }
        let ops = all().compactMap { f, tags -> FunctionTagOp? in
            guard tags.contains(o) else { return nil }
            return FunctionTagOp(function: f, tags: Self.normalize(tags.filter { $0 != o } + [n]))
        }
        perform(ops)
        return ops.count
    }

    /// Apply ops as one undoable edit (anchored at the first function).
    public func perform(_ ops: [FunctionTagOp]) {
        guard let first = ops.first else { return }
        let payload = (try? JSONEncoder().encode(ops)) ?? Data()
        if let program {
            program.apply(.external(domain: Self.editDomain, address: first.function, payload: payload))
        } else {
            _ = applyPayload(payload)
        }
    }

    func applyPayload(_ payload: Data) -> Data {
        guard let ops = try? JSONDecoder().decode([FunctionTagOp].self, from: payload) else { return payload }
        return (try? JSONEncoder().encode(applyRaw(ops))) ?? payload
    }

    @discardableResult
    func applyRaw(_ ops: [FunctionTagOp]) -> [FunctionTagOp] {
        let inverse = state.withLock { s -> [FunctionTagOp] in
            var inv: [FunctionTagOp] = []
            for op in ops {
                inv.append(FunctionTagOp(function: op.function, tags: s.tags[op.function] ?? []))
                let t = Self.normalize(op.tags)
                if t.isEmpty { s.tags.removeValue(forKey: op.function) } else { s.tags[op.function] = t }
            }
            s.revision += 1
            return inv.reversed()
        }
        persist()
        return inverse
    }

    // MARK: Persistence

    public func setPersistence(_ body: (@Sendable (String?) -> Void)?) { persistence.withLock { $0 = body } }

    private func persist() {
        guard let body = persistence.withLock({ $0 }) else { return }
        body(json())
    }

    /// The tags as JSON (`{"0x1000": ["crypto"]}`), nil when there are none.
    public func json() -> String? {
        let all = self.all()
        guard !all.isEmpty else { return nil }
        let keyed = Dictionary(uniqueKeysWithValues: all.map { ($0.key.hex, $0.value) })
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return (try? enc.encode(keyed)).map { String(decoding: $0, as: UTF8.self) }
    }

    /// Replace the contents (loading a project: no undo, not persisted back).
    public func restore(json: String?) {
        var tags: [Address: [String]] = [:]
        if let json, let keyed = try? JSONDecoder().decode([String: [String]].self, from: Data(json.utf8)) {
            for (k, v) in keyed {
                guard let a = UInt64(k.hasPrefix("0x") ? String(k.dropFirst(2)) : k, radix: 16) else { continue }
                let t = Self.normalize(v)
                if !t.isEmpty { tags[a] = t }
            }
        }
        state.withLock { s in
            s.tags = tags
            s.revision += 1
        }
    }
}
