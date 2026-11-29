public import SeeCore
public import SeeAnalysis
import Foundation
import Synchronization

/// Facade used by the UI, CLI and MCP: selects a backend, caches results, and invalidates only
/// the functions affected by an edit (dependency index), never the whole cache.
public final class Decompiler: @unchecked Sendable {
    public let program: Program
    private let backends: Mutex<[String: any DecompilerBackend]>
    private let selected: Mutex<String>
    private let cache = LRUCache<CacheKey, DecompiledFunction>(capacity: 2048)
    /// dependency address → cached function addresses that used it
    private let dependents = Mutex<[Address: Set<Address>]>([:])
    private var observer: UUID?

    struct CacheKey: Hashable, Sendable {
        var address: Address
        var backend: String
        var includeIR: Bool
    }

    public init(program: Program, backends: [any DecompilerBackend]? = nil) {
        self.program = program
        let list = backends ?? [GhidraBackend(program: program)]
        self.backends = Mutex(Dictionary(uniqueKeysWithValues: list.map { ($0.identifier, $0) }))
        selected = Mutex(list.first?.identifier ?? "ghidra")
        observer = program.observe { [weak self] change in
            guard let self else { return }
            switch change {
            case .annotations(_, let addrs): self.invalidate(addrs)
            case .functions: self.invalidateAll()
            case .analysis(let s) where s.phase == .complete: self.invalidateAll()
            default: break
            }
        }
    }

    deinit { if let observer { program.removeObserver(observer) } }

    // MARK: Backends

    /// Register another engine (e.g. a custom decompiler) at runtime.
    public func register(_ backend: any DecompilerBackend) { backends.withLock { $0[backend.identifier] = backend } }
    public var availableBackends: [String] { backends.withLock { $0.keys.sorted() } }
    public var backendIdentifier: String {
        get { selected.withLock { $0 } }
        set { selected.withLock { $0 = newValue } }
    }

    // MARK: Decompile

    public func decompile(_ address: Address, options: DecompileOptions = .init(), backend: String? = nil) throws(SeeError) -> DecompiledFunction {
        let id = backend ?? backendIdentifier
        let key = CacheKey(address: address, backend: id, includeIR: options.includeIR)
        if let hit = cache.get(key) { options.progress?(.done(cached: true)); return hit }
        guard let engine = backends.withLock({ $0[id] }) else {
            throw .capabilityUnavailable("decompiler backend '\(id)' is not registered (available: \(availableBackends.joined(separator: ", ")))")
        }
        guard program.function(at: address) != nil else {
            if let f = program.function(containing: address) {
                throw .invalidArgument(field: "address", message: "\(address.hex) is inside \(program.label(for: f.address)) (starts at \(f.address.hex)); pass the function start")
            }
            throw .notFound("no function at \(address.hex)")
        }
        var result = try engine.decompile(function: address, options: options)
        // Dependencies: what the backend reported plus everything analysis says the function
        // touches (callees, data references), so renames invalidate exactly the right entries.
        var deps = Set(result.dependencies)
        if let f = program.function(at: address) {
            deps.formUnion(f.callees)
            for r in program.xrefs(fromFunction: f) { deps.insert(r.to) }
        }
        result.dependencies = deps.sorted()
        applyUserNames(&result)
        cache.set(key, result)
        options.progress?(.done(cached: false))
        dependents.withLock { d in for dep in deps { d[dep, default: []].insert(address) } }
        return result
    }

    /// Decompile many functions concurrently (bounded by the backend's engine pool).
    public func decompileMany(_ addresses: [Address], options: DecompileOptions = .init()) -> [(Address, Result<DecompiledFunction, SeeError>)] {
        var out = [(Address, Result<DecompiledFunction, SeeError>)?](repeating: nil, count: addresses.count)
        out.withUnsafeMutableBufferPointer { buf in
            let b = buf
            DispatchQueue.concurrentPerform(iterations: addresses.count) { i in
                do throws(SeeError) { b[i] = (addresses[i], .success(try self.decompile(addresses[i], options: options))) }
                catch { b[i] = (addresses[i], .failure(error)) }
            }
        }
        return out.compactMap { $0 }
    }

    /// Overlay user annotations the backend does not know about: local variable renames and
    /// user names of globals. Backends stay unaware of the edit model.
    private func applyUserNames(_ result: inout DecompiledFunction) {
        let locals = program.localNames(function: result.address)
        let userNames = program.userNames()
        for li in result.lines.indices {
            for ti in result.lines[li].tokens.indices {
                let t = result.lines[li].tokens[ti]
                var replacement: String?
                switch t.kind {
                case .variable, .parameter: replacement = locals[t.text]
                case .global, .label: replacement = t.target.flatMap { userNames[$0] }
                default: break
                }
                if let r = replacement, r != t.text {
                    result.lines[li].tokens[ti].originalText = t.text
                    result.lines[li].tokens[ti].text = r
                }
            }
        }
        placeInlineComments(&result)
    }

    /// Append end-of-line comments to the line that executes their instruction; when no line
    /// carries that address, use the next line after it (or the last one before it).
    private func placeInlineComments(_ result: inout DecompiledFunction) {
        guard let f = program.function(at: result.address) else { return }
        let comments = program.inlineComments().filter { program.function(containing: $0.key)?.address == f.address || $0.key == f.address }
        guard !comments.isEmpty else { return }
        let lineAddrs = result.lines.map { Set($0.tokens.compactMap(\.address)) }
        for (anchor, text) in comments.sorted(by: { $0.key < $1.key }) {
            var line = lineAddrs.firstIndex { $0.contains(anchor) }
            if line == nil {
                let after = lineAddrs.enumerated().compactMap { i, s in s.filter { $0 > anchor }.min().map { (i, $0) } }.min { $0.1 < $1.1 }
                let before = lineAddrs.enumerated().compactMap { i, s in s.filter { $0 < anchor }.max().map { (i, $0) } }.max { $0.1 < $1.1 }
                line = after?.0 ?? before?.0
            }
            guard let li = line ?? (result.lines.isEmpty ? nil : 0) else { continue }
            var tok = CodeToken(kind: .comment, text: "  // " + text.replacingOccurrences(of: "\n", with: " "), address: anchor)
            tok.inlineCommentAnchor = anchor
            result.lines[li].tokens.append(tok)
        }
    }

    public func cached(_ address: Address) -> DecompiledFunction? {
        cache.get(CacheKey(address: address, backend: backendIdentifier, includeIR: false))
    }

    // MARK: Invalidation

    public func invalidate(_ addrs: [Address]) {
        var victims = Set<Address>()
        dependents.withLock { d in
            for a in addrs {
                if let s = d.removeValue(forKey: a) { victims.formUnion(s) }
                if let f = program.function(containing: a) { victims.insert(f.address) }
            }
        }
        victims.formUnion(addrs)
        cache.removeAll { victims.contains($0.address) }
    }

    public func invalidateAll() {
        cache.removeAll()
        dependents.withLock { $0.removeAll() }
    }
}
