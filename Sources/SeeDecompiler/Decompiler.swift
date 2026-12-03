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
        var includeDataFlow: Bool = false
        var deobfuscation: DeobfuscationOptions = []
    }

    public init(program: Program, backends: [any DecompilerBackend]? = nil) {
        self.program = program
        var list: [any DecompilerBackend]
        if let backends {
            list = backends
        } else {
            let ghidra = GhidraBackend(program: program)
            let native = NativeBackend(program: program)
            list = [ghidra, native, AutoBackend(native: native, ghidra: ghidra, program: program)]
        }
        // JVM / DEX images: Ghidra can't decompile their bytecode, so the managed backend leads.
        if backends == nil, program.image.managed != nil { list.insert(ManagedBackend(program: program), at: 0) }
        // .NET assemblies: IL methods go to the CIL backend (routed in `prepare`), native code as usual.
        if backends == nil, program.image.isManaged { list.append(CILBackend(program: program)) }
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
        typeObserver = DecompilerTypeHooks.observe(program) { [weak self] addrs in
            guard let self else { return }
            if let addrs { self.invalidate(addrs) } else { self.invalidateAll() }
        }
    }

    deinit {
        if let observer { program.removeObserver(observer) }
        if let typeObserver { DecompilerTypeHooks.removeObserver(typeObserver) }
    }

    private var typeObserver: Int?

    /// The native Ghidra backend, when registered (used by type tools that need a synced engine).
    public var ghidraBackend: GhidraBackend? { backends.withLock { $0["ghidra"] as? GhidraBackend } }

    // MARK: Backends

    /// Register another engine (e.g. a custom decompiler) at runtime.
    public func register(_ backend: any DecompilerBackend) { backends.withLock { $0[backend.identifier] = backend } }
    public var availableBackends: [String] { backends.withLock { $0.keys.sorted() } }
    /// Throws `.invalidArgument` unless `id` names a registered backend (nil passes: current).
    public func validateBackend(_ id: String?, field: String = "backend") throws(SeeError) {
        guard let id, !availableBackends.contains(id) else { return }
        throw .invalidArgument(field: field, message: "unknown decompiler backend '\(id)' (available: \(availableBackends.joined(separator: ", ")))")
    }
    public var backendIdentifier: String {
        get { selected.withLock { $0 } }
        set { selected.withLock { $0 = newValue } }
    }

    private let resolving = Mutex(true)
    /// Print integer constants that hold the address of a string, function or named symbol as
    /// that string literal or name (on by default, like Ghidra). Off: such addresses print as
    /// hex, string literals included where the backend says where they live. Applied when a
    /// result is returned, so toggling it needs no re-decompilation.
    public var resolvesConstants: Bool {
        get { resolving.withLock { $0 } }
        set { resolving.withLock { $0 = newValue } }
    }

    // MARK: Decompile

    public func decompile(_ address: Address, options: DecompileOptions = .init(), backend: String? = nil) throws(SeeError) -> DecompiledFunction {
        switch try prepare(address, options: options, backend: backend) {
        case .cached(let hit): return hit
        case .run(let engine, let key):
            let result = try engine.decompile(function: address, options: options)
            return finish(withOverrideNote(result, key: key), key: key, options: options)
        }
    }

    /// Async decompile for UI and agents: runs off the caller's executor and, with an async
    /// backend (Ghidra), waits for an engine without blocking a thread. Pass
    /// `options.priority = .interactive` for the function on screen so it jumps ahead of batch
    /// work. Cancelling the task while it waits for an engine throws `.engine("cancelled")`.
    @concurrent
    public func decompileAsync(_ address: Address, options: DecompileOptions = .init(), backend: String? = nil) async throws(SeeError) -> DecompiledFunction {
        switch try prepare(address, options: options, backend: backend) {
        case .cached(let hit): return hit
        case .run(let engine, let key):
            let result: DecompiledFunction
            if let asyncEngine = engine as? any AsyncDecompilerBackend {
                result = try await asyncEngine.decompileAsync(function: address, options: options)
            } else {
                result = try engine.decompile(function: address, options: options)
            }
            return finish(withOverrideNote(result, key: key), key: key, options: options)
        }
    }

    private enum Prepared {
        case cached(DecompiledFunction)
        case run(any DecompilerBackend, CacheKey)
    }

    private func prepare(_ address: Address, options: DecompileOptions, backend: String?) throws(SeeError) -> Prepared {
        // Managed .NET methods have no native function: the CIL backend takes them whatever is selected.
        if let cil = backends.withLock({ $0[CILBackend.id] }), CILBackend.methodStart(program.image, containing: address) == address {
            let key = CacheKey(address: address, backend: CILBackend.id, includeIR: options.includeIR, includeDataFlow: options.includeDataFlow)
            if let hit = cache.get(key) {
                options.progress?(.done(cached: true))
                return .cached(withConstantRepresentations(hit))
            }
            return .run(cil, key)
        }
        var id = backend ?? backendIdentifier
        // Auto on a JVM/DEX method: only the managed backend reads bytecode (Ghidra fails on it).
        if id == "auto", backends.withLock({ $0[ManagedBackend.id] }) != nil, program.image.managed?.methodIndex(at: address) != nil {
            id = ManagedBackend.id
        }
        let key = CacheKey(address: address, backend: id, includeIR: options.includeIR, includeDataFlow: options.includeDataFlow,
                           deobfuscation: options.deobfuscation)
        if let hit = cache.get(key) {
            options.progress?(.done(cached: true))
            return .cached(withConstantRepresentations(hit))
        }
        guard let engine = backends.withLock({ $0[id] }) else {
            throw .capabilityUnavailable("decompiler backend '\(id)' is not registered (available: \(availableBackends.joined(separator: ", ")))")
        }
        guard program.function(at: address) != nil else {
            if let f = program.function(containing: address) {
                throw .invalidArgument(field: "address", message: "\(address.hex) is inside \(program.label(for: f.address)) (starts at \(f.address.hex)); pass the function start")
            }
            throw .notFound("no function at \(address.hex)")
        }
        if let stub = ObjCStubs.stub(at: address, in: program.image) {
            options.progress?(.done(cached: true))
            return .cached(ObjCMessages.stubFunction(stub, name: program.name(at: address) ?? stub.name, backend: id))
        }
        // Overrides only the Ghidra engine implements (split/merge variables, union fields,
        // call-site prototypes, function flags): other backends hand this function to Ghidra.
        if id != "ghidra", let g = backends.withLock({ $0["ghidra"] }),
           DecompilerOverrideHooks.provider(for: program)?.requiresGhidra(address) == true {
            return .run(g, key)
        }
        // Deobfuscation passes run only natively: with Ghidra selected, `auto` decompiles the
        // function (native output where it works, Ghidra otherwise). Overrides that need Ghidra win.
        if id == "ghidra", !options.deobfuscation.isEmpty, let auto = backends.withLock({ $0["auto"] }),
           DecompilerOverrideHooks.provider(for: program)?.requiresGhidra(address) != true {
            return .run(auto, key)
        }
        return .run(engine, key)
    }

    /// Note on a result that a non-Ghidra backend handed to Ghidra because of overrides.
    private func withOverrideNote(_ raw: DecompiledFunction, key: CacheKey) -> DecompiledFunction {
        guard key.backend != "ghidra", raw.backend == "ghidra",
              DecompilerOverrideHooks.provider(for: program)?.requiresGhidra(key.address) == true else { return raw }
        var r = raw
        r.warnings.append("Decompiler overrides on this function need the Ghidra backend; decompiled with Ghidra instead of \(key.backend).")
        return r
    }

    private func finish(_ raw: DecompiledFunction, key: CacheKey, options: DecompileOptions) -> DecompiledFunction {
        var result = raw
        let address = key.address
        if !options.deobfuscation.isEmpty, result.deobfuscation == nil {
            result.warnings.append("Deobfuscation passes run only in the native decompiler; the \(result.backend) backend ignored them.")
        } else if !options.deobfuscation.isEmpty, key.backend == "ghidra", result.backend != "ghidra" {
            result.warnings.append("Deobfuscation passes run only in the native decompiler; decompiled with \(result.backend) instead of ghidra.")
        }
        // Dependencies: what the backend reported plus everything analysis says the function
        // touches (callees, data references), so renames invalidate exactly the right entries.
        var deps = Set(result.dependencies)
        if let f = program.function(at: address) {
            deps.formUnion(f.callees)
            for r in program.xrefs(fromFunction: f) { deps.insert(r.to) }
        }
        result.dependencies = deps.sorted()
        rewriteMessageSends(&result)
        // Native exception handling: try/catch wrappers around try regions (ExceptionPseudocode.swift).
        if let eh = program.image.exceptionTables.function(at: address) {
            ExceptionPseudocode.apply(&result, info: program.resolvedExceptionInfo(eh))
        }
        DecompilerOverrideHooks.provider(for: program)?.adjust(&result)
        DecompilerTypeHooks.provider(for: program)?.adjustOutput(&result)
        applyUserNames(&result)
        cache.set(key, result)
        options.progress?(.done(cached: false))
        dependents.withLock { d in for dep in deps { d[dep, default: []].insert(address) } }
        return withConstantRepresentations(result)
    }

    // MARK: Batches

    /// Engine slots the selected backend can use concurrently.
    private func batchWidth(_ backend: String?) -> Int {
        let width = (backends.withLock { $0[backend ?? backendIdentifier] } as? GhidraBackend)?.maxConcurrency ?? Parallel.batchWorkers
        return max(1, min(width, Parallel.batchWorkers))
    }

    /// Indices of `addresses`, largest function first (longest-processing-time-first): the
    /// slowest decompilations start early instead of becoming the tail of the batch.
    private func largestFirst(_ addresses: [Address]) -> [Int] {
        let sizes = addresses.map { program.function(at: $0)?.instructionCount ?? 0 }
        return addresses.indices.sorted { sizes[$0] != sizes[$1] ? sizes[$0] > sizes[$1] : $0 < $1 }
    }

    /// The shared batch engine: workers claim functions (largest first) from a lock-free queue
    /// and report each result as it completes. Returns when all are done or `cancelled()`.
    private func runBatch(_ addresses: [Address], options: DecompileOptions, backend: String? = nil, cancelled: @Sendable () -> Bool = { false },
                          _ deliver: (Int, Result<DecompiledFunction, SeeError>) -> Void) {
        guard !addresses.isEmpty else { return }
        let order = largestFirst(addresses)
        let queue = WorkQueue(count: order.count)
        let width = min(batchWidth(backend), order.count)
        // A Ghidra batch holds an engine per worker for its whole run: build them in parallel
        // up front (the pool otherwise grows one engine at a time).
        if (backend ?? backendIdentifier) == "ghidra" { ghidraBackend?.pool.prewarm(width) }
        Trace.interval("decompiler.batch") {
            Parallel.run(workers: width) { _ in
                while !cancelled(), let r = queue.claim() {
                    for k in r {
                        let i = order[k]
                        do throws(SeeError) { deliver(i, .success(try self.decompile(addresses[i], options: options, backend: backend))) }
                        catch { deliver(i, .failure(error)) }
                    }
                }
            }
        }
    }

    /// Decompile many functions concurrently (bounded by the backend's engine pool), largest
    /// first. Results keep input order.
    public func decompileMany(_ addresses: [Address], options: DecompileOptions = .init(), backend: String? = nil) -> [(Address, Result<DecompiledFunction, SeeError>)] {
        let slots = ResultSlots<(Address, Result<DecompiledFunction, SeeError>)>(count: addresses.count)
        runBatch(addresses, options: options, backend: backend) { i, r in slots[i] = (addresses[i], r) }
        return slots.collect()
    }

    /// Async `decompileMany`: the batch runs on dispatch worker threads (not the cooperative
    /// pool, which stays free for UI tasks). Cancelling the task stops scheduling new functions;
    /// functions not started report `.engine("cancelled")`. Results keep input order.
    @concurrent
    public func decompileManyAsync(_ addresses: [Address], options: DecompileOptions = .init(), backend: String? = nil) async -> [(Address, Result<DecompiledFunction, SeeError>)] {
        let flag = BatchCancellation()
        let slots = ResultSlots<(Address, Result<DecompiledFunction, SeeError>)>(count: addresses.count)
        await withTaskCancellationHandler {
            await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
                DispatchQueue.global(qos: Self.qos(options.priority)).async {
                    self.runBatch(addresses, options: options, backend: backend, cancelled: { flag.isCancelled }) { i, r in slots[i] = (addresses[i], r) }
                    c.resume()
                }
            }
        } onCancel: { flag.cancel() }
        return addresses.indices.map { slots[$0] ?? (addresses[$0], .failure(.engine("cancelled"))) }
    }

    /// Stream results as each function finishes (completion order), for decompile-all and
    /// progress UIs. Stops scheduling when the consumer stops iterating or its task is cancelled.
    public func decompileStream(_ addresses: [Address], options: DecompileOptions = .init(), backend: String? = nil) -> AsyncStream<(Address, Result<DecompiledFunction, SeeError>)> {
        let (stream, continuation) = AsyncStream<(Address, Result<DecompiledFunction, SeeError>)>.makeStream(bufferingPolicy: .unbounded)
        let flag = BatchCancellation()
        continuation.onTermination = { _ in flag.cancel() }
        DispatchQueue.global(qos: Self.qos(options.priority)).async {
            self.runBatch(addresses, options: options, backend: backend, cancelled: { flag.isCancelled }) { i, r in continuation.yield((addresses[i], r)) }
            continuation.finish()
        }
        return stream
    }

    /// Dispatch QoS for batch workers. Background batches still run at `.userInitiated`: lower
    /// classes are steered to efficiency cores and throttled under load, which made
    /// decompile-all ~1.5x slower in measurements. Engine priority (not QoS) is what lets
    /// interactive requests overtake a batch.
    static func qos(_ p: DecompilePriority) -> DispatchQoS.QoSClass {
        switch p {
        case .background, .normal: .userInitiated
        case .interactive: .userInteractive
        }
    }

    /// Build the backend's engines in the background (call when analysis completes).
    public func prewarm() { ghidraBackend?.prewarm() }

    /// Calls to Objective-C selector stubs become `[receiver selector:args]`.
    private func rewriteMessageSends(_ result: inout DecompiledFunction) {
        guard let f = program.function(at: result.address) else { return }
        let image = program.image
        var byName: [String: ObjCStubs.Stub] = [:]
        var byAddress: [Address: ObjCStubs.Stub] = [:]
        for c in f.callees {
            guard let s = ObjCStubs.stub(at: c, in: image) else { continue }
            byAddress[c] = s
            byName[program.name(at: c) ?? s.name] = s
        }
        guard !byAddress.isEmpty else { return }
        ObjCMessages.rewriteCalls(in: &result) { name, target in target.flatMap { byAddress[$0] } ?? byName[name] }
    }

    /// Overlay user annotations the backend does not know about: local variable renames and
    /// user names of globals. Backends stay unaware of the edit model.
    private func applyUserNames(_ result: inout DecompiledFunction) {
        let locals = program.localNames(function: result.address)
        let userNames = program.userNames()
        var occurrences: [ConstantSite: Int] = [:]
        for li in result.lines.indices {
            for ti in result.lines[li].tokens.indices {
                let t = result.lines[li].tokens[ti]
                var replacement: String?
                switch t.kind {
                case .variable, .parameter: replacement = locals[t.text]
                case .global, .label: replacement = t.target.flatMap { userNames[$0] }
                case .constant:
                    if IntegerLiteral(t.text) != nil {
                        var site = ConstantSite(backend: result.backend, instruction: t.address, literal: t.text, occurrence: 0)
                        let index = occurrences[site, default: 0]
                        occurrences[site] = index + 1
                        site.occurrence = index
                        result.lines[li].tokens[ti].constantSite = site
                    }
                default: break
                }
                if let r = replacement, r != t.text {
                    result.lines[li].tokens[ti].originalText = t.text
                    result.lines[li].tokens[ti].text = r
                }
            }
        }
        placeInlineComments(&result)
        ListingAnnotationOverlay.apply(&result, program: program)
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

    public func cached(_ address: Address, deobfuscation: DeobfuscationOptions = []) -> DecompiledFunction? {
        (cache.get(CacheKey(address: address, backend: backendIdentifier, includeIR: false, deobfuscation: deobfuscation))
            ?? cache.get(CacheKey(address: address, backend: CILBackend.id, includeIR: false))).map(withConstantRepresentations)
    }

    private func withConstantRepresentations(_ result: DecompiledFunction) -> DecompiledFunction {
        let resolved = ConstantResolution.apply(result, program: program, resolve: resolvesConstants)
        let formats = program.constantRepresentations(function: result.address)
        guard !formats.isEmpty else { return resolved }
        var rendered = resolved
        for li in rendered.lines.indices {
            for ti in rendered.lines[li].tokens.indices {
                guard let site = rendered.lines[li].tokens[ti].constantSite, let format = formats[site],
                      let text = site.displayText(as: format) else { continue }
                rendered.lines[li].tokens[ti].text = text
            }
        }
        return rendered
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

final class BatchCancellation: Sendable {
    private let flag = Atomic<Bool>(false)
    func cancel() { flag.store(true, ordering: .relaxed) }
    var isCancelled: Bool { flag.load(ordering: .relaxed) }
}

// MARK: User types (implemented by SeeTypes)

/// Supplies user types (structures, prototypes, global and variable types) to native engines.
/// Implemented by `SeeTypes.TypeArchive`; SeeDecompiler stays unaware of the type model.
public protocol DecompilerTypeProvider: AnyObject, Sendable {
    /// Bumped on every type change; part of the engine sync key.
    var typeRevision: Int { get }
    /// Push the provider's state into one engine (a `SeeSleigh.SleighEngine`). Called while the
    /// engine is borrowed, after names are mirrored, whenever the sync key changed.
    func syncTypes(into engine: AnyObject)
    /// Rewrite finished output with what the engine cannot express (e.g. `const`/`restrict`
    /// qualifiers, type-library constant names). Runs before user names are applied, so
    /// tokens still carry the backend's names.
    func adjustOutput(_ result: inout DecompiledFunction)
}

extension DecompilerTypeProvider {
    public func adjustOutput(_ result: inout DecompiledFunction) {}
}

/// Registry linking programs to their type provider, and type changes to decompiler caches.
public enum DecompilerTypeHooks {
    private struct Entry: @unchecked Sendable {
        weak var program: Program?
        weak var provider: (any DecompilerTypeProvider)?
    }
    private struct Observer: @unchecked Sendable {
        weak var program: Program?
        var body: @Sendable ([Address]?) -> Void
    }
    private static let providers = Mutex<[ObjectIdentifier: Entry]>([:])
    private static let observers = Mutex<(next: Int, all: [Int: Observer])>((0, [:]))

    public static func register(_ provider: any DecompilerTypeProvider, for program: Program) {
        providers.withLock { p in
            p = p.filter { $0.value.program != nil }
            p[ObjectIdentifier(program)] = Entry(program: program, provider: provider)
        }
    }

    public static func provider(for program: Program) -> (any DecompilerTypeProvider)? {
        providers.withLock { p in
            guard let e = p[ObjectIdentifier(program)], e.program === program else { return nil }
            return e.provider
        }
    }

    /// Observe type changes of `program`: the addresses whose decompilation is affected
    /// (dependents included by the facade), or nil when everything is.
    public static func observe(_ program: Program, _ body: @escaping @Sendable ([Address]?) -> Void) -> Int {
        observers.withLock { o in
            o.next += 1
            o.all[o.next] = Observer(program: program, body: body)
            return o.next
        }
    }

    public static func removeObserver(_ id: Int) { observers.withLock { _ = $0.all.removeValue(forKey: id) } }

    /// Called by the provider after a type edit.
    public static func typesChanged(_ program: Program, addresses: [Address]?) {
        let list = observers.withLock { o in o.all.values.filter { $0.program === program }.map(\.body) }
        for body in list { body(addresses) }
    }
}
