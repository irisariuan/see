public import SeeCore
public import SeeLoaders
public import SeeSleigh
public import Foundation
import Synchronization

/// A user edit. Every edit has an exact inverse, which drives undo/redo for the GUI and agents.
public enum Edit: Sendable, Codable, Hashable {
    case rename(Address, String?)
    case comment(Address, String?)
    /// End-of-line comment (shown after the statement in pseudocode, after the instruction in the listing).
    case inlineComment(Address, String?)
    case bookmark(Address, BookmarkEntry?)
    /// Rename a decompiler-local variable. `original` is the backend's name; nil restores it.
    case renameLocal(function: Address, original: String, name: String?)
    /// Change how a pseudocode literal is displayed. Nil restores the backend's output.
    case constantRepresentation(function: Address, site: ConstantSite, format: ConstantRepresentation?)
    case defineFunction(Address)
    case undefineFunction(Address)
    /// Write bytes into the image's patch overlay. The inverse writes back the previous bytes.
    case patch(Address, [UInt8])
    /// An edit owned by another module (e.g. SeeTypes), applied by the handler registered for
    /// `domain` (see `Program.registerExternalEditHandler`). The handler returns the inverse payload.
    case external(domain: String, address: Address, payload: Data)

    public var address: Address {
        switch self {
        case .rename(let a, _), .comment(let a, _), .inlineComment(let a, _), .bookmark(let a, _), .defineFunction(let a), .undefineFunction(let a), .patch(let a, _): a
        case .renameLocal(let f, _, _), .constantRepresentation(let f, _, _): f
        case .external(_, let a, _): a
        }
    }
}

extension LoadedImage {
    /// Context regions for engine pools (`EnginePool.context`): the image's per-address SLEIGH
    /// context (ARM `TMode`), read when each engine is created. Nil when the image has none.
    public var engineContext: (@Sendable () -> [ContextRegion])? {
        let map = processorContext
        // Always a closure: memory blocks can add context ranges after engines were set up.
        return { map.ranges.map { ContextRegion(name: $0.name, start: $0.start, end: $0.end, value: $0.value) } }
    }
}

public enum ProgramChange: Sendable {
    case analysis(AnalysisStatus)
    case annotations(revision: Int, addresses: [Address])
    case constantRepresentations(revision: Int, function: Address)
    case functions
}

/// The analysis database for one binary. Thread-safe: analysis workers write through short
/// critical sections, readers get value snapshots. Persisted annotations live in `ProjectStore`.
public final class Program: @unchecked Sendable {
    public let id: String
    public let image: LoadedImage
    public let url: URL
    /// Engines for disassembly/analysis (one per worker thread).
    public let engines: EnginePool

    struct State {
        var functions: [Address: FunctionInfo] = [:]
        var functionOrder: [Address] = []
        var blockIndex: [(start: Address, end: Address, function: Address)] = []
        var xrefsTo: [Address: [XRef]] = [:]
        var xrefsFrom: [Address: [XRef]] = [:]
        var strings: [StringLiteral] = []
        var stringIndex: [Address: Int] = [:]
        var autoNames: [Address: NamedAddress] = [:]
        var userNames: [Address: String] = [:]
        /// Names applied from a signature database (below user and symbol-table names).
        var signatureNames: [Address: String] = [:]
        var comments: [Address: String] = [:]
        var inlineComments: [Address: String] = [:]
        var bookmarks: [Address: BookmarkEntry] = [:]
        var localNames: [Address: [String: String]] = [:]
        var constantRepresentations: [Address: [ConstantSite: ConstantRepresentation]] = [:]
        var nameLookup: [String: Address]? = nil
        var nameLookupGeneration = 0
        mutating func invalidateNameLookup() {
            nameLookup = nil
            nameLookupGeneration &+= 1
        }
        var revision = 0
        var annotationRevision = 0
        var status = AnalysisStatus(phase: .queued, fraction: 0, message: "queued", functionCount: 0, elapsed: 0)
        var undo: [Edit] = []
        var redo: [Edit] = []
        /// Bumped whenever the undo or redo stack changes (persistence compares it).
        var historyRevision = 0
        var observers: [UUID: @Sendable (ProgramChange) -> Void] = [:]
    }

    let state = Mutex(State())
    /// Manually defined data ranges and user code flows (DefinedData.swift).
    let definedDataState = Mutex(DefinedDataState())
    private let functionWrites = Mutex(())
    private let nameLookupBuild = Mutex(())
    /// Analysis runs in progress, and ranges patched while any was running (they may have
    /// decoded the old bytes): re-applied by `endAnalysis()` once the last run ends.
    private let analysisRuns = Mutex<(running: Int, patched: [Range<Address>])>((0, []))

    /// An analysis run starts (`Analyzer`).
    func beginAnalysis() { analysisRuns.withLock { $0.running += 1 } }

    /// An analysis run ended: when it was the last one, functions over bytes patched during the
    /// runs are re-decoded and re-analysed.
    func endAnalysis() {
        let pending = analysisRuns.withLock { r -> [Range<Address>] in
            r.running = max(0, r.running - 1)
            guard r.running == 0 else { return [] }
            defer { r.patched = [] }
            return r.patched
        }
        if !pending.isEmpty { didPatch(pending) }
    }

    /// True while an analysis run is in progress.
    public var isAnalyzing: Bool { analysisRuns.withLock { $0.running > 0 } }

    public init(id: String, image: LoadedImage, url: URL) {
        _ = AnalysisDelta.registered // undo/redo of re-analysis (Reanalysis.swift)
        _ = MemoryMapEdits.registered // undo/redo of memory map edits (MemoryMapEdits.swift)
        self.id = id
        self.image = image
        self.url = url
        let regions = image.regions.map {
            MemoryRegion(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data, dataSize: $0.dataSize, writable: $0.writable)
        }
        engines = EnginePool(languageID: image.languageID, regions: regions, owner: image, context: image.engineContext)
    }

    // MARK: Native AArch64 decoding

    private let nativeAnalysisEnabled = Atomic<Bool>(
        ProcessInfo.processInfo.environment["SEE_NATIVE_ANALYSIS"].map { $0 != "0" } ?? true)

    /// Whether auto-analysis may decode AArch64 natively (default true; `SEE_NATIVE_ANALYSIS=0`
    /// turns it off). Output is identical either way; native decoding needs one SLEIGH engine
    /// instead of one per worker. Set before analysis starts.
    public var nativeAnalysis: Bool {
        get { nativeAnalysisEnabled.load(ordering: .relaxed) }
        set { nativeAnalysisEnabled.store(newValue, ordering: .relaxed) }
    }

    /// True when analysis decodes this image natively (see `nativeAArch64Registers`).
    public var decodesAArch64Natively: Bool {
        nativeAnalysis && image.languageID.hasPrefix("AARCH64:LE:64") && image.processorContext.isEmpty
    }

    /// The native AArch64 register table when analysis decodes natively (AArch64 little-endian
    /// 64-bit with the default SLEIGH context), built from one pooled engine on first use; nil
    /// otherwise.
    public var nativeAArch64Registers: AArch64Registers? {
        guard decodesAArch64Natively else { return nil }
        if let r = AArch64Registers.cached(image.languageID) { return r }
        return (try? engines.withEngine { AArch64Registers.shared(engine: $0) }) ?? nil
    }

    // MARK: Observation

    @discardableResult
    public func observe(_ body: @escaping @Sendable (ProgramChange) -> Void) -> UUID {
        let id = UUID()
        state.withLock { $0.observers[id] = body }
        return id
    }

    public func removeObserver(_ id: UUID) { state.withLock { _ = $0.observers.removeValue(forKey: id) } }

    func notify(_ change: ProgramChange) {
        let obs = state.withLock { Array($0.observers.values) }
        for o in obs { o(change) }
    }

    // MARK: Status

    public var status: AnalysisStatus { state.withLock { $0.status } }
    public var revision: Int { state.withLock { $0.revision } }
    public var annotationRevision: Int { state.withLock { $0.annotationRevision } }

    func setStatus(_ s: AnalysisStatus) {
        state.withLock { $0.status = s }
        notify(.analysis(s))
    }

    // MARK: Functions

    public var functionCount: Int { state.withLock { $0.functionOrder.count } }

    /// Functions in address order.
    public func functions() -> [FunctionInfo] {
        let (order, functions) = state.withLock { ($0.functionOrder, $0.functions) }
        return order.compactMap { functions[$0] }
    }

    public func function(at addr: Address) -> FunctionInfo? { state.withLock { $0.functions[addr] } }

    /// Function whose blocks contain `addr`.
    public func function(containing addr: Address) -> FunctionInfo? {
        state.withLock { s in
            if let f = s.functions[addr] { return f }
            let idx = s.blockIndex
            var lo = 0, hi = idx.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if idx[mid].start <= addr { lo = mid + 1 } else { hi = mid }
            }
            var i = lo - 1
            // Overlapping blocks are rare; scan back a little.
            var steps = 0
            while i >= 0, steps < 8 {
                if idx[i].start <= addr, addr < idx[i].end { return s.functions[idx[i].function] }
                i -= 1; steps += 1
            }
            return nil
        }
    }

    /// Instruction start containing `addr` (from analysed blocks), if known.
    public func instructionStart(containing addr: Address) -> Address? {
        guard let f = function(containing: addr) else { return nil }
        for b in f.blocks where b.start <= addr && addr < b.end {
            var a = b.start
            for l in b.lengths {
                if addr < a + UInt64(l) { return a }
                a += UInt64(l)
            }
        }
        return nil
    }

    func removeFunction(_ addr: Address) {
        updateFunctions { $0.removeValue(forKey: addr) }
    }

    /// Insert or replace functions. Incremental: only the committed functions are sorted; the
    /// address order and block index are merged in linear time outside the state lock (writers
    /// are serialised by `functionWrites`), so per-round commits during analysis stay cheap.
    func commitFunctions(_ fns: [FunctionInfo]) {
        Trace.interval("program.commitFunctions") {
            functionWrites.withLock { _ in
                // Last write wins for duplicate addresses, as with sequential dictionary stores.
                var latest: [Address: FunctionInfo] = [:]
                latest.reserveCapacity(fns.count)
                for f in fns { latest[f.address] = f }
                let (order, blockIndex, existing) = state.withLock { s in
                    (s.functionOrder, s.blockIndex, latest.keys.filter { s.functions[$0] != nil })
                }
                let replaced = Set(existing)
                let added = latest.keys.filter { !replaced.contains($0) }.sorted()
                var newBlocks: [(start: Address, end: Address, function: Address)] = []
                for f in latest.values { for b in f.blocks { newBlocks.append((b.start, b.end, f.address)) } }
                newBlocks.sort { ($0.start, $0.function) < ($1.start, $1.function) }
                var mergedOrder = Program.mergeSorted(order, added)
                var mergedBlocks = Program.mergeBlocks(replaced.isEmpty ? blockIndex : blockIndex.filter { !replaced.contains($0.function) }, newBlocks)
                state.withLock { s in
                    for (a, f) in latest { s.functions[a] = f }
                    swap(&s.functionOrder, &mergedOrder)
                    swap(&s.blockIndex, &mergedBlocks)
                    s.invalidateNameLookup()
                    s.revision += 1
                }
            }
        }
        notify(.functions)
    }

    static func mergeSorted(_ a: [Address], _ b: [Address]) -> [Address] {
        guard !b.isEmpty else { return a }
        guard !a.isEmpty else { return b }
        var out: [Address] = []
        out.reserveCapacity(a.count + b.count)
        var i = 0, j = 0
        while i < a.count, j < b.count {
            if a[i] <= b[j] { out.append(a[i]); i += 1 } else { out.append(b[j]); j += 1 }
        }
        out.append(contentsOf: a[i...])
        out.append(contentsOf: b[j...])
        return out
    }

    static func mergeBlocks(_ a: [(start: Address, end: Address, function: Address)],
                            _ b: [(start: Address, end: Address, function: Address)]) -> [(start: Address, end: Address, function: Address)] {
        guard !b.isEmpty else { return a }
        guard !a.isEmpty else { return b }
        var out: [(start: Address, end: Address, function: Address)] = []
        out.reserveCapacity(a.count + b.count)
        var i = 0, j = 0
        while i < a.count, j < b.count {
            if (a[i].start, a[i].function) <= (b[j].start, b[j].function) { out.append(a[i]); i += 1 } else { out.append(b[j]); j += 1 }
        }
        out.append(contentsOf: a[i...])
        out.append(contentsOf: b[j...])
        return out
    }

    func updateFunctions(_ update: (inout [Address: FunctionInfo]) -> Void) {
        functionWrites.withLock { _ in
            var functions = state.withLock { $0.functions }
            update(&functions)
            var order = functions.keys.sorted()
            var blocks: [(start: Address, end: Address, function: Address)] = []
            blocks.reserveCapacity(functions.count * 4)
            for (address, f) in functions {
                for block in f.blocks { blocks.append((block.start, block.end, address)) }
            }
            blocks.sort { ($0.start, $0.function) < ($1.start, $1.function) }
            state.withLock { s in
                swap(&s.functions, &functions)
                swap(&s.functionOrder, &order)
                swap(&s.blockIndex, &blocks)
                s.invalidateNameLookup()
                s.revision += 1
            }
        }
        notify(.functions)
    }

    // MARK: Cross references

    /// Replace the reference index. The two directions are built concurrently.
    func commitXRefs(_ analysisRefs: [XRef]) {
        let refs = analysisRefs + definedReferences
        let indexes = Trace.interval("program.commitXRefs") {
            Parallel.map(count: 2, workers: 2) { dir -> [Address: [XRef]] in
                Program.index(refs, byTarget: dir == 0)
            }
        }
        let to = indexes[0], from = indexes[1]
        state.withLock { s in
            s.xrefsTo = to
            s.xrefsFrom = from
            s.revision += 1
        }
    }

    /// Group `refs` by target (or source), preserving input order within each group. Large inputs are split
    /// into key partitions built concurrently (the per-reference appends dominate), then moved
    /// into one dictionary.
    static func index(_ refs: [XRef], byTarget: Bool) -> [Address: [XRef]] {
        let partitions = refs.count < 65_536 ? 1 : 8
        let parts = Parallel.map(count: partitions, workers: partitions) { p -> [Address: [XRef]] in
            var d: [Address: [XRef]] = [:]
            d.reserveCapacity(refs.count / partitions)
            for r in refs {
                let k = byTarget ? r.to : r.from
                if partitions == 1 || Int((k >> 2) & 7) == p { d[k, default: []].append(r) }
            }
            return d
        }
        guard parts.count > 1 else { return parts.first ?? [:] }
        var out: [Address: [XRef]] = [:]
        out.reserveCapacity(parts.reduce(0) { $0 + $1.count })
        for d in parts { for (k, v) in d { out[k] = v } }
        return out
    }

    public func xrefs(to addr: Address) -> [XRef] { state.withLock { ($0.xrefsTo[addr] ?? []).sorted { $0.from < $1.from } } }
    public func xrefs(from addr: Address) -> [XRef] { state.withLock { ($0.xrefsFrom[addr] ?? []).sorted { $0.to < $1.to } } }
    public var xrefCount: Int { state.withLock { $0.xrefsTo.values.reduce(0) { $0 + $1.count } } }

    /// References originating anywhere inside a function.
    public func xrefs(fromFunction f: FunctionInfo) -> [XRef] {
        state.withLock { s in
            var out: [XRef] = []
            for b in f.blocks {
                var a = b.start
                for l in b.lengths {
                    if let r = s.xrefsFrom[a] { out.append(contentsOf: r) }
                    a += UInt64(l)
                }
            }
            return out
        }
    }

    public func callers(of addr: Address) -> [Address] {
        let refs = xrefs(to: addr).filter { $0.kind == .call || $0.kind == .jump }
        var out = Set<Address>()
        for r in refs { if let f = function(containing: r.from) { out.insert(f.address) } }
        return out.sorted()
    }

    // MARK: Strings

    func commitStrings(_ strs: [StringLiteral]) {
        let sorted = strs.sorted { $0.address < $1.address }
        var idx: [Address: Int] = [:]
        idx.reserveCapacity(sorted.count)
        for (i, s) in sorted.enumerated() { idx[s.address] = i }
        state.withLock { s in
            s.strings = sorted
            s.stringIndex = idx
            s.revision += 1
            s.invalidateNameLookup()
        }
    }

    public func strings() -> [StringLiteral] { state.withLock { $0.strings } }
    public func string(at addr: Address) -> StringLiteral? { state.withLock { s in s.stringIndex[addr].map { s.strings[$0] } } }

    // MARK: Names

    func commitAutoNames(_ names: [Address: NamedAddress]) {
        state.withLock { s in
            s.autoNames = names
            s.invalidateNameLookup()
            s.revision += 1
        }
    }

    func addAutoNames(_ names: [NamedAddress]) {
        state.withLock { s in
            for n in names where s.autoNames[n.address] == nil { s.autoNames[n.address] = n }
            s.invalidateNameLookup()
        }
    }

    /// Effective symbol at an address (user name wins).
    public func symbol(at addr: Address) -> NamedAddress? {
        state.withLock { s in Program.symbol(in: s, at: addr) }
    }

    private static func symbol(in s: borrowing State, at addr: Address) -> NamedAddress? {
        if let u = s.userNames[addr] {
            return NamedAddress(address: addr, name: u, displayName: u, source: .user,
                                isFunction: s.functions[addr] != nil || s.autoNames[addr]?.isFunction == true)
        }
        if let n = s.autoNames[addr], n.source != .auto { return n }
        if let g = s.signatureNames[addr] {
            return NamedAddress(address: addr, name: g, displayName: Demangler.displayName(g), source: .signature,
                                isFunction: s.functions[addr] != nil || s.autoNames[addr]?.isFunction == true)
        }
        if let n = s.autoNames[addr] { return n }
        if let f = s.functions[addr] {
            let n = "sub_\(String(addr, radix: 16))"
            return NamedAddress(address: addr, name: n, displayName: f.importName.map(Demangler.displayName) ?? n, source: .auto, isFunction: true)
        }
        return nil
    }

    public func name(at addr: Address) -> String? { symbol(at: addr)?.displayName }

    /// `name(at:)` for many addresses under one lock acquisition (bulk readers such as the
    /// decompiler symbol mirror would otherwise contend on the state lock per address).
    public func names(at addrs: [Address]) -> [String?] {
        state.withLock { s in addrs.map { Program.symbol(in: s, at: $0)?.displayName } }
    }

    /// "name+0x10" style label for any address (used by listings and the inspector).
    public func label(for addr: Address) -> String {
        if let n = name(at: addr) { return n }
        // A function can own blocks below its entry (backward jumps, shared tails): "name-0x10".
        if let f = function(containing: addr), let n = name(at: f.address) {
            return addr >= f.address ? "\(n)+\((addr - f.address).hex)" : "\(n)-\((f.address - addr).hex)"
        }
        return addr.hex
    }

    // MARK: Bulk access for very large lists (navigator)

    /// Function entry addresses in address order. O(1): shares the program's storage.
    public func functionAddresses() -> [Address] { state.withLock { $0.functionOrder } }

    /// Every named address (auto names, user names, functions), ascending and unique, without
    /// building any names. The key copy happens under the lock; sorting happens outside it.
    public func symbolAddresses() -> [Address] {
        var all: [Address] = state.withLock { s in
            var a = [Address]()
            a.reserveCapacity(s.autoNames.count + s.userNames.count + s.functionOrder.count)
            a.append(contentsOf: s.autoNames.keys)
            a.append(contentsOf: s.userNames.keys)
            a.append(contentsOf: s.signatureNames.keys)
            a.append(contentsOf: s.functionOrder)
            return a
        }
        all.sort()
        var w = 0
        for i in all.indices where i == 0 || all[i] != all[w - 1] { all[w] = all[i]; w += 1 }
        all.removeLast(all.count - w)
        return all
    }

    /// What a list row shows for an address, without the function's blocks.
    public struct SymbolSummary: Sendable, Hashable {
        public var name: String
        public var displayName: String
        public var isFunction: Bool
        public var isImportStub: Bool
        public var isUserName: Bool
    }

    /// Summaries for a page of addresses under one lock acquisition. Nil where an address has
    /// no symbol.
    ///
    /// Only reference copies happen under the lock; names are formatted (and import names
    /// demangled) outside it, so parallel callers (list filtering) don't serialise on the lock.
    public func summaries(at addrs: some Collection<Address>) -> [SymbolSummary?] {
        let raw: [SummaryParts] = state.withLock { s in
            addrs.map { a in
                let f = s.functions[a]
                return SummaryParts(user: s.userNames[a], auto: s.autoNames[a], kind: f?.kind, importName: f?.importName)
            }
        }
        return zip(addrs, raw).map { a, r in
            let isFunction = r.kind != nil || r.auto?.isFunction == true
            let stub = r.kind == .importStub
            if let u = r.user {
                return SymbolSummary(name: u, displayName: u, isFunction: isFunction, isImportStub: stub, isUserName: true)
            }
            if let n = r.auto {
                return SymbolSummary(name: n.name, displayName: n.displayName, isFunction: n.isFunction, isImportStub: stub, isUserName: false)
            }
            guard r.kind != nil else { return nil }
            let n = "sub_\(String(a, radix: 16))"
            return SymbolSummary(name: n, displayName: r.importName.map(Demangler.displayName) ?? n, isFunction: true,
                                 isImportStub: stub, isUserName: false)
        }
    }

    private struct SummaryParts {
        var user: String?
        var auto: NamedAddress?
        var kind: FunctionInfo.Kind?
        var importName: String?
    }

    /// Number of strings found (O(1)).
    public var stringCount: Int { state.withLock { $0.strings.count } }

    /// All named addresses (auto + user), address-ordered.
    public func allSymbols() -> [NamedAddress] {
        state.withLock { s in
            let addrs = Set(s.autoNames.keys).union(s.userNames.keys).union(s.functions.keys).sorted()
            return addrs.compactMap { Program.symbol(in: s, at: $0) }
        }
    }

    /// The name → address index. Rebuilt after names change from value snapshots taken under the
    /// state lock but built outside it, so readers and edits never wait on the rebuild (only one
    /// thread rebuilds at a time; an index invalidated mid-build is used once, not stored).
    private func nameLookup() -> [String: Address] {
        if let l = state.withLock({ $0.nameLookup }) { return l }
        return nameLookupBuild.withLock { _ in
            let (cached, generation, autoNames, functionAddrs, userNames, signatureNames) = state.withLock { s in
                (s.nameLookup, s.nameLookupGeneration, s.autoNames, Array(s.functions.keys), s.userNames, s.signatureNames)
            }
            if let cached { return cached }
            var m: [String: Address] = [:]
            m.reserveCapacity(autoNames.count * 2 + functionAddrs.count)
            for (a, n) in autoNames {
                m[n.name] = a
                m[n.displayName] = m[n.displayName] ?? a
                m[Demangler.stripUnderscore(n.name)] = m[Demangler.stripUnderscore(n.name)] ?? a
            }
            for a in functionAddrs where autoNames[a] == nil { m["sub_\(String(a, radix: 16))"] = a }
            for (a, n) in signatureNames {
                m[n] = a
                m[Demangler.displayName(n)] = m[Demangler.displayName(n)] ?? a
            }
            for (a, n) in userNames { m[n] = a }
            state.withLock { s in if s.nameLookupGeneration == generation { s.nameLookup = m } }
            return m
        }
    }

    /// Resolve an address string or symbol name.
    public func resolve(_ text: String) -> Address? {
        let t = text.trimmingCharacters(in: .whitespaces)
        if let a = AddressParser.parse(t), t.hasPrefix("0x") || t.hasPrefix("#") || image.isMapped(a) { return a }
        let lookup = nameLookup()
        if let a = lookup[t] ?? lookup["_" + t] { return a }
        if let plus = t.range(of: "+"), let base = resolve(String(t[..<plus.lowerBound])),
           let off = AddressParser.parse(String(t[plus.upperBound...])) { return base + off }
        return nil
    }

    // MARK: Annotations

    public func comment(at addr: Address) -> String? { state.withLock { $0.comments[addr] } }
    public func comments() -> [Address: String] { state.withLock { $0.comments } }
    public func inlineComment(at addr: Address) -> String? { state.withLock { $0.inlineComments[addr] } }
    public func inlineComments() -> [Address: String] { state.withLock { $0.inlineComments } }
    public func bookmarks() -> [Bookmark] {
        state.withLock { $0.bookmarks.map { Bookmark(address: $0.key, note: $0.value.note, tags: $0.value.tags) }.sorted { $0.address < $1.address } }
    }
    public func bookmark(at addr: Address) -> BookmarkEntry? { state.withLock { $0.bookmarks[addr] } }
    /// All tags in use with their bookmark counts, most used first.
    public func bookmarkTags() -> [(tag: String, count: Int)] {
        let counts = state.withLock { s in s.bookmarks.values.flatMap(\.tags).reduce(into: [String: Int]()) { $0[$1, default: 0] += 1 } }
        return counts.map { ($0.key, $0.value) }.sorted { $0.count != $1.count ? $0.count > $1.count : $0.tag < $1.tag }
    }
    /// User names for decompiler locals of one function (original → new).
    public func localNames(function: Address) -> [String: String] { state.withLock { $0.localNames[function] ?? [:] } }
    public func allLocalNames() -> [Address: [String: String]] { state.withLock { $0.localNames } }
    public func constantRepresentations(function: Address) -> [ConstantSite: ConstantRepresentation] {
        state.withLock { $0.constantRepresentations[function] ?? [:] }
    }
    public func userNames() -> [Address: String] { state.withLock { $0.userNames } }

    /// Apply an edit, push its inverse onto the undo stack, and return the inverse.
    @discardableResult
    public func apply(_ edit: Edit, recordUndo: Bool = true) -> Edit {
        let inverse = applyRaw(edit)
        state.withLock { s in
            if recordUndo { s.undo.append(inverse); s.redo.removeAll(); s.historyRevision += 1 }
        }
        return inverse
    }

    /// The undo and redo stacks, oldest first (the last element is undone/redone next).
    public func history() -> (undo: [Edit], redo: [Edit], revision: Int) {
        state.withLock { ($0.undo, $0.redo, $0.historyRevision) }
    }

    /// Replace the undo and redo stacks (used when a project file is opened). Edits are not
    /// applied: the stacks must describe the annotations that were restored alongside them.
    public func restoreHistory(undo: [Edit], redo: [Edit]) {
        state.withLock { s in
            s.undo = undo
            s.redo = redo
            s.historyRevision += 1
        }
    }

    public var canUndo: Bool { state.withLock { !$0.undo.isEmpty } }
    public var canRedo: Bool { state.withLock { !$0.redo.isEmpty } }

    @discardableResult
    public func undo() -> Edit? {
        guard let e = state.withLock({ $0.undo.popLast() }) else { return nil }
        let inv = applyRaw(e)
        state.withLock { $0.redo.append(inv); $0.historyRevision += 1 }
        return e
    }

    @discardableResult
    public func redo() -> Edit? {
        guard let e = state.withLock({ $0.redo.popLast() }) else { return nil }
        let inv = applyRaw(e)
        state.withLock { $0.undo.append(inv); $0.historyRevision += 1 }
        return e
    }

    /// Load persisted annotations without touching undo history.
    public func restore(names: [Address: String], comments: [Address: String], bookmarks: [Address: BookmarkEntry],
                        localNames: [Address: [String: String]] = [:], inlineComments: [Address: String] = [:],
                        constantRepresentations: [Address: [ConstantSite: ConstantRepresentation]] = [:]) {
        let rev = state.withLock { s -> Int in
            s.userNames = names
            s.comments = comments
            s.inlineComments = inlineComments
            s.bookmarks = bookmarks
            s.localNames = localNames
            s.constantRepresentations = constantRepresentations
            s.invalidateNameLookup()
            s.annotationRevision += 1
            s.revision += 1
            return s.annotationRevision
        }
        notify(.annotations(revision: rev, addresses: Array(names.keys) + Array(comments.keys) + Array(constantRepresentations.keys)))
    }

    private func applyRaw(_ edit: Edit) -> Edit {
        switch edit {
        case .defineFunction(let a):
            let existed = function(at: a) != nil
            if !existed { Analyzer(program: self).analyzeAdditionalFunction(at: a) }
            return existed ? .defineFunction(a) : .undefineFunction(a)
        case .undefineFunction(let a):
            guard function(at: a) != nil else { return .undefineFunction(a) }
            removeFunction(a)
            return .defineFunction(a)
        case .patch(let a, let bytes):
            guard let previous = try? image.writeBytes(bytes, at: a) else { return edit }
            didPatch([a..<(a + UInt64(bytes.count))])
            return .patch(a, previous)
        case .external(let domain, let a, let payload) where domain == Program.batchEditDomain:
            // Several edits as one undo step: apply in order, inverse is the reversed inverses.
            guard let edits = try? JSONDecoder().decode([Edit].self, from: payload) else { return edit }
            let inverses = Array(edits.map { applyRaw($0) }.reversed())
            return .external(domain: domain, address: a, payload: (try? JSONEncoder().encode(inverses)) ?? payload)
        case .external(let domain, let a, let payload) where domain == Program.signatureNameDomain:
            // A name from a signature database: payload is the UTF-8 name (empty removes it).
            let name = String(decoding: payload, as: UTF8.self)
            let rev = state.withLock { s -> (Data, Int) in
                let previous = Data((s.signatureNames[a] ?? "").utf8)
                if name.isEmpty { s.signatureNames.removeValue(forKey: a) } else { s.signatureNames[a] = name }
                s.invalidateNameLookup()
                s.annotationRevision += 1
                s.revision += 1
                return (previous, s.annotationRevision)
            }
            notify(.annotations(revision: rev.1, addresses: [a]))
            return .external(domain: domain, address: a, payload: rev.0)
        case .external(let domain, let a, let payload):
            guard let handler = externalEditHandlers.withLock({ $0[domain] }) else { return edit }
            let inversePayload = handler(self, payload)
            let rev = state.withLock { s -> Int in
                s.annotationRevision += 1
                s.revision += 1
                return s.annotationRevision
            }
            notify(.annotations(revision: rev, addresses: [a]))
            return .external(domain: domain, address: a, payload: inversePayload)
        default:
            break
        }
        let (inverse, rev) = state.withLock { s -> (Edit, Int) in
            let inv: Edit
            switch edit {
            case .rename(let a, let n):
                inv = .rename(a, s.userNames[a])
                if let n, !n.isEmpty { s.userNames[a] = n } else { s.userNames.removeValue(forKey: a) }
                s.invalidateNameLookup()
            case .comment(let a, let t):
                inv = .comment(a, s.comments[a])
                if let t, !t.isEmpty { s.comments[a] = t } else { s.comments.removeValue(forKey: a) }
            case .inlineComment(let a, let t):
                inv = .inlineComment(a, s.inlineComments[a])
                if let t, !t.isEmpty { s.inlineComments[a] = t } else { s.inlineComments.removeValue(forKey: a) }
            case .bookmark(let a, let t):
                inv = .bookmark(a, s.bookmarks[a])
                if let t { s.bookmarks[a] = BookmarkEntry(note: t.note, tags: t.tags) } else { s.bookmarks.removeValue(forKey: a) }
            case .renameLocal(let f, let original, let name):
                inv = .renameLocal(function: f, original: original, name: s.localNames[f]?[original])
                if let name, !name.isEmpty, name != original { s.localNames[f, default: [:]][original] = name }
                else { s.localNames[f]?.removeValue(forKey: original) }
            case .constantRepresentation(let f, let site, let format):
                inv = .constantRepresentation(function: f, site: site, format: s.constantRepresentations[f]?[site])
                if let format { s.constantRepresentations[f, default: [:]][site] = format }
                else {
                    s.constantRepresentations[f]?.removeValue(forKey: site)
                    if s.constantRepresentations[f]?.isEmpty == true { s.constantRepresentations.removeValue(forKey: f) }
                }
            default:
                inv = edit
            }
            s.annotationRevision += 1
            s.revision += 1
            return (inv, s.annotationRevision)
        }
        if case .constantRepresentation(let function, _, _) = edit {
            notify(.constantRepresentations(revision: rev, function: function))
        } else {
            notify(.annotations(revision: rev, addresses: [edit.address]))
        }
        return inverse
    }

    // MARK: Disassembly

    /// Decode a single instruction (text + p-code) using a pooled engine.
    public func instruction(at addr: Address) -> Instruction? {
        try? engines.withEngine { $0.decode(at: addr, text: true, pcode: true) }
    }

    /// Decode a run of instructions with one engine borrow.
    public func instructions(at addrs: [Address]) -> [Instruction?] {
        (try? engines.withEngine { e in addrs.map { e.decode(at: $0, text: true, pcode: false) } }) ?? addrs.map { _ in nil }
    }

    /// Instructions of a function in address order.
    public func disassemble(function f: FunctionInfo) -> [Instruction] {
        let addrs = f.blocks.sorted { $0.start < $1.start }.flatMap(\.instructionAddresses)
        return instructions(at: addrs).compactMap { $0 }
    }

    // MARK: Patching

    /// Patch bytes at `addr` (undoable). Validates the range first; affected functions are
    /// re-analysed, engines and decompiler caches see the new bytes, and observers are notified.
    @discardableResult
    public func patch(_ bytes: [UInt8], at addr: Address, recordUndo: Bool = true) throws(SeeError) -> Edit {
        guard !bytes.isEmpty else { throw .invalidArgument(field: "bytes", message: "no bytes to write") }
        guard image.bytes(at: addr, count: bytes.count) != nil else {
            throw .invalidArgument(field: "address", message: "\(addr.hex)+\(bytes.count) is not file-backed memory of a single segment")
        }
        return apply(.patch(addr, bytes), recordUndo: recordUndo)
    }

    /// Re-apply persisted patches without touching undo history. A patch is skipped when the
    /// image no longer holds its original bytes (the binary changed). Returns the skipped ones.
    @discardableResult
    public func restorePatches(_ patches: [BytePatch]) -> [BytePatch] {
        var skipped: [BytePatch] = []
        var ranges: [Range<Address>] = []
        for p in patches {
            guard p.original.count == p.patched.count, image.originalBytes(at: p.address, count: p.count) == p.original,
                  (try? image.writeBytes(p.patched, at: p.address)) != nil else { skipped.append(p); continue }
            ranges.append(p.range)
        }
        if !ranges.isEmpty { didPatch(ranges) }
        return skipped
    }

    /// Bytes changed: drop cached engine state, re-analyse affected functions, notify.
    func didPatch(_ ranges: [Range<Address>]) {
        // Keep the engines; they forget their cached parses of the patched bytes.
        EnginePool.invalidatePools(owner: image, ranges: ranges)
        // A running analysis may have decoded the old bytes: redo these ranges when it ends.
        analysisRuns.withLock { if $0.running > 0 { $0.patched += ranges } }
        let affected: [FunctionInfo] = state.withLock { s in
            var out: [Address: FunctionInfo] = [:]
            for r in ranges {
                for b in s.blockIndex where b.start < r.upperBound && r.lowerBound < b.end {
                    if let f = s.functions[b.function], f.kind == .normal { out[f.address] = f }
                }
            }
            return Array(out.values)
        }
        if !affected.isEmpty { reanalyze(affected) }
        rescanStrings(around: ranges)
        let rev = state.withLock { s -> Int in
            s.annotationRevision += 1
            s.revision += 1
            return s.annotationRevision
        }
        // `.functions` makes the decompiler drop its cache (patched data can feed any function);
        // `.annotations` makes views reload the listing and pseudocode.
        notify(.functions)
        notify(.annotations(revision: rev, addresses: ranges.map(\.lowerBound) + affected.map(\.address)))
    }

    /// Re-run recursive descent for functions whose bytes changed and replace their references.
    func reanalyze(_ fns: [FunctionInfo]) {
        let all = functions()
        let known = Set(all.map(\.address))
        let noReturn = Set(all.filter(\.isNoReturn).map(\.address))
        let image = self.image
        let data = definedData
        guard let results = try? engines.withEngine({ e in
            fns.map { Analyzer.analyzeFunction($0.address, engine: e, image: image, known: known, noReturn: noReturn, data: data) }
        }) else { return }
        var updated: [FunctionInfo] = []
        var oldSites = Set<Address>()
        var newRefs: [XRef] = []
        for (old, r) in zip(fns, results) {
            var f = r.function
            f.isNoReturn = old.isNoReturn
            updated.append(f)
            for b in old.blocks { oldSites.formUnion(b.instructionAddresses) }
            newRefs.append(contentsOf: r.refs)
        }
        state.withLock { s in
            for site in oldSites {
                guard let refs = s.xrefsFrom.removeValue(forKey: site) else { continue }
                for r in refs {
                    s.xrefsTo[r.to]?.removeAll { $0.from == site }
                    if s.xrefsTo[r.to]?.isEmpty == true { s.xrefsTo.removeValue(forKey: r.to) }
                }
            }
            for r in newRefs {
                s.xrefsFrom[r.from, default: []].append(r)
                s.xrefsTo[r.to, default: []].append(r)
            }
        }
        commitFunctions(updated)
    }
}

// MARK: External edits (owned by other modules, e.g. SeeTypes)

/// Applies an external edit's payload to a program and returns the inverse payload.
public typealias ExternalEditHandler = @Sendable (_ program: Program, _ payload: Data) -> Data

private let externalEditHandlers = Mutex<[String: ExternalEditHandler]>([:])

extension Program {
    /// Register the handler for `Edit.external(domain:…)`. Edits of that domain then share the
    /// program's undo/redo stack (GUI, CLI and agent `undo` tools) like built-in edits.
    public static func registerExternalEditHandler(domain: String, _ handler: @escaping ExternalEditHandler) {
        externalEditHandlers.withLock { $0[domain] = handler }
    }

    /// Domain of a batch edit: a JSON `[Edit]` payload applied in order as one undo step.
    public static let batchEditDomain = "batch"

    /// Domain of a signature-database name (`SymbolSource.signature`): payload is the UTF-8
    /// name, empty to remove. Signature names rank below user and symbol-table names.
    public static let signatureNameDomain = "signature_name"

    /// Undoable edit that sets (or with nil removes) the signature name of `address`.
    public static func signatureName(_ address: Address, _ name: String?) -> Edit {
        .external(domain: signatureNameDomain, address: address, payload: Data((name ?? "").utf8))
    }

    /// Every signature-database name, by address.
    public func signatureNames() -> [Address: String] { state.withLock { $0.signatureNames } }

    /// Load persisted signature names without touching undo history.
    public func restoreSignatureNames(_ names: [Address: String]) {
        let rev = state.withLock { s -> Int in
            s.signatureNames = names
            s.invalidateNameLookup()
            s.annotationRevision += 1
            s.revision += 1
            return s.annotationRevision
        }
        notify(.annotations(revision: rev, addresses: Array(names.keys)))
    }

    /// Apply `edits` as a single undo step (e.g. a Version Tracking markup transfer). Returns
    /// the inverse, or nil when `edits` is empty.
    @discardableResult
    public func applyBatch(_ edits: [Edit], anchor: Address, recordUndo: Bool = true) -> Edit? {
        guard !edits.isEmpty, let payload = try? JSONEncoder().encode(edits) else { return nil }
        return apply(.external(domain: Program.batchEditDomain, address: anchor, payload: payload), recordUndo: recordUndo)
    }
}
