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
    case defineFunction(Address)
    case undefineFunction(Address)
    /// Write bytes into the image's patch overlay. The inverse writes back the previous bytes.
    case patch(Address, [UInt8])

    public var address: Address {
        switch self {
        case .rename(let a, _), .comment(let a, _), .inlineComment(let a, _), .bookmark(let a, _), .defineFunction(let a), .undefineFunction(let a), .patch(let a, _): a
        case .renameLocal(let f, _, _): f
        }
    }
}

public enum ProgramChange: Sendable {
    case analysis(AnalysisStatus)
    case annotations(revision: Int, addresses: [Address])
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
        var comments: [Address: String] = [:]
        var inlineComments: [Address: String] = [:]
        var bookmarks: [Address: BookmarkEntry] = [:]
        var localNames: [Address: [String: String]] = [:]
        var nameLookup: [String: Address]? = nil
        var revision = 0
        var annotationRevision = 0
        var status = AnalysisStatus(phase: .queued, fraction: 0, message: "queued", functionCount: 0, elapsed: 0)
        var undo: [Edit] = []
        var redo: [Edit] = []
        var observers: [UUID: @Sendable (ProgramChange) -> Void] = [:]
    }

    let state = Mutex(State())

    public init(id: String, image: LoadedImage, url: URL) {
        self.id = id
        self.image = image
        self.url = url
        let regions = image.regions.map {
            MemoryRegion(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data, dataSize: $0.dataSize, writable: $0.writable)
        }
        engines = EnginePool(languageID: image.architecture.languageID, regions: regions, owner: image)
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
        state.withLock { s in s.functionOrder.compactMap { s.functions[$0] } }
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

    func commitFunctions(_ fns: [FunctionInfo]) {
        state.withLock { s in
            for f in fns { s.functions[f.address] = f }
            Program.rebuildIndexes(&s)
            s.revision += 1
        }
        notify(.functions)
    }

    func removeFunction(_ addr: Address) {
        state.withLock { s in
            s.functions.removeValue(forKey: addr)
            Program.rebuildIndexes(&s)
            s.revision += 1
        }
        notify(.functions)
    }

    static func rebuildIndexes(_ s: inout State) {
        s.functionOrder = s.functions.keys.sorted()
        var idx: [(Address, Address, Address)] = []
        idx.reserveCapacity(s.functions.count * 4)
        for (a, f) in s.functions { for b in f.blocks { idx.append((b.start, b.end, a)) } }
        idx.sort { $0.0 < $1.0 }
        s.blockIndex = idx.map { (start: $0.0, end: $0.1, function: $0.2) }
        s.nameLookup = nil
    }

    // MARK: Cross references

    func commitXRefs(_ refs: [XRef]) {
        var to: [Address: [XRef]] = [:]
        var from: [Address: [XRef]] = [:]
        to.reserveCapacity(refs.count / 2)
        from.reserveCapacity(refs.count / 2)
        for r in refs {
            to[r.to, default: []].append(r)
            from[r.from, default: []].append(r)
        }
        state.withLock { s in
            s.xrefsTo = to
            s.xrefsFrom = from
            s.revision += 1
        }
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
            s.nameLookup = nil
        }
    }

    public func strings() -> [StringLiteral] { state.withLock { $0.strings } }
    public func string(at addr: Address) -> StringLiteral? { state.withLock { s in s.stringIndex[addr].map { s.strings[$0] } } }

    // MARK: Names

    func commitAutoNames(_ names: [Address: NamedAddress]) {
        state.withLock { s in
            s.autoNames = names
            s.nameLookup = nil
            s.revision += 1
        }
    }

    func addAutoNames(_ names: [NamedAddress]) {
        state.withLock { s in
            for n in names where s.autoNames[n.address] == nil { s.autoNames[n.address] = n }
            s.nameLookup = nil
        }
    }

    /// Effective symbol at an address (user name wins).
    public func symbol(at addr: Address) -> NamedAddress? {
        state.withLock { s in
            if let u = s.userNames[addr] {
                return NamedAddress(address: addr, name: u, displayName: u, source: .user,
                                    isFunction: s.functions[addr] != nil || s.autoNames[addr]?.isFunction == true)
            }
            if let n = s.autoNames[addr] { return n }
            if let f = s.functions[addr] {
                let n = "sub_\(String(addr, radix: 16))"
                return NamedAddress(address: addr, name: n, displayName: f.importName.map(Demangler.displayName) ?? n, source: .auto, isFunction: true)
            }
            return nil
        }
    }

    public func name(at addr: Address) -> String? { symbol(at: addr)?.displayName }

    /// "name+0x10" style label for any address (used by listings and the inspector).
    public func label(for addr: Address) -> String {
        if let n = name(at: addr) { return n }
        if let f = function(containing: addr), let n = name(at: f.address) { return "\(n)+\((addr - f.address).hex)" }
        return addr.hex
    }

    /// All named addresses (auto + user), address-ordered.
    public func allSymbols() -> [NamedAddress] {
        let addrs: [Address] = state.withLock { s in
            Array(Set(s.autoNames.keys).union(s.userNames.keys).union(s.functions.keys))
        }
        return addrs.sorted().compactMap { symbol(at: $0) }
    }

    /// Resolve an address string or symbol name.
    public func resolve(_ text: String) -> Address? {
        let t = text.trimmingCharacters(in: .whitespaces)
        if let a = AddressParser.parse(t), t.hasPrefix("0x") || t.hasPrefix("#") || image.isMapped(a) { return a }
        let lookup: [String: Address] = state.withLock { s in
            if let l = s.nameLookup { return l }
            var m: [String: Address] = [:]
            for (a, n) in s.autoNames {
                m[n.name] = a
                m[n.displayName] = m[n.displayName] ?? a
                m[Demangler.stripUnderscore(n.name)] = m[Demangler.stripUnderscore(n.name)] ?? a
            }
            for a in s.functions.keys where s.autoNames[a] == nil { m["sub_\(String(a, radix: 16))"] = a }
            for (a, n) in s.userNames { m[n] = a }
            s.nameLookup = m
            return m
        }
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
    public func userNames() -> [Address: String] { state.withLock { $0.userNames } }

    /// Apply an edit, push its inverse onto the undo stack, and return the inverse.
    @discardableResult
    public func apply(_ edit: Edit, recordUndo: Bool = true) -> Edit {
        let inverse = applyRaw(edit)
        state.withLock { s in
            if recordUndo { s.undo.append(inverse); s.redo.removeAll() }
        }
        return inverse
    }

    public var canUndo: Bool { state.withLock { !$0.undo.isEmpty } }
    public var canRedo: Bool { state.withLock { !$0.redo.isEmpty } }

    @discardableResult
    public func undo() -> Edit? {
        guard let e = state.withLock({ $0.undo.popLast() }) else { return nil }
        let inv = applyRaw(e)
        state.withLock { $0.redo.append(inv) }
        return e
    }

    @discardableResult
    public func redo() -> Edit? {
        guard let e = state.withLock({ $0.redo.popLast() }) else { return nil }
        let inv = applyRaw(e)
        state.withLock { $0.undo.append(inv) }
        return e
    }

    /// Load persisted annotations without touching undo history.
    public func restore(names: [Address: String], comments: [Address: String], bookmarks: [Address: BookmarkEntry],
                        localNames: [Address: [String: String]] = [:], inlineComments: [Address: String] = [:]) {
        let rev = state.withLock { s -> Int in
            s.userNames = names
            s.comments = comments
            s.inlineComments = inlineComments
            s.bookmarks = bookmarks
            s.localNames = localNames
            s.nameLookup = nil
            s.annotationRevision += 1
            s.revision += 1
            return s.annotationRevision
        }
        notify(.annotations(revision: rev, addresses: Array(names.keys) + Array(comments.keys)))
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
        default:
            break
        }
        let (inverse, rev) = state.withLock { s -> (Edit, Int) in
            let inv: Edit
            switch edit {
            case .rename(let a, let n):
                inv = .rename(a, s.userNames[a])
                if let n, !n.isEmpty { s.userNames[a] = n } else { s.userNames.removeValue(forKey: a) }
                s.nameLookup = nil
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
            default:
                inv = edit
            }
            s.annotationRevision += 1
            s.revision += 1
            return (inv, s.annotationRevision)
        }
        notify(.annotations(revision: rev, addresses: [edit.address]))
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
        EnginePool.resetPools(owner: image)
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
    private func reanalyze(_ fns: [FunctionInfo]) {
        let all = functions()
        let known = Set(all.map(\.address))
        let noReturn = Set(all.filter(\.isNoReturn).map(\.address))
        let image = self.image
        guard let results = try? engines.withEngine({ e in
            fns.map { Analyzer.analyzeFunction($0.address, engine: e, image: image, known: known, noReturn: noReturn) }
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
