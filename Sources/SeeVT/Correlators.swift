public import SeeCore
public import SeeAnalysis
import SeeDiff
import SeeTypes
import Foundation

/// One pair a correlator proposes.
public struct VTProposal: Sendable, Hashable {
    public var kind: VTMatchKind
    public var source: Address
    public var destination: Address
    public var correlator: VTCorrelator
    public var confidence: Double
    public var similarity: Double?
}

/// The correlators. Each is hash/bucket based (unique keys on both sides), except reference
/// propagation, which walks the neighbours of accepted matches.
enum Correlators {
    /// Pairs keys that occur exactly once on each side.
    static func unique<K: Hashable>(_ a: [(K, Address)], _ b: [(K, Address)]) -> [(Address, Address)] {
        func singles(_ xs: [(K, Address)]) -> [K: Address] {
            var count: [K: Int] = [:], at: [K: Address] = [:]
            for (k, x) in xs { count[k, default: 0] += 1; at[k] = x }
            return at.filter { count[$0.key] == 1 }
        }
        let sa = singles(a), sb = singles(b)
        return sa.compactMap { k, x in sb[k].map { (x, $0) } }.sorted { $0.0 < $1.0 }
    }

    // MARK: Functions

    static func normalFunctions(_ p: Program) -> [FunctionInfo] { p.functions().filter { $0.kind == .normal && $0.instructionCount > 0 } }

    struct BytesKey: Hashable { var hash: UInt64; var length: UInt64 }

    /// FNV-1a over the raw bytes of every block, in address order.
    static func byteHash(_ f: FunctionInfo, _ p: Program) -> BytesKey? {
        var h: UInt64 = 0xCBF2_9CE4_8422_2325
        var total: UInt64 = 0
        for b in f.blocks.sorted(by: { $0.start < $1.start }) {
            guard let bytes = p.image.bytes(at: b.start, count: Int(b.size)) else { return nil }
            for x in bytes { h = (h ^ UInt64(x)) &* 0x100_0000_01B3 }
            total += b.size
        }
        return total == 0 ? nil : BytesKey(hash: h, length: total)
    }

    static func exactBytes(_ s: Program, _ d: Program) -> [VTProposal] {
        let fs = normalFunctions(s), fd = normalFunctions(d)
        let ka = fs.compactMap { f in byteHash(f, s).map { ($0, f.address) } }
        let kb = fd.compactMap { f in byteHash(f, d).map { ($0, f.address) } }
        return unique(ka, kb).map { VTProposal(kind: .function, source: $0.0, destination: $0.1, correlator: .exactBytes, confidence: 1, similarity: 1) }
    }

    struct InsnKey: Hashable { var hash: UInt64; var count: Int }

    static func exactInstructions(_ s: Program, _ d: Program, _ fs: FunctionFingerprints, _ fd: FunctionFingerprints) -> [VTProposal] {
        let ka = normalFunctions(s).compactMap { f in fs.instructionHash(at: f.address).map { (InsnKey(hash: $0.hash, count: $0.instructions), f.address) } }
        let kb = normalFunctions(d).compactMap { f in fd.instructionHash(at: f.address).map { (InsnKey(hash: $0.hash, count: $0.instructions), f.address) } }
        return unique(ka, kb).map { VTProposal(kind: .function, source: $0.0, destination: $0.1, correlator: .exactInstructions, confidence: 0.98, similarity: 1) }
    }

    /// Whether a name is worth matching on (not an automatic `sub_`/`FUN_`/`DAT_` name).
    static func meaningful(_ n: NamedAddress) -> Bool {
        n.source != .auto && !n.name.isEmpty && !n.name.hasPrefix("sub_") && !n.name.hasPrefix("FUN_") && !n.name.hasPrefix("DAT_")
    }

    static func symbolName(_ s: Program, _ d: Program) -> [VTProposal] {
        func keys(_ p: Program) -> (functions: [(String, Address)], data: [(String, Address)]) {
            var fns: [(String, Address)] = [], data: [(String, Address)] = []
            for f in p.functions() {
                if f.kind == .importStub, let n = f.importName { fns.append(("import:" + n, f.address)); continue }
                if let n = p.symbol(at: f.address), meaningful(n) { fns.append((n.name, f.address)) }
            }
            for n in p.allSymbols() where !n.isFunction && meaningful(n) && p.function(at: n.address) == nil { data.append((n.name, n.address)) }
            return (fns, data)
        }
        let a = keys(s), b = keys(d)
        return unique(a.functions, b.functions).map { VTProposal(kind: .function, source: $0.0, destination: $0.1, correlator: .symbolName, confidence: 0.95, similarity: nil) }
            + unique(a.data, b.data).map { VTProposal(kind: .data, source: $0.0, destination: $0.1, correlator: .symbolName, confidence: 0.95, similarity: 1) }
    }

    static func dataMatch(_ s: Program, _ d: Program) -> [VTProposal] {
        func keys(_ p: Program) -> [(String, Address)] { p.strings().filter { $0.length >= 4 }.map { ("\($0.encoding.rawValue):\($0.value)", $0.address) } }
        return unique(keys(s), keys(d)).map { VTProposal(kind: .data, source: $0.0, destination: $0.1, correlator: .dataMatch, confidence: 0.9, similarity: 1) }
    }

    static func seeDiff(_ s: Program, _ d: Program) -> [VTProposal] {
        BinaryDiffer.diff(s, d).matches.compactMap { m in
            guard s.function(at: m.addressA)?.kind == .normal else { return nil } // stubs come from symbol_name
            return VTProposal(kind: .function, source: m.addressA, destination: m.addressB, correlator: .seeDiff,
                              confidence: min(0.97, m.confidence), similarity: m.similarity)
        }
    }

    // MARK: Reference propagation

    /// Call targets of `f` in call-site order.
    static func callSites(_ f: FunctionInfo, _ p: Program) -> [Address] {
        p.xrefs(fromFunction: f).filter { $0.kind == .call }.sorted { $0.from < $1.from }.map(\.to)
            .map { p.function(at: $0) != nil ? $0 : (p.function(containing: $0)?.address ?? $0) }
    }

    /// Neighbours of accepted matches. Function matches: when both functions make the same
    /// number of calls, the i-th call targets are paired; otherwise targets called exactly once
    /// from each side are paired in order. Data matches: a datum referenced from exactly one
    /// function on each side pairs those functions.
    static func referencePropagation(_ s: Program, _ d: Program, accepted: [VTMatch]) -> [VTProposal] {
        var out: [VTProposal] = []
        var seen = Set<[Address]>()
        let acceptedSources = Set(accepted.map(\.source)), acceptedDestinations = Set(accepted.map(\.destination))
        let worth = annotatedGlobals(s)
        func propose(_ a: Address, _ b: Address, _ confidence: Double) {
            guard !acceptedSources.contains(a), !acceptedDestinations.contains(b), seen.insert([a, b]).inserted,
                  s.function(at: a) != nil, d.function(at: b) != nil else { return }
            out.append(VTProposal(kind: .function, source: a, destination: b, correlator: .referencePropagation, confidence: confidence, similarity: nil))
        }
        for m in accepted {
            switch m.kind {
            case .function:
                guard let fa = s.function(at: m.source), let fb = d.function(at: m.destination) else { continue }
                let ca = callSites(fa, s), cb = callSites(fb, d)
                if ca.count == cb.count {
                    for (x, y) in zip(ca, cb) { propose(x, y, 0.75) }
                } else {
                    let oa = ca.filter { x in ca.count(where: { $0 == x }) == 1 }
                    let ob = cb.filter { y in cb.count(where: { $0 == y }) == 1 }
                    if oa.count == ob.count { for (x, y) in zip(oa, ob) { propose(x, y, 0.6) } }
                }
                out += globals(s, fa, d, fb, identical: m.similarity >= 1, worth: worth, seen: &seen,
                               acceptedSources: acceptedSources, acceptedDestinations: acceptedDestinations)
            case .data:
                let ra = Set(s.xrefs(to: m.source).compactMap { s.function(containing: $0.from)?.address })
                let rb = Set(d.xrefs(to: m.destination).compactMap { d.function(containing: $0.from)?.address })
                if ra.count == 1, rb.count == 1 { propose(ra.first!, rb.first!, 0.7) }
            }
        }
        return out
    }

    /// Source globals worth carrying: a global type, a user name, a comment or a bookmark.
    static func annotatedGlobals(_ s: Program) -> Set<Address> {
        var out = Set(TypeArchive.forProgram(s).globals().keys)
        out.formUnion(s.userNames().keys)
        out.formUnion(s.comments().keys)
        out.formUnion(s.bookmarks().map(\.address))
        return out.filter { s.function(containing: $0) == nil }
    }

    /// Data pairs from one matched function pair: a data reference at a source instruction and
    /// the data reference at the mapped destination instruction. Only annotated source globals
    /// (typed, named or commented, even with automatic names) are proposed, and only when the
    /// mapped instruction references exactly one datum.
    static func globals(_ s: Program, _ fa: FunctionInfo, _ d: Program, _ fb: FunctionInfo, identical: Bool, worth: Set<Address>,
                        seen: inout Set<[Address]>, acceptedSources: Set<Address>, acceptedDestinations: Set<Address>) -> [VTProposal] {
        let refs = s.xrefs(fromFunction: fa).filter { !$0.kind.isCode && worth.contains($0.to) && !acceptedSources.contains($0.to) }
        guard !refs.isEmpty else { return [] }
        let map = Markup.addressMap(s, fa, d, fb, identical: identical)
        var out: [VTProposal] = []
        for r in refs {
            guard let b = map(r.from) else { continue }
            let targets = Set(d.xrefs(from: b).filter { !$0.kind.isCode && d.function(containing: $0.to) == nil }.map(\.to))
            guard targets.count == 1, let t = targets.first, !acceptedDestinations.contains(t),
                  seen.insert([0, r.to, t]).inserted else { continue }
            out.append(VTProposal(kind: .data, source: r.to, destination: t, correlator: .referencePropagation, confidence: 0.75, similarity: 1))
        }
        return out
    }
}
