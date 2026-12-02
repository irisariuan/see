public import SeeCore
import SeeSleigh
import Foundation
import Synchronization

// The analysis-side half of manual code/data definition (Ghidra's listing "data" and
// "instruction" units, IDA's C/D/U). SeeAnalysis only knows *where* defined data lives and the
// references it makes; what the data is (its type, strings, struct layout) lives in SeeTypes
// (`DataItems`), which drives these entry points from its undoable edits.
//
// Analysis respects defined data: recursive descent never decodes an instruction that starts in
// a defined range, and never follows a branch into one. User code flows are recursive-descent
// regions defined with `define_code` without creating a function (IDA's "C"); they show as
// instructions in the listing and contribute references like functions do.

/// Sorted, non-overlapping address ranges of defined data. Value type: analysis workers take
/// a snapshot once per batch.
public struct DefinedDataIndex: Sendable, Hashable {
    private(set) var starts: [Address] = []
    private(set) var ends: [Address] = []

    public static let empty = DefinedDataIndex()
    public init() {}

    public var isEmpty: Bool { starts.isEmpty }
    public var count: Int { starts.count }
    public var ranges: [Range<Address>] { zip(starts, ends).map { $0..<$1 } }

    /// Index of the last range starting at or before `a`, or -1.
    private func floorIndex(_ a: Address) -> Int {
        var lo = 0, hi = starts.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if starts[mid] <= a { lo = mid + 1 } else { hi = mid }
        }
        return lo - 1
    }

    @inline(__always)
    public func contains(_ a: Address) -> Bool {
        guard !starts.isEmpty else { return false }
        let i = floorIndex(a)
        return i >= 0 && a < ends[i]
    }

    public func range(containing a: Address) -> Range<Address>? {
        let i = floorIndex(a)
        return i >= 0 && a < ends[i] ? starts[i]..<ends[i] : nil
    }

    /// Ranges intersecting `r`, in address order.
    public func overlapping(_ r: Range<Address>) -> [Range<Address>] {
        guard !starts.isEmpty, !r.isEmpty else { return [] }
        var i = max(0, floorIndex(r.lowerBound))
        var out: [Range<Address>] = []
        while i < starts.count, starts[i] < r.upperBound {
            if ends[i] > r.lowerBound { out.append(starts[i]..<ends[i]) }
            i += 1
        }
        return out
    }

    /// Replace whatever overlaps `r` with `r`.
    mutating func insert(_ r: Range<Address>) {
        guard !r.isEmpty else { return }
        remove(overlapping: r)
        let i = floorIndex(r.lowerBound) + 1
        starts.insert(r.lowerBound, at: i)
        ends.insert(r.upperBound, at: i)
    }

    /// Remove every range intersecting `r`.
    mutating func remove(overlapping r: Range<Address>) {
        for x in overlapping(r) { remove(startingAt: x.lowerBound) }
    }

    mutating func remove(startingAt a: Address) {
        let i = floorIndex(a)
        guard i >= 0, starts[i] == a else { return }
        starts.remove(at: i)
        ends.remove(at: i)
    }
}

/// One defined data range as SeeAnalysis sees it: its extent and the references it makes
/// (pointer-typed values inside it).
public struct DefinedDataRange: Sendable, Hashable {
    public var range: Range<Address>
    public var references: [XRef]
    public init(range: Range<Address>, references: [XRef] = []) {
        self.range = range
        self.references = references
    }
}

/// A recursive-descent region defined by the user without creating a function.
public struct UserCodeFlow: Sendable, Hashable {
    public var entry: Address
    public var blocks: [BasicBlock]
    public var references: [XRef]
    public var lowAddress: Address { blocks.map(\.start).min() ?? entry }
    public var highAddress: Address { blocks.map(\.end).max() ?? entry }
    public var instructionCount: Int { blocks.reduce(0) { $0 + $1.instructionCount } }
}

struct DefinedDataState: Sendable {
    var index = DefinedDataIndex()
    /// References made by each defined range, keyed by range start.
    var references: [Address: [XRef]] = [:]
    var codeFlows: [Address: UserCodeFlow] = [:]

    var allReferences: [XRef] {
        references.keys.sorted().flatMap { references[$0]! } + codeFlows.keys.sorted().flatMap { codeFlows[$0]!.references }
    }
}

extension Program {
    // MARK: Defined data

    /// Snapshot of the defined data ranges (analysis reads this once per batch).
    public var definedData: DefinedDataIndex { definedDataState.withLock { $0.index } }

    public func isDefinedData(_ a: Address) -> Bool { definedDataState.withLock { $0.index.contains(a) } }

    /// Replace defined ranges: every range starting at an address in `removing` goes, then
    /// `adding` is inserted (replacing anything it overlaps). References made by the ranges are
    /// swapped in the xref index, functions whose blocks overlap a changed range are re-run with
    /// the new ranges, and observers get `.functions` (the listing and decompiler refresh).
    public func updateDefinedData(removing: [Address], adding: [DefinedDataRange]) {
        let (changed, oldRefs, newRefs) = definedDataState.withLock { d -> ([Range<Address>], [XRef], [XRef]) in
            var changed: [Range<Address>] = []
            var old: [XRef] = []
            for a in removing {
                if let r = d.index.range(containing: a), r.lowerBound == a { changed.append(r) }
                d.index.remove(startingAt: a)
                old += d.references.removeValue(forKey: a) ?? []
            }
            var new: [XRef] = []
            for item in adding {
                for r in d.index.overlapping(item.range) {
                    changed.append(r)
                    old += d.references.removeValue(forKey: r.lowerBound) ?? []
                }
                d.index.insert(item.range)
                changed.append(item.range)
                if !item.references.isEmpty { d.references[item.range.lowerBound] = item.references }
                new += item.references
            }
            return (changed, old, new)
        }
        replaceReferences(removing: oldRefs, adding: newRefs)
        reanalyzeFunctions(overlapping: changed)
        notify(.functions)
    }

    /// Restore defined ranges (project load). No reanalysis: analysis has not run yet or runs
    /// over the index afterwards.
    public func restoreDefinedData(_ ranges: [DefinedDataRange]) {
        let refs = definedDataState.withLock { d -> [XRef] in
            var out: [XRef] = []
            for item in ranges {
                d.index.insert(item.range)
                if !item.references.isEmpty { d.references[item.range.lowerBound] = item.references }
                out += item.references
            }
            return out
        }
        replaceReferences(removing: [], adding: refs)
    }

    // MARK: User code flows

    public func userCodeFlows() -> [UserCodeFlow] {
        definedDataState.withLock { $0.codeFlows.values.sorted { $0.entry < $1.entry } }
    }

    public func userCodeFlow(at entry: Address) -> UserCodeFlow? { definedDataState.withLock { $0.codeFlows[entry] } }

    /// The user code flow whose blocks contain `a`.
    public func userCodeFlow(containing a: Address) -> UserCodeFlow? {
        definedDataState.withLock { d in
            d.codeFlows.values.first { f in f.blocks.contains { $0.start <= a && a < $0.end } }
        }
    }

    /// Instruction start containing `a` in a function or a user code flow.
    public func codeInstructionStart(containing a: Address) -> Address? {
        if let s = instructionStart(containing: a) { return s }
        guard let f = userCodeFlow(containing: a) else { return nil }
        for b in f.blocks where b.start <= a && a < b.end {
            var x = b.start
            for l in b.lengths {
                if a < x + UInt64(l) { return x }
                x += UInt64(l)
            }
        }
        return nil
    }

    /// Run recursive descent from `entry` and keep the result as a user code flow (true), or
    /// drop the flow at `entry` (false). Returns whether a flow existed before.
    @discardableResult
    public func setUserCodeFlow(at entry: Address, defined: Bool) -> Bool {
        let existed = userCodeFlow(at: entry) != nil
        if existed {
            let old = definedDataState.withLock { $0.codeFlows.removeValue(forKey: entry) }
            replaceReferences(removing: old?.references ?? [], adding: [])
        }
        // Code a function already covers needs no flow of its own.
        if defined, function(containing: entry) == nil, let flow = decodeCodeFlow(at: entry) {
            definedDataState.withLock { $0.codeFlows[entry] = flow }
            replaceReferences(removing: [], adding: flow.references)
        }
        notify(.functions)
        return existed
    }

    /// Recursive descent from `entry` with the current functions and defined data, without
    /// committing anything.
    public func decodeCodeFlow(at entry: Address) -> UserCodeFlow? {
        guard image.isExecutable(entry), !isDefinedData(entry) else { return nil }
        let all = functions()
        let known = Set(all.map(\.address))
        let noReturn = Set(all.filter(\.isNoReturn).map(\.address))
        let image = self.image
        let data = definedData
        guard let r = try? engines.withEngine({ e in
            Analyzer.analyzeFunction(entry, engine: e, image: image, known: known, noReturn: noReturn, data: data)
        }), !r.function.blocks.isEmpty else { return nil }
        return UserCodeFlow(entry: entry, blocks: r.function.blocks, references: r.refs)
    }

    // MARK: Functions without undo bookkeeping (data-item edits carry their own inverse)

    /// Create and analyse a function at `a` (no undo entry). Returns whether one existed.
    @discardableResult
    public func defineFunctionWithoutUndo(at a: Address) -> Bool {
        if function(at: a) != nil { return true }
        Analyzer(program: self).analyzeAdditionalFunction(at: a)
        return false
    }

    /// Remove the function at `a` (no undo entry). Returns whether one existed.
    @discardableResult
    public func undefineFunctionWithoutUndo(at a: Address) -> Bool {
        guard function(at: a) != nil else { return false }
        removeFunction(a)
        return true
    }

    /// References from defined data and user code flows (merged into every xref commit).
    var definedReferences: [XRef] { definedDataState.withLock { $0.allReferences } }

    // MARK: Helpers

    private func replaceReferences(removing old: [XRef], adding new: [XRef]) {
        guard !old.isEmpty || !new.isEmpty else { return }
        state.withLock { s in
            for r in old {
                if let i = s.xrefsFrom[r.from]?.firstIndex(of: r) { s.xrefsFrom[r.from]!.remove(at: i) }
                if s.xrefsFrom[r.from]?.isEmpty == true { s.xrefsFrom.removeValue(forKey: r.from) }
                if let i = s.xrefsTo[r.to]?.firstIndex(of: r) { s.xrefsTo[r.to]!.remove(at: i) }
                if s.xrefsTo[r.to]?.isEmpty == true { s.xrefsTo.removeValue(forKey: r.to) }
            }
            for r in new {
                s.xrefsFrom[r.from, default: []].append(r)
                s.xrefsTo[r.to, default: []].append(r)
            }
            s.revision += 1
        }
    }

    private func reanalyzeFunctions(overlapping ranges: [Range<Address>]) {
        guard !ranges.isEmpty else { return }
        let affected: [FunctionInfo] = state.withLock { s in
            var out: [Address: FunctionInfo] = [:]
            for r in ranges {
                // A block ending right where the range starts may continue into it once it is gone.
                for b in s.blockIndex where b.start < r.upperBound && r.lowerBound <= b.end {
                    if let f = s.functions[b.function], f.kind == .normal { out[f.address] = f }
                }
            }
            return out.values.sorted { $0.address < $1.address }
        }
        if !affected.isEmpty { reanalyze(affected) }
        // Code flows overlapping the change are decoded again too.
        let flows = definedDataState.withLock { d in
            d.codeFlows.values.filter { f in ranges.contains { r in f.blocks.contains { $0.start < r.upperBound && r.lowerBound < $0.end } } }
        }
        for f in flows {
            let old = definedDataState.withLock { $0.codeFlows.removeValue(forKey: f.entry) }
            replaceReferences(removing: old?.references ?? [], adding: [])
            if let n = decodeCodeFlow(at: f.entry) {
                definedDataState.withLock { $0.codeFlows[f.entry] = n }
                replaceReferences(removing: [], adding: n.references)
            }
        }
    }
}

extension XRef {
    /// A data reference made by a pointer stored at `from` (defined data items).
    public static func pointer(from: Address, to: Address) -> XRef { XRef(from: from, to: to, kind: .pointer) }
}
