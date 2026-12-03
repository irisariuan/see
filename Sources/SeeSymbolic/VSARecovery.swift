public import SeeCore
public import SeeAnalysis

/// The CFG a function has once value-set analysis resolved its indirect jumps: targets the
/// recursive descent never reached are disassembled, blocks entered mid-way are split, and the
/// analysis runs again on the larger CFG until no new target turns up.
public struct RecoveredFunction: Sendable {
    /// The function with the grown CFG (same entry).
    public var function: FunctionInfo
    /// The value-set result over the final CFG.
    public var result: ValueSetResult
    /// Blocks that were not in the original function, ascending.
    public var addedBlocks: [Address]
    /// Indirect-call targets that are code but not yet functions.
    public var newFunctions: [Address]
    /// References found while disassembling the new blocks.
    public var references: [XRef]
    /// Analysis rounds run.
    public var rounds: Int
}

extension ValueSetAnalysis {
    /// Analyse `f`, follow resolved indirect-jump targets that the CFG lacks, and repeat (at most
    /// `maxRounds` times).
    public func analyzeRecovering(_ f: FunctionInfo, options: ValueSetOptions = .init(), maxRounds: Int = 4) -> RecoveredFunction {
        var fn = f
        var result = analyze(fn, options: options)
        var refs: [XRef] = []
        var rounds = 1
        let original = Set(f.blocks.map(\.start))
        while rounds < maxRounds {
            let starts = Set(fn.blocks.map(\.start))
            var extraSucc: [Address: [Address]] = [:]
            var newRoots: [Address] = []
            for res in result.resolutions where res.kind == .jump && res.resolved {
                for t in res.targets {
                    // A jump to another function's entry is a tail call, not part of this CFG.
                    if t != fn.address, program.function(at: t) != nil { continue }
                    extraSucc[res.site, default: []].append(t)
                    if !starts.contains(t) { newRoots.append(t) }
                }
            }
            // Blocks already listing every target as a successor need nothing.
            let missing = extraSucc.contains { site, ts in
                guard let b = fn.blocks.first(where: { site >= $0.start && site < $0.end }) else { return false }
                return !Set(ts).isSubset(of: Set(b.successors))
            }
            if newRoots.isEmpty && !missing { break }
            var added: [BasicBlock] = []
            for t in Set(newRoots).sorted() where !fn.blocks.contains(where: { t >= $0.start && t < $0.end }) {
                guard let flow = program.decodeCodeFlow(at: t) else { continue }
                added += flow.blocks
                refs += flow.references
            }
            fn.blocks = Self.mergeBlocks(fn.blocks, added, splitAt: Set(newRoots), extraSuccessors: extraSucc)
            fn.hasIndirectJumps = true
            result = analyze(fn, options: options)
            rounds += 1
        }
        let have = Set(fn.blocks.map(\.start))
        let inside = { (a: Address) in have.contains(a) || fn.blocks.contains { a >= $0.start && a < $0.end } }
        refs = refs.filter { inside($0.from) }
        let newFunctions = result.resolutions.filter { $0.kind == .call && $0.resolved }
            .flatMap(\.targets).filter { program.function(at: $0) == nil && program.image.isExecutable($0) }
        return RecoveredFunction(function: fn, result: result, addedBlocks: have.subtracting(original).sorted(),
                                 newFunctions: Array(Set(newFunctions)).sorted(), references: refs, rounds: rounds)
    }

    /// Write a recovered CFG back: the function's blocks, the references found in new blocks and
    /// to resolved targets, and functions at new indirect-call targets.
    @discardableResult
    public static func commit(_ r: RecoveredFunction, to program: Program) -> Int {
        var n = 0
        if !r.addedBlocks.isEmpty || program.function(at: r.function.address)?.blocks != r.function.blocks {
            if program.replaceFunctionBlocks(r.function.address, blocks: r.function.blocks, references: r.references) { n += r.addedBlocks.count }
        }
        program.addXRefs(references(r.result))
        for t in r.newFunctions where !program.defineFunctionWithoutUndo(at: t) { n += 1 }
        return n
    }

    /// Union of two block lists with instruction-level splitting: every block start (old, new,
    /// and `splitAt`) begins a block; a block ends where its source block ended (keeping that
    /// block's successors plus `extraSuccessors` of its last instruction) or where another block
    /// begins (falling through to it).
    static func mergeBlocks(_ old: [BasicBlock], _ new: [BasicBlock], splitAt: Set<Address>,
                            extraSuccessors: [Address: [Address]]) -> [BasicBlock] {
        var length: [Address: UInt8] = [:]
        var endSucc: [Address: [Address]] = [:]
        var starts = Set<Address>()
        for b in old + new {
            starts.insert(b.start)
            let insns = b.instructionAddresses
            for (a, l) in zip(insns, b.lengths) where length[a] == nil { length[a] = l }
            if let last = insns.last { endSucc[last, default: []] += b.successors }
        }
        // A split point must be an instruction boundary.
        for s in splitAt where length[s] != nil { starts.insert(s) }
        var out: [BasicBlock] = []
        for s in starts.sorted() {
            var b = BasicBlock(start: s, lengths: [], successors: [])
            var a = s
            while let l = length[a] {
                b.lengths.append(l)
                let next = a + UInt64(l)
                if let succ = endSucc[a] {
                    b.successors = succ + (extraSuccessors[a] ?? [])
                    break
                }
                if starts.contains(next) { b.successors = [next]; break }
                a = next
            }
            if !b.lengths.isEmpty {
                var seen = Set<Address>()
                b.successors = b.successors.filter { seen.insert($0).inserted }
                out.append(b)
            }
        }
        return out
    }
}
