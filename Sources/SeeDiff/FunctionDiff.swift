public import SeeCore
public import SeeAnalysis
import SeeSleigh
import Foundation

public enum DiffOpKind: String, Sendable, Codable, Hashable {
    case equal, insert, delete, change
}

public struct InstructionDiffOp: Sendable, Codable, Hashable {
    public var kind: DiffOpKind
    public var addressA: Address?
    public var addressB: Address?
    public var textA: String?
    public var textB: String?
}

public struct BlockMatch: Sendable, Codable, Hashable {
    public var startA: Address
    public var startB: Address
    public var instructionsA: Int
    public var instructionsB: Int
    public var similarity: Double
    public var identical: Bool
}

public struct FunctionDiffResult: Sendable, Codable, Hashable {
    public var addressA: Address
    public var addressB: Address
    public var nameA: String
    public var nameB: String
    /// 2·equal / (instructionsA + instructionsB).
    public var similarity: Double
    public var identical: Bool
    public var blocks: [BlockMatch]
    public var unmatchedBlocksA: [Address]
    public var unmatchedBlocksB: [Address]
    /// Instruction-level edit script in block order (matched blocks, deleted A blocks, inserted B blocks).
    public var operations: [InstructionDiffOp]
    public var equal: Int
    public var inserted: Int
    public var deleted: Int
    public var changed: Int

    /// Compact text rendering: "  " equal, "- " delete, "+ " insert, "~ " change (A → B).
    public func renderText(includeEqual: Bool = true) -> String {
        var lines: [String] = []
        let w = 14
        func pad(_ s: String) -> String { s.count >= w ? s : s + String(repeating: " ", count: w - s.count) }
        for op in operations {
            switch op.kind {
            case .equal:
                if includeEqual { lines.append("  \(pad(op.addressA?.hex ?? ""))  \(op.textA ?? "")") }
            case .delete: lines.append("- \(pad(op.addressA?.hex ?? ""))  \(op.textA ?? "")")
            case .insert: lines.append("+ \(pad(op.addressB?.hex ?? ""))  \(op.textB ?? "")")
            case .change: lines.append("~ \(pad(op.addressA?.hex ?? ""))  \(op.textA ?? "")  →  \(op.textB ?? "")  [\(op.addressB?.hex ?? "")]")
            }
        }
        return lines.joined(separator: "\n")
    }
}

/// Basic-block matching plus an instruction-level LCS diff for one pair of functions.
public enum FunctionDiffer {
    struct Block {
        var start: Address
        var addrs: [Address]
        var keys: [UInt64]
        /// Decoded mnemonic class per instruction (opcode-class proxy when undecodable).
        var classes: [UInt16]
        var hist: [HistEntry]
        var hash: UInt64
        var succ: [Int] = []
        var pred: [Int] = []
    }

    static func blocks(of f: FunctionInfo, in p: Program) -> [Block] {
        if let r = try? p.engines.withEngine({ blocks(of: f, in: p, decoder: InstructionDecoder(engine: $0, image: p.image)) }) { return r }
        return blocks(of: f, in: p, decoder: nil)
    }

    static func blocks(of f: FunctionInfo, in p: Program, decoder: InstructionDecoder?) -> [Block] {
        var masker = Masker(arch: p.image.architecture)
        let xrefs = p.xrefs(fromFunction: f).sorted { $0.from < $1.from }
        let targets = xrefs.map(\.to)
        var xi = 0
        let sorted = f.blocks.sorted { $0.start < $1.start }
        var out: [Block] = []
        var pcode: [UInt16] = [], consts: [UInt64] = [], refs: [Address] = []
        for b in sorted {
            var addrs: [Address] = [], keys: [UInt64] = [], classes: [UInt16] = []
            let bytes = p.image.bytes(at: b.start, count: Int(b.size))
            var off = 0, a = b.start
            for l in b.lengths {
                let len = Int(l)
                while xi < xrefs.count, xrefs[xi].from < a { xi += 1 }
                var xe = xi
                while xe < xrefs.count, xrefs[xe].from == a { xe += 1 }
                addrs.append(a)
                refs.removeAll(keepingCapacity: true)
                refs.append(contentsOf: targets[xi..<xe])
                let mnemonic = decoder?.decode(a, pcode: &pcode, refs: &refs, consts: &consts)
                pcode.removeAll(keepingCapacity: true); consts.removeAll(keepingCapacity: true)
                if let bytes, off + len <= bytes.count {
                    let (h, c) = masker.mask(UnsafeRawBufferPointer(rebasing: bytes[off..<off + len]), address: a, refs: refs[...],
                                             thumb: decoder?.isThumb(a) ?? false)
                    keys.append(h); classes.append(mnemonic ?? c)
                } else {
                    keys.append(UInt64(len)); classes.append(mnemonic ?? 0xFFF)
                }
                off += len; a += UInt64(len)
            }
            out.append(Block(start: b.start, addrs: addrs, keys: keys, classes: classes, hist: FeatureExtractor.histogram(classes),
                             hash: keys.reduce(0xB10C) { combine($0, $1) }))
        }
        let index = Dictionary(out.enumerated().map { ($1.start, $0) }, uniquingKeysWith: { a, _ in a })
        for (i, b) in sorted.enumerated() {
            for s in b.successors { if let j = index[s] { out[i].succ.append(j); out[j].pred.append(i) } }
        }
        return out
    }

    /// Pairs a run of deleted instructions with a run of inserted ones (by mnemonic class).
    /// An LCS over the mnemonics anchors same-mnemonic pairs as changes (an operand changed);
    /// between two anchors, gaps of equal length pair in order and the rest are plain
    /// deletes/inserts. Returns (deleted index, inserted index) steps in edit order.
    static func pairChanges(_ a: [UInt16], _ b: [UInt16]) -> [(Int?, Int?)] {
        if a.isEmpty { return b.indices.map { (nil, $0) } }
        if b.isEmpty { return a.indices.map { ($0, nil) } }
        var out: [(Int?, Int?)] = []
        var gapA: [Int] = [], gapB: [Int] = []
        func closeGap() {
            if gapA.count == gapB.count {
                for (p, q) in zip(gapA, gapB) { out.append((p, q)) }
            } else {
                for p in gapA { out.append((p, nil)) }
                for q in gapB { out.append((nil, q)) }
            }
            gapA.removeAll(); gapB.removeAll()
        }
        for op in SequenceDiff.diff(a, b, maxCells: 250_000) {
            switch op {
            case .equal(let p, let q): closeGap(); out.append((p, q))
            case .delete(let p): gapA.append(p)
            case .insert(let q): gapB.append(q)
            }
        }
        closeGap()
        return out
    }

    static func blockSimilarity(_ x: Block, _ y: Block) -> Double {
        if x.hash == y.hash && x.keys.count == y.keys.count { return 1 }
        return 0.6 * Similarity.histogram(x.hist, y.hist) + 0.4 * Similarity.ratio(x.keys.count, y.keys.count)
    }

    /// Diff two functions. Instruction text comes from the SLEIGH disassembler of each program.
    public static func diff(_ pa: Program, _ fa: FunctionInfo, _ pb: Program, _ fb: FunctionInfo) -> FunctionDiffResult {
        let ba = blocks(of: fa, in: pa), bb = blocks(of: fb, in: pb)
        var mA = [Int](repeating: -1, count: ba.count), mB = [Int](repeating: -1, count: bb.count)
        var work: [(Int, Int)] = []
        func add(_ i: Int, _ j: Int) { mA[i] = j; mB[j] = i; work.append((i, j)) }

        // 1. Unique exact block hashes.
        var ta: [UInt64: Int] = [:], tb: [UInt64: Int] = [:]
        for (i, b) in ba.enumerated() { ta[b.hash] = ta[b.hash] == nil ? i : -1 }
        for (j, b) in bb.enumerated() { tb[b.hash] = tb[b.hash] == nil ? j : -1 }
        for (h, i) in ta.sorted(by: { $0.value < $1.value }) where i >= 0 { if let j = tb[h], j >= 0 { add(i, j) } }
        // 2. Entry blocks.
        if let ea = ba.firstIndex(where: { $0.start == fa.address }), let eb = bb.firstIndex(where: { $0.start == fb.address }),
           mA[ea] < 0, mB[eb] < 0 { add(ea, eb) }

        // 3. CFG propagation from matched pairs (successors/predecessors by position, then best pair).
        func propagate() {
            while let (i, j) = work.popLast() {
                for (na, nb) in [(ba[i].succ, bb[j].succ), (ba[i].pred, bb[j].pred)] {
                    let ca = na.filter { mA[$0] < 0 }, cb = nb.filter { mB[$0] < 0 }
                    guard !ca.isEmpty, !cb.isEmpty else { continue }
                    if na.count == nb.count {
                        for (x, y) in zip(na, nb) where mA[x] < 0 && mB[y] < 0 && blockSimilarity(ba[x], bb[y]) >= 0.3 { add(x, y) }
                    }
                    var cand: [(Double, Int, Int)] = []
                    for x in ca where mA[x] < 0 { for y in cb where mB[y] < 0 { cand.append((blockSimilarity(ba[x], bb[y]), x, y)) } }
                    cand.sort { $0.0 != $1.0 ? $0.0 > $1.0 : ($0.1, $0.2) < ($1.1, $1.2) }
                    for (s, x, y) in cand where s >= 0.5 && mA[x] < 0 && mB[y] < 0 { add(x, y) }
                }
            }
        }
        propagate()

        // 4. Remaining blocks: global greedy by similarity (windowed by position for huge functions).
        let ua = ba.indices.filter { mA[$0] < 0 }, ub = bb.indices.filter { mB[$0] < 0 }
        if !ua.isEmpty, !ub.isEmpty {
            var cand: [(Double, Int, Int)] = []
            let windowed = ua.count * ub.count > 250_000
            for (pi, x) in ua.enumerated() {
                let center = ub.count * pi / max(1, ua.count)
                let range = windowed ? max(0, center - 200)..<min(ub.count, center + 200) : 0..<ub.count
                for q in range {
                    let y = ub[q]
                    let s = blockSimilarity(ba[x], bb[y])
                    if s >= 0.5 { cand.append((s, x, y)) }
                }
            }
            cand.sort { $0.0 != $1.0 ? $0.0 > $1.0 : ($0.1, $0.2) < ($1.1, $1.2) }
            for (_, x, y) in cand where mA[x] < 0 && mB[y] < 0 { add(x, y) }
            propagate()
        }

        // Instruction text (one engine borrow per function).
        let textA = pa.instructions(at: ba.flatMap(\.addrs)).map { $0?.text }
        let textB = pb.instructions(at: bb.flatMap(\.addrs)).map { $0?.text }
        var offA: [Int] = [], offB: [Int] = []
        var acc = 0
        for b in ba { offA.append(acc); acc += b.addrs.count }
        acc = 0
        for b in bb { offB.append(acc); acc += b.addrs.count }
        func tA(_ bi: Int, _ k: Int) -> String { textA[offA[bi] + k] ?? "??" }
        func tB(_ bj: Int, _ k: Int) -> String { textB[offB[bj] + k] ?? "??" }

        var ops: [InstructionDiffOp] = []
        var blockMatches: [BlockMatch] = []
        var eq = 0, ins = 0, del = 0, chg = 0

        func emitPair(_ i: Int, _ j: Int) {
            let x = ba[i], y = bb[j]
            let script = SequenceDiff.diff(x.keys, y.keys)
            var pendingDel: [Int] = [], pendingIns: [Int] = []
            var blockEq = 0
            func flush() {
                let plan = pairChanges(pendingDel.map { x.classes[$0] }, pendingIns.map { y.classes[$0] })
                for (d, n) in plan {
                    switch (d.map { pendingDel[$0] }, n.map { pendingIns[$0] }) {
                    case let (p?, q?):
                        ops.append(InstructionDiffOp(kind: .change, addressA: x.addrs[p], addressB: y.addrs[q], textA: tA(i, p), textB: tB(j, q)))
                        chg += 1
                    case let (p?, nil):
                        ops.append(InstructionDiffOp(kind: .delete, addressA: x.addrs[p], textA: tA(i, p))); del += 1
                    case let (nil, q?):
                        ops.append(InstructionDiffOp(kind: .insert, addressB: y.addrs[q], textB: tB(j, q))); ins += 1
                    default: break
                    }
                }
                pendingDel.removeAll(); pendingIns.removeAll()
            }
            for op in script {
                switch op {
                case .equal(let p, let q):
                    flush()
                    ops.append(InstructionDiffOp(kind: .equal, addressA: x.addrs[p], addressB: y.addrs[q], textA: tA(i, p), textB: tB(j, q)))
                    eq += 1; blockEq += 1
                case .delete(let p): pendingDel.append(p)
                case .insert(let q): pendingIns.append(q)
                }
            }
            flush()
            let total = x.keys.count + y.keys.count
            blockMatches.append(BlockMatch(startA: x.start, startB: y.start, instructionsA: x.keys.count, instructionsB: y.keys.count,
                                           similarity: total == 0 ? 1 : 2 * Double(blockEq) / Double(total),
                                           identical: x.hash == y.hash && x.keys.count == y.keys.count))
        }
        func emitDeleted(_ i: Int) {
            for (k, a) in ba[i].addrs.enumerated() { ops.append(InstructionDiffOp(kind: .delete, addressA: a, textA: tA(i, k))) }
            del += ba[i].addrs.count
        }
        func emitInserted(_ j: Int) {
            for (k, a) in bb[j].addrs.enumerated() { ops.append(InstructionDiffOp(kind: .insert, addressB: a, textB: tB(j, k))) }
            ins += bb[j].addrs.count
        }

        // Order: walk A blocks; B-only blocks go right after the matched block preceding them in B order.
        var bOnlyAfter: [Int: [Int]] = [:]   // key: B index of preceding matched block (-1 = start)
        var lastMatchedB = -1
        for j in bb.indices {
            if mB[j] >= 0 { lastMatchedB = j } else { bOnlyAfter[lastMatchedB, default: []].append(j) }
        }
        for j in bOnlyAfter[-1] ?? [] { emitInserted(j) }
        for i in ba.indices {
            if mA[i] >= 0 {
                emitPair(i, mA[i])
                for j in bOnlyAfter[mA[i]] ?? [] { emitInserted(j) }
            } else {
                emitDeleted(i)
            }
        }

        let total = ba.reduce(0) { $0 + $1.addrs.count } + bb.reduce(0) { $0 + $1.addrs.count }
        let identical = ins == 0 && del == 0 && chg == 0 && ba.count == bb.count
        return FunctionDiffResult(addressA: fa.address, addressB: fb.address,
                                  nameA: pa.name(at: fa.address) ?? fa.address.hex, nameB: pb.name(at: fb.address) ?? fb.address.hex,
                                  similarity: total == 0 ? 1 : 2 * Double(eq) / Double(total), identical: identical,
                                  blocks: blockMatches.sorted { $0.startA < $1.startA },
                                  unmatchedBlocksA: ba.indices.filter { mA[$0] < 0 }.map { ba[$0].start },
                                  unmatchedBlocksB: bb.indices.filter { mB[$0] < 0 }.map { bb[$0].start },
                                  operations: ops, equal: eq, inserted: ins, deleted: del, changed: chg)
    }
}
