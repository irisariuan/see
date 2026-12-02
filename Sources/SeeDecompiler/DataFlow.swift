public import SeeCore
import SeeSleigh

/// High SSA def-use graph of one decompiled function (exported by the Ghidra backend with
/// `DecompileOptions.includeDataFlow`). Tokens point into it through `CodeToken.dataFlowVarnode`
/// and `CodeToken.dataFlowOp`; slices are computed on it (`DataFlowSlicer`).
public struct DataFlowGraph: Sendable, Codable, Hashable {
    public struct Op: Sendable, Codable, Hashable {
        public var address: Address
        /// CALL: the callee.
        public var target: Address?
        public var opcode: UInt32
        /// Index into `varnodes`, or -1.
        public var output: Int32
        public var inputs: [Int32]
        public var block: Int32
    }
    public struct Varnode: Sendable, Codable, Hashable {
        public var offset: UInt64
        public var size: UInt32
        public var flags: UInt32
        /// Defining op, or -1.
        public var defOp: Int32
        /// High variable (the same variable in the pseudocode), or -1.
        public var high: Int32
        /// Parameter index when the varnode belongs to a function parameter, or -1.
        public var param: Int32

        public var isConstant: Bool { flags & 1 != 0 }
        /// Function input: no defining op (incoming parameter or initial register/stack value).
        public var isInput: Bool { flags & 2 != 0 }
        public var isPersistent: Bool { flags & 4 != 0 }
    }
    public var ops: [Op]
    public var varnodes: [Varnode]

    /// Ghidra p-code opcodes the slicer cares about.
    public enum Opcode {
        public static let call: UInt32 = 7, callInd: UInt32 = 8, ret: UInt32 = 10
        public static let multiequal: UInt32 = 60, indirect: UInt32 = 61
    }

    init(_ raw: SleighEngine.RawDecompilation.DataFlow) {
        ops = raw.ops.map { Op(address: $0.address, target: $0.target, opcode: $0.opcode, output: $0.output, inputs: $0.inputs, block: $0.block) }
        varnodes = raw.varnodes.map { Varnode(offset: $0.offset, size: $0.size, flags: $0.flags, defOp: $0.defOp, high: $0.high, param: $0.param) }
    }

    public init(ops: [Op], varnodes: [Varnode]) {
        self.ops = ops
        self.varnodes = varnodes
    }

    /// varnode → ops reading it.
    public func uses() -> [[Int32]] {
        var out = Array(repeating: [Int32](), count: varnodes.count)
        for (i, op) in ops.enumerated() {
            for v in op.inputs where v >= 0 && Int(v) < out.count { out[Int(v)].append(Int32(i)) }
        }
        return out
    }
}

// MARK: - Slices

public enum SliceDirection: String, Sendable, Codable, CaseIterable {
    case backward, forward
    /// Every definition and use of the selected variable (its high variable).
    case defUse = "def-use"

    public init?(argument: String) {
        switch argument.lowercased() {
        case "backward", "back", "b": self = .backward
        case "forward", "fwd", "f": self = .forward
        case "def-use", "defuse", "du", "uses": self = .defUse
        default: return nil
        }
    }
}

/// A token position in `DecompiledFunction.lines` (both 0-based).
public struct TokenRef: Sendable, Codable, Hashable, Comparable {
    public var line: Int
    public var token: Int
    public init(line: Int, token: Int) { self.line = line; self.token = token }
    public static func < (a: Self, b: Self) -> Bool { (a.line, a.token) < (b.line, b.token) }
}

/// Slice seeds and members inside one function's graph.
public struct LocalSlice: Sendable, Hashable {
    public var varnodes: Set<Int32> = []
    public var ops: Set<Int32> = []
    public init(varnodes: Set<Int32> = [], ops: Set<Int32> = []) { self.varnodes = varnodes; self.ops = ops }
    public var isEmpty: Bool { varnodes.isEmpty && ops.isEmpty }
}

/// The part of a slice inside one function, mapped back to pseudocode.
public struct FunctionSlice: Sendable, Codable, Hashable {
    public var function: Address
    public var name: String
    /// 0-based indices into the function's decompiled lines.
    public var lines: [Int]
    public var tokens: [TokenRef]
    /// Instruction addresses of the ops in the slice (for the listing).
    public var addresses: [Address]
    /// Def-use only: lines that define the variable (the rest of `lines` use it).
    public var definitionLines: [Int] = []
    /// 0 for the seed function; interprocedural steps count up.
    public var depth: Int = 0
    /// How the slice reached this function ("seed", "argument 2 of call at 0x…", …).
    public var via: String = "seed"
}

public struct SliceResult: Sendable, Codable, Hashable {
    public var direction: SliceDirection
    public var seed: String
    public var functions: [FunctionSlice]
}

/// Per-function slicing on a `DecompiledFunction` with a data-flow graph. Pure functions.
public enum DataFlowSlicer {
    /// Seed for a token: its varnode; an operator token seeds its op.
    public static func seed(for ref: TokenRef, in f: DecompiledFunction) -> LocalSlice? {
        guard f.lines.indices.contains(ref.line), f.lines[ref.line].tokens.indices.contains(ref.token) else { return nil }
        let t = f.lines[ref.line].tokens[ref.token]
        if let v = t.dataFlowVarnode { return LocalSlice(varnodes: [v]) }
        if let o = t.dataFlowOp { return LocalSlice(ops: [o]) }
        return nil
    }

    /// Seed for a variable name: every varnode of its high variable(s), optionally only the
    /// occurrences on `line` (0-based).
    public static func seed(variable name: String, line: Int? = nil, in f: DecompiledFunction) -> LocalSlice? {
        guard let g = f.dataFlow else { return nil }
        var highs = Set<Int32>()
        var direct = Set<Int32>()
        for (li, l) in f.lines.enumerated() where line == nil || line == li {
            for t in l.tokens where t.text == name || t.baseName == name {
                guard let v = t.dataFlowVarnode, Int(v) < g.varnodes.count else { continue }
                direct.insert(v)
                let h = g.varnodes[Int(v)].high
                if h >= 0 { highs.insert(h) }
            }
        }
        if direct.isEmpty { return nil }
        if line != nil { return LocalSlice(varnodes: direct) }
        var all = direct
        for (i, v) in g.varnodes.enumerated() where v.high >= 0 && highs.contains(v.high) && !v.isConstant { all.insert(Int32(i)) }
        return LocalSlice(varnodes: all)
    }

    /// Backward slice: everything the seeds' values are computed from.
    public static func backward(_ g: DataFlowGraph, from seed: LocalSlice) -> LocalSlice {
        var out = LocalSlice()
        var work = Array(seed.varnodes)
        for o in seed.ops where Int(o) < g.ops.count {
            out.ops.insert(o)
            work.append(contentsOf: g.ops[Int(o)].inputs.filter { $0 >= 0 })
        }
        while let v = work.popLast() {
            guard Int(v) < g.varnodes.count, out.varnodes.insert(v).inserted else { continue }
            let d = g.varnodes[Int(v)].defOp
            guard d >= 0, Int(d) < g.ops.count, out.ops.insert(d).inserted else { continue }
            work.append(contentsOf: g.ops[Int(d)].inputs.filter { $0 >= 0 })
        }
        return out
    }

    /// Forward slice: everything computed from the seeds.
    public static func forward(_ g: DataFlowGraph, from seed: LocalSlice, uses: [[Int32]]? = nil) -> LocalSlice {
        let uses = uses ?? g.uses()
        var out = LocalSlice()
        var work = Array(seed.varnodes)
        for o in seed.ops where Int(o) < g.ops.count {
            out.ops.insert(o)
            let w = g.ops[Int(o)].output
            if w >= 0 { work.append(w) }
        }
        while let v = work.popLast() {
            guard Int(v) < g.varnodes.count, out.varnodes.insert(v).inserted else { continue }
            for o in uses[Int(v)] where out.ops.insert(o).inserted {
                let w = g.ops[Int(o)].output
                if w >= 0 { work.append(w) }
            }
        }
        return out
    }

    /// Def-use: every varnode of the seeds' high variables plus their defining and reading ops.
    public static func defUse(_ g: DataFlowGraph, from seed: LocalSlice) -> LocalSlice {
        var seedVns = seed.varnodes
        for o in seed.ops where Int(o) < g.ops.count && g.ops[Int(o)].output >= 0 { seedVns.insert(g.ops[Int(o)].output) }
        let highs = Set(seedVns.compactMap { Int($0) < g.varnodes.count ? g.varnodes[Int($0)].high : nil }.filter { $0 >= 0 })
        var out = LocalSlice(varnodes: seedVns)
        for (i, v) in g.varnodes.enumerated() where v.high >= 0 && highs.contains(v.high) && !v.isConstant { out.varnodes.insert(Int32(i)) }
        let uses = g.uses()
        for v in out.varnodes {
            let d = g.varnodes[Int(v)].defOp
            if d >= 0 { out.ops.insert(d) }
            out.ops.formUnion(uses[Int(v)])
        }
        return out
    }

    public static func compute(_ direction: SliceDirection, _ g: DataFlowGraph, from seed: LocalSlice) -> LocalSlice {
        switch direction {
        case .backward: backward(g, from: seed)
        case .forward: forward(g, from: seed)
        case .defUse: defUse(g, from: seed)
        }
    }

    /// Map a slice back to tokens, lines and instruction addresses. A variable token is in the
    /// slice when its varnode is; any other token when its op is.
    public static func project(_ s: LocalSlice, direction: SliceDirection, in f: DecompiledFunction, name: String? = nil) -> FunctionSlice {
        var tokens: [TokenRef] = []
        var lines = Set<Int>()
        var defLines = Set<Int>()
        let g = f.dataFlow
        for (li, l) in f.lines.enumerated() {
            for (ti, t) in l.tokens.enumerated() {
                let hit: Bool
                if let v = t.dataFlowVarnode {
                    hit = s.varnodes.contains(v)
                    // Def-use: the occurrence written by its defining op is a definition.
                    if hit, direction == .defUse, let g, Int(v) < g.varnodes.count {
                        let d = g.varnodes[Int(v)].defOp
                        if d >= 0, t.dataFlowOp == d { defLines.insert(li) }
                    }
                } else if direction == .defUse {
                    hit = false
                } else if let o = t.dataFlowOp {
                    hit = s.ops.contains(o)
                } else {
                    hit = false
                }
                if hit {
                    tokens.append(TokenRef(line: li, token: ti))
                    lines.insert(li)
                }
            }
        }
        var addrs = Set<Address>()
        if let g {
            for o in s.ops where Int(o) < g.ops.count { addrs.insert(g.ops[Int(o)].address) }
            for v in s.varnodes where Int(v) < g.varnodes.count {
                let d = g.varnodes[Int(v)].defOp
                if d >= 0, Int(d) < g.ops.count { addrs.insert(g.ops[Int(d)].address) }
            }
        }
        return FunctionSlice(function: f.address, name: name ?? f.name, lines: lines.sorted(), tokens: tokens,
                             addresses: addrs.sorted(), definitionLines: defLines.sorted())
    }
}
