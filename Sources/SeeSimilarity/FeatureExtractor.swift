public import SeeCore
public import SeeLoaders
public import SeeSleigh
public import SeeAnalysis
import SeeSignatures
import Foundation
import Synchronization

/// The features of one function, ready to store or query.
public struct FunctionFeatures: Sendable, Hashable {
    public var address: Address
    /// Raw symbol name (nil for automatic names).
    public var symbol: String?
    /// Display name (demangled) or the automatic name.
    public var name: String
    public var instructions: Int
    public var blocks: Int
    /// Hash of the register-abstracted p-code of the whole function: equal for code that only
    /// differs by addresses and register allocation.
    public var exactHash: UInt64
    public var vector: SparseVector
    /// Real names of called functions (imports included) and of callers, sorted and unique:
    /// the call context that separates near-identical twins (`floor`/`ceil`).
    public var calleeNames: [String] = []
    public var callerNames: [String] = []
}

/// Turns functions into feature vectors that survive relinking, register allocation and small
/// compiler changes. Everything is derived from SLEIGH p-code, so it works for every
/// architecture See decodes.
public enum SimilarityFeatures {
    /// Functions this small are indexed and queried, but match only on identical p-code
    /// (see `smallFunctionInstructions`).
    public static let defaultMinInstructions = 2
    /// Below this many instructions a match needs identical register-abstracted p-code and
    /// its confidence is capped unless corpus copies or call context agree.
    public static let smallFunctionInstructions = 5

    /// Whether the function has a real (non-automatic) name.
    public static func realName(_ program: Program, _ address: Address) -> NamedAddress? {
        guard let s = program.symbol(at: address), s.source != .auto, !AutoName.isAutomatic(s.name),
              !AutoName.isAutomatic(s.displayName) else { return nil }
        return s
    }

    /// Extract features for many functions in parallel (one SLEIGH engine per worker). Results
    /// keep input order; functions that cannot be decoded or are below `minInstructions` are
    /// dropped.
    public static func extract(_ program: Program, functions: [FunctionInfo],
                               minInstructions: Int = defaultMinInstructions, highLevel: Bool = false) -> [FunctionFeatures] {
        let fns = functions.filter { $0.kind != .importStub && $0.instructionCount >= minInstructions && !$0.blocks.isEmpty }
        guard !fns.isEmpty else { return [] }
        let ctx = ProgramContext(program)
        if fns.count > 64 { program.engines.prewarm(min(program.engines.maxEngines, ProcessInfo.processInfo.activeProcessorCount)) }
        let workers = max(1, min(program.engines.maxEngines, ProcessInfo.processInfo.activeProcessorCount))
        let chunk = max(8, (fns.count + workers * 8 - 1) / (workers * 8))
        let chunks = (fns.count + chunk - 1) / chunk
        let results = Mutex([(Int, [FunctionFeatures?])]())
        DispatchQueue.concurrentPerform(iterations: chunks) { c in
            let lo = c * chunk, hi = min(fns.count, lo + chunk)
            let part: [FunctionFeatures?] = (try? program.engines.withEngine { engine in
                var x = Extractor(engine: engine, ctx: ctx)
                x.highLevel = highLevel
                return (lo..<hi).map { x.features(fns[$0]) }
            }) ?? Array(repeating: nil, count: hi - lo)
            results.withLock { $0.append((lo, part)) }
        }
        return results.withLock { $0 }.sorted { $0.0 < $1.0 }.flatMap(\.1).compactMap { $0 }
    }

    public static func extract(_ program: Program, function: FunctionInfo, minInstructions: Int = 1, highLevel: Bool = false) -> FunctionFeatures? {
        extract(program, functions: [function], minInstructions: minInstructions, highLevel: highLevel).first
    }
}

/// Program-wide lookups built once per extraction run, so workers do not contend on the
/// program lock.
struct ProgramContext: Sendable {
    let program: Program
    let image: LoadedImage
    let strings: [Address: UInt64]
    let imports: [Address: String]
    /// Real function names (imports included) and direct callers, for call context.
    let names: [Address: String]
    let callers: [Address: [Address]]

    init(_ p: Program) {
        program = p
        image = p.image
        var s: [Address: UInt64] = [:]
        for lit in p.strings() { s[lit.address] = fnv1a(lit.value) }
        strings = s
        var imp: [Address: String] = [:]
        for f in p.functions() where f.kind == .importStub {
            if let n = f.importName { imp[f.address] = Demangler.stripUnderscore(n) }
        }
        // Thunks that jump to an import count as that import.
        for f in p.functions() where f.kind == .thunk {
            if let c = f.callees.first, let n = imp[c] { imp[f.address] = n }
        }
        imports = imp
        var nm = imp
        var cl: [Address: [Address]] = [:]
        for f in p.functions() {
            if nm[f.address] == nil, let s = SimilarityFeatures.realName(p, f.address) { nm[f.address] = Demangler.stripUnderscore(s.name) }
            for c in Set(f.callees) where c != f.address { cl[c, default: []].append(f.address) }
        }
        names = nm
        callers = cl
    }
}

/// Per-worker extractor.
struct Extractor {
    let engine: SleighEngine
    let ctx: ProgramContext
    let registerSpace: Int32
    let uniqueSpace: Int32
    /// Register offsets of the stack and frame pointers.
    let stackRegisters: Set<UInt64>
    var counts: [UInt32: Int] = [:]
    /// Varnodes holding a stack address (stack/frame pointer + constant), by key → offset.
    var stackAddresses: [UInt64: Int64] = [:]
    /// What was last stored into each stack slot (by offset): the stored value's origin.
    var stackSlots: [Int64: UInt64] = [:]
    /// Also decompile and add `.highLevel` features.
    var highLevel = false

    init(engine: SleighEngine, ctx: ProgramContext) {
        self.engine = engine
        self.ctx = ctx
        registerSpace = engine.spaces.first { $0.name == "register" }?.index ?? -1
        uniqueSpace = engine.spaces.first { $0.name == "unique" }?.index ?? -1
        var regs = Set<UInt64>()
        if let sp = engine.stackPointerVarnode, sp.space == registerSpace { regs.insert(sp.offset) }
        for n in ["x29", "fp", "RBP", "EBP", "r11", "r7"] {
            if let v = engine.registerVarnode(named: n), v.space == registerSpace { regs.insert(v.offset) }
        }
        if engine.registerVarnode(named: "x29") != nil { regs.remove(engine.registerVarnode(named: "r7")?.offset ?? .max) }
        stackRegisters = regs
    }

    @inline(__always) mutating func add(_ c: FeatureCategory, _ h: UInt64, _ n: Int = 1) {
        counts[c.id(h), default: 0] += n
    }

    /// How an input was produced: by an earlier op in the block (its opcode), or where it lives.
    enum Origin {
        static let register: UInt64 = 0x1000
        static let constant: UInt64 = 0x1001
        static let memory: UInt64 = 0x1002
        static let temporary: UInt64 = 0x1003
        static let smallConstant: UInt64 = 0x1004
        static let stackSlot: UInt64 = 0x1005
    }

    @inline(__always) func sizeClass(_ s: Int32) -> UInt64 {
        switch s { case ..<2: 0; case 2: 1; case 3...4: 2; case 5...8: 3; default: 4 }
    }

    @inline(__always) func log2Bucket(_ n: Int) -> UInt64 { n <= 0 ? 0 : UInt64(Int.bitWidth - n.leadingZeroBitCount) }

    @inline(__always) func isFlag(_ v: Varnode) -> Bool { v.space == registerSpace && v.size == 1 }

    mutating func features(_ f: FunctionInfo) -> FunctionFeatures? {
        counts.removeAll(keepingCapacity: true)
        stackAddresses.removeAll(keepingCapacity: true)
        stackSlots.removeAll(keepingCapacity: true)
        let blocks = f.blocks.sorted { $0.start < $1.start }
        let starts = Dictionary(blocks.enumerated().map { ($1.start, $0) }, uniquingKeysWith: { a, _ in a })
        var indeg = [Int](repeating: 0, count: blocks.count)
        var edges = 0, backEdges = 0
        for (i, b) in blocks.enumerated() {
            for s in b.successors { if let j = starts[s] { indeg[j] += 1; edges += 1; if j <= i { backEdges += 1 } } }
        }
        var exact: UInt64 = 0x5EE5
        var decoded = 0
        var calls = 0
        var defs: [UInt64: UInt64] = [:]
        var window: (UInt64, UInt64) = (0, 0)

        for (bi, b) in blocks.enumerated() {
            defs.removeAll(keepingCapacity: true)
            window = (0xB0, 0xB0)
            exact = combine(exact, 0xB10C)
            var a = b.start
            var lastFlow: FlowKind = .fallthrough
            for len in b.lengths {
                defer { a += UInt64(len) }
                guard let insn = engine.decode(at: a, text: false, pcode: true) else {
                    exact = combine(exact, 0xBAD)
                    continue
                }
                decoded += 1
                lastFlow = insn.flow
                if insn.flow == .call || insn.flow == .indirectCall { calls += 1 }
                if insn.flow == .call, let t = insn.target, let n = ctx.imports[t] { add(.imports, fnv1a(n)) }
                for op in insn.pcode { visit(op, defs: &defs, window: &window, exact: &exact, insn: insn) }
            }
            // CFG graphlet: this block's degrees, size and how it ends.
            let out = UInt64(min(b.successors.count, 3)), inn = UInt64(min(indeg[bi], 3))
            add(.cfg, 0xC0 | out << 8 | inn << 12 | log2Bucket(b.lengths.count) << 16 | UInt64(lastFlow.rawValue) << 24)
        }
        guard decoded > 0 else { return nil }

        // Referenced strings and constants that live in data.
        for r in ctx.program.xrefs(fromFunction: f) {
            if let h = ctx.strings[r.to] { add(.strings, h) }
        }
        add(.cfg, 0xF100 | log2Bucket(blocks.count))
        add(.cfg, 0xF200 | log2Bucket(edges))
        add(.cfg, 0xF300 | UInt64(min(backEdges, 8)))
        add(.size, 0xA100 | log2Bucket(decoded))
        add(.size, 0xA200 | log2Bucket(calls))
        add(.size, 0xA300 | (f.isNoReturn ? 1 : 0))

        if highLevel { addHighLevel(f.address) }

        let sym = SimilarityFeatures.realName(ctx.program, f.address)
        let name = sym?.displayName ?? ctx.program.name(at: f.address) ?? "sub_\(String(f.address, radix: 16))"
        var out = FunctionFeatures(address: f.address, symbol: sym?.name, name: name, instructions: decoded, blocks: blocks.count,
                                   exactHash: exact, vector: SparseVector(counts: counts))
        out.calleeNames = Array(Set(f.callees.compactMap { $0 == f.address ? nil : ctx.names[$0] })).sorted()
        out.callerNames = Array(Set((ctx.callers[f.address] ?? []).compactMap { ctx.names[$0] })).sorted()
        return out
    }

    /// Decompiler high-IL features: data-flow triples over the simplified high p-code (op and
    /// the defining op of each input), plus imported calls. Copies, phi nodes (MULTIEQUAL) and
    /// INDIRECT effects are skipped. Optimisation-level differences that the decompiler folds
    /// away (stack spills, strength-reduced arithmetic, rotated loops) mostly disappear here.
    mutating func addHighLevel(_ address: Address) {
        guard let df = (try? engine.decompile(address, includeHighPcode: false, includeDataFlow: true))?.dataFlow else { return }
        func origin(_ v: Int32) -> UInt64 {
            guard v >= 0, Int(v) < df.varnodes.count else { return 0xF0 }
            let n = df.varnodes[Int(v)]
            if n.flags & 1 != 0 { return n.offset < 0x100 ? 0xF1 : 0xF2 }      // small / large constant
            if n.defOp < 0 || Int(n.defOp) >= df.ops.count { return n.param >= 0 ? 0xF3 : 0xF4 }  // parameter / input
            var d = df.ops[Int(n.defOp)]
            // Look through copies and phi nodes to the real definition (one level).
            if d.opcode == 1 || d.opcode == 60, let first = d.inputs.first, first >= 0, Int(first) < df.varnodes.count,
               df.varnodes[Int(first)].defOp >= 0, Int(df.varnodes[Int(first)].defOp) < df.ops.count {
                d = df.ops[Int(df.varnodes[Int(first)].defOp)]
            }
            return UInt64(d.opcode & 0xFF)
        }
        for op in df.ops where op.opcode != 1 && op.opcode != 60 && op.opcode != 61 {
            let a = op.inputs.count > 0 ? origin(op.inputs[0]) : 0
            let b = op.inputs.count > 1 ? origin(op.inputs[1]) : 0
            add(.highLevel, UInt64(op.opcode) | a << 8 | b << 16)
            if op.opcode == 7, let t = op.target, let n = ctx.imports[t] { add(.highLevel, 0xCA11_0000_0000 ^ fnv1a(n)) }
        }
    }

    @inline(__always) func key(_ v: Varnode) -> UInt64 { UInt64(UInt32(bitPattern: v.space)) << 56 ^ v.offset ^ UInt64(v.size) << 48 }

    func origin(_ v: Varnode, _ defs: [UInt64: UInt64]) -> UInt64 {
        if let d = defs[key(v)] { return d }
        if engine.isConstSpace(v.space) { return v.offset < 0x100 ? Origin.smallConstant : Origin.constant }
        if v.space == registerSpace { return Origin.register }
        if v.space == uniqueSpace { return Origin.temporary }
        return Origin.memory
    }

    /// Offset of a stack address held by `v` (a stack/frame pointer itself is offset 0).
    func stackOffset(_ v: Varnode) -> Int64? {
        if v.space == registerSpace, stackRegisters.contains(v.offset) { return 0 }
        return stackAddresses[key(v)]
    }

    mutating func stackOp(_ op: PcodeOp, defs: inout [UInt64: UInt64]) -> Bool {
        switch op.opcode {
        case .intAdd, .intSub, .copy:
            guard let o = op.output, let i = op.inputs.first, let base = stackOffset(i) else { return false }
            var off = base
            if op.opcode != .copy {
                guard op.inputs.count == 2, engine.isConstSpace(op.inputs[1].space) else { return false }
                let c = Int64(bitPattern: op.inputs[1].offset)
                off = op.opcode == .intAdd ? base &+ c : base &- c
            }
            if o.space == registerSpace, stackRegisters.contains(o.offset) { return true }
            stackAddresses[key(o)] = off
            defs[key(o)] = Origin.stackSlot
            return true
        case .load:
            guard op.inputs.count >= 2, let o = op.output, let off = stackOffset(op.inputs[1]) else { return false }
            defs[key(o)] = stackSlots[off] ?? Origin.stackSlot
            stackAddresses.removeValue(forKey: key(o))
            return true
        case .store:
            guard op.inputs.count >= 3, let off = stackOffset(op.inputs[1]) else { return false }
            stackSlots[off] = origin(op.inputs[2], defs)
            return true
        default:
            if let o = op.output { stackAddresses.removeValue(forKey: key(o)) }
            return false
        }
    }

    mutating func visit(_ op: PcodeOp, defs: inout [UInt64: UInt64], window: inout (UInt64, UInt64),
                        exact: inout UInt64, insn: Instruction) {
        let code = UInt64(op.opcode.rawValue)
        // Constants: keep distinctive values that are not addresses (masks, magic numbers,
        // sizes). Branch and call targets are excluded by construction (they live in RAM).
        for v in op.inputs where engine.isConstSpace(v.space) {
            let c = v.offset
            let neg = c > (UInt64(1) << 63) ? ~c &+ 1 : c
            if neg >= 0x100, neg != 0xFFFF_FFFF, !ctx.image.isMapped(c), op.opcode != .load, op.opcode != .store {
                add(.constants, c & (v.size >= 8 ? .max : (UInt64(1) << (UInt64(v.size) * 8)) &- 1))
            }
        }
        // Stack traffic differs most between optimisation levels (-O0 spills every value): stack
        // address arithmetic, stores to and loads from stack slots, and stack/frame pointer
        // updates are not features. A load from a slot forwards what was stored there.
        if stackOp(op, defs: &defs) { return }
        // Register-to-register copies only rename values: pass the definition through.
        if op.opcode == .copy, let o = op.output, let i = op.inputs.first, !engine.isConstSpace(i.space) {
            defs[key(o)] = origin(i, defs)
            return
        }
        let in0 = op.inputs.count > 0 ? origin(op.inputs[op.opcode == .load || op.opcode == .store ? 1 : 0], defs) : 0
        var in1: UInt64 = 0
        if op.opcode == .store, op.inputs.count > 2 { in1 = origin(op.inputs[2], defs) }
        else if op.opcode != .load, op.inputs.count > 1 { in1 = origin(op.inputs[1], defs) }
        let outSize = op.output.map { sizeClass($0.size) } ?? 7
        let token = code | in0 << 8 | in1 << 24 | outSize << 40
        exact = combine(exact, token)
        if let o = op.output { defs[key(o)] = code }
        // Flag computations are emitted on every x86 arithmetic instruction whether used or not;
        // they only count when something consumes them (CBRANCH input origins carry them).
        if let o = op.output, isFlag(o) { return }
        add(.dataflow, token)
        add(.opcodes, window.0 << 32 | window.1 << 16 | code)
        window = (window.1, code)
    }
}
