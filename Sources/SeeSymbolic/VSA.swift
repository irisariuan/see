public import SeeCore
public import SeeLoaders
public import SeeSleigh
public import SeeAnalysis
public import SeeEmulator
import Foundation

/// An abstract storage location: a register byte range, or a stack slot relative to the
/// function's entry stack pointer.
public enum VSALocation: Hashable, Sendable, Comparable {
    case register(offset: UInt64, size: Int)
    case stack(offset: Int64, size: Int)

    var range: (Bool, Int128, Int128) {
        switch self {
        case .register(let o, let s): (true, Int128(o), Int128(o) + Int128(s))
        case .stack(let o, let s): (false, Int128(o), Int128(o) + Int128(s))
        }
    }

    func overlaps(_ o: VSALocation) -> Bool {
        let a = range, b = o.range
        return a.0 == b.0 && a.1 < b.2 && b.1 < a.2
    }

    public var size: Int { switch self { case .register(_, let s), .stack(_, let s): s } }

    public static func < (a: VSALocation, b: VSALocation) -> Bool {
        let x = a.range, y = b.range
        if x.0 != y.0 { return x.0 }
        return x.1 != y.1 ? x.1 < y.1 : x.2 < y.2
    }
}

public typealias VSAState = [VSALocation: AbsValue]

public struct ValueSetOptions: Sendable {
    /// Block visits after which joins widen.
    public var widenAfter = 3
    /// Total block visits before the fixpoint gives up.
    public var maxBlockVisits = 20_000
    /// Indirect targets listed per site (larger sets are reported as unresolved).
    public var maxTargets = 512
    /// Table entries read through a load of a set of addresses.
    public var maxTableEntries = 1024
    public var callingConvention: String? = nil
    public init() {}
}

/// An indirect jump or call and the targets value-set analysis found for it.
public struct IndirectResolution: Sendable, Hashable {
    public enum Kind: String, Sendable { case jump, call }
    public var site: Address
    public var kind: Kind
    /// Imported functions among the targets (bound pointers have no address in the image).
    public var imports: [String] = []
    /// Executable targets, ascending.
    public var targets: [Address]
    /// True when the abstract value is a finite set and every element is executable code.
    public var resolved: Bool
    /// The abstract target value.
    public var value: String
}

public struct ValueSetResult: Sendable {
    public var function: Address
    /// Abstract state at the entry of each block reached.
    public var blockStates: [Address: VSAState]
    public var resolutions: [IndirectResolution]
    public var blockVisits: Int
    public var converged: Bool
}

/// Value-set analysis: abstract interpretation of a function's p-code over its CFG. Each
/// register and stack slot holds a small exact set or a strided interval of numbers, or
/// "entry SP + offsets". Block transfer reuses the symbolic p-code evaluator: a block runs over
/// symbols for its entry locations, and the resulting expressions are evaluated in the
/// abstract domain. Branch conditions refine values on each edge (unsigned bounds), loads
/// from read-only memory through a bounded address set read the table entries, and the
/// targets of indirect jumps and calls fall out as finite sets.
public final class ValueSetAnalysis {
    public let program: Program
    let engine: SleighEngine
    let decoder: PcodeDecoder
    let emulator: Emulator
    public let abi: MachineABI
    private let topLevel: [RegisterInfo]

    public init(program: Program, engine: SleighEngine, callingConvention: String? = nil) throws(SeeError) {
        self.program = program
        self.engine = engine
        var eo = EmulatorOptions()
        eo.callingConvention = callingConvention
        emulator = try Emulator(program: program, engine: engine, options: eo)
        abi = emulator.abi
        guard !abi.bigEndian else { throw .unsupported("value-set analysis supports little-endian languages only") }
        decoder = PcodeDecoder(engine: engine)
        topLevel = emulator.topLevelRegisters.sorted { $0.varnode.offset < $1.varnode.offset }
    }

    public static func with<R>(program: Program, callingConvention: String? = nil,
                               _ body: (ValueSetAnalysis) throws(SeeError) -> R) throws(SeeError) -> R {
        do {
            return try program.engines.withEngine { e -> R in try body(try ValueSetAnalysis(program: program, engine: e, callingConvention: callingConvention)) }
        } catch let e as SeeError {
            throw e
        } catch {
            throw .engine("\(error)")
        }
    }

    func topLevel(containing off: UInt64) -> RegisterInfo? {
        var lo = 0, hi = topLevel.count - 1, best: RegisterInfo?
        while lo <= hi {
            let mid = (lo + hi) / 2
            if topLevel[mid].varnode.offset <= off { best = topLevel[mid]; lo = mid + 1 } else { hi = mid - 1 }
        }
        guard let b = best, off < b.varnode.offset + UInt64(b.varnode.size) else { return nil }
        return b
    }

    public func registerName(_ loc: VSALocation) -> String {
        switch loc {
        case .register(let o, let s):
            return engine.registerName(Varnode(space: abi.registerSpace, offset: o, size: Int32(s)))?.lowercased() ?? "reg[\(o.hex):\(s)]"
        case .stack(let o, let s):
            return "stack[\(o < 0 ? "-" : "+")0x\(String(o.magnitude, radix: 16)):\(s)]"
        }
    }

    public func registerLocation(_ name: String) throws(SeeError) -> VSALocation {
        guard let v = engine.registerVarnode(named: name) ?? engine.registerVarnode(named: name.uppercased()) ?? engine.registerVarnode(named: name.lowercased()) else {
            throw .invalidArgument(field: "register", message: "unknown register '\(name)' for \(engine.languageID)")
        }
        return .register(offset: v.offset, size: Int(v.size))
    }

    /// Bytes of memory whose contents are taken as fixed: read-only or executable segments.
    func readOnly(_ a: Address) -> Bool {
        guard let seg = program.image.segment(containing: a) else { return false }
        if !seg.protection.contains(.write) || seg.protection.contains(.execute) { return true }
        if let sec = program.image.section(containing: a) {
            // Bound import slots (__got, .got) hold the import once the loader ran.
            if sec.kind == .nonLazyPointers || sec.kind == .constData || sec.kind == .objcSelRefs || sec.kind == .objcClassRefs { return true }
            let n = sec.name.lowercased()
            return n.contains("const") || n.contains("rodata") || n.contains("rdata") || n.contains("got")
        }
        return false
    }

    func readValue(_ a: Address, _ size: Int) -> UInt128? {
        guard size <= 16, readOnly(a), let b = emulator.readMemory(a, count: size) else { return nil }
        var v: UInt128 = 0
        for (i, x) in b.enumerated() { v |= UInt128(x) << UInt128(8 * i) }
        return v
    }

    // MARK: Block machine

    struct View: PcodeMachine {
        let vsa: ValueSetAnalysis
        let entry: VSAState
        let options: ValueSetOptions
        var regs = ByteStore()
        var stack = ByteStore()
        var writtenRegs = Set<UInt64>()
        var writtenStack = Set<Int64>()
        var havocStack = false
        var env: [String: AbsValue] = [:]
        var symLoc: [String: VSALocation] = [:]
        var freshCount = 0
        var pc: Address = 0

        init(vsa: ValueSetAnalysis, entry: VSAState, options: ValueSetOptions) {
            self.vsa = vsa; self.entry = entry; self.options = options
        }

        /// The entry value of a location: exact entry, a truncated containing entry, or ⊤.
        func entryValue(_ loc: VSALocation) -> AbsValue {
            if let v = entry[loc] { return v }
            if case .register(let o, let s) = loc {
                for (k, v) in entry {
                    guard case .register(let ko, let ks) = k, ko == o, ks > s else { continue }
                    var ev = AbsEvaluator(env: ["c": v])
                    return ev.eval(Expr.extract(Expr.sym("c", 8 * min(ks, 16)), 0, 8 * s))
                }
            }
            return .top
        }

        mutating func symbol(for loc: VSALocation) -> Expr {
            let name: String
            switch loc {
            case .register(let o, let s): name = "r\(o.hex):\(s)"
            case .stack(let o, let s): name = "s\(o):\(s)"
            }
            if env[name] == nil { env[name] = entryValue(loc); symLoc[name] = loc }
            return Expr.sym(name, 8 * min(loc.size, 16))
        }

        mutating func readRegister(_ offset: UInt64, _ size: Int) -> Expr {
            let present = (0..<size).filter { regs.bytes[offset + UInt64($0)] != nil }.count
            if present == 0 {
                let exact = VSALocation.register(offset: offset, size: size)
                if entry[exact] == nil, let r = vsa.topLevel(containing: offset), r.varnode.offset <= offset,
                   offset + UInt64(size) <= r.varnode.offset + UInt64(r.varnode.size), Int(r.varnode.size) <= 16 {
                    let container = VSALocation.register(offset: r.varnode.offset, size: Int(r.varnode.size))
                    let sym = symbol(for: container)
                    regs.write(r.varnode.offset, sym)
                    return regs.read(offset, size) { _, _ in Expr.const_(0, 8) }
                }
                let sym = symbol(for: exact)
                regs.write(offset, sym)
                return sym
            }
            var me = self
            let e = regs.read(offset, size) { store, byte in
                // Missing byte of a partly written register: the top-level register's entry value.
                if let r = me.vsa.topLevel(containing: byte), Int(r.varnode.size) <= 16 {
                    let sym = me.symbol(for: .register(offset: r.varnode.offset, size: Int(r.varnode.size)))
                    for i in 0..<Int(r.varnode.size) where store.bytes[r.varnode.offset + UInt64(i)] == nil {
                        store.bytes[r.varnode.offset + UInt64(i)] = Expr.extract(sym, 8 * i, 8)
                    }
                    return store.bytes[byte]!
                }
                let f = me.fresh("reg", 8)
                store.bytes[byte] = f
                return f
            }
            let filled = me.regs
            self = me
            regs = filled
            return e
        }

        mutating func writeRegister(_ offset: UInt64, _ value: Expr) {
            regs.write(offset, value)
            for i in 0..<(value.width / 8) { writtenRegs.insert(offset + UInt64(i)) }
        }

        mutating func eval(_ e: Expr) -> AbsValue {
            var ev = AbsEvaluator(env: env)
            return ev.eval(e)
        }

        mutating func load(_ address: Expr, _ size: Int, space: SpaceKind) -> Expr {
            switch eval(address) {
            case .stack(let n):
                guard let k = n.singleton, let off = Int64(exactly: k) else { return fresh("load", 8 * size) }
                let key = UInt64(bitPattern: off)
                if stack.has(key, size) { return stack.read(key, size) { _, _ in Expr.const_(0, 8) } }
                if (0..<size).contains(where: { stack.bytes[key &+ UInt64($0)] != nil }) {
                    var me = self
                    let e = stack.read(key, size) { st, b in let f = me.fresh("stk", 8); st.bytes[b] = f; return f }
                    let s2 = me.stack
                    self = me
                    stack = s2
                    return e
                }
                let sym = symbol(for: .stack(offset: off, size: size))
                stack.write(key, sym)
                return sym
            case .num(let n):
                guard size <= 16, let addrs = n.elements(limit: options.maxTableEntries) else { return fresh("load", 8 * size) }
                var vals: [Int128] = []
                for a in addrs {
                    guard a >= 0, let v = vsa.readValue(UInt64(truncatingIfNeeded: a), size) else { return fresh("load", 8 * size) }
                    vals.append(Int128(v))
                }
                if vals.count == 1 { return Expr.const_(vals[0], 8 * size) }
                let f = fresh("table", 8 * size)
                env[f.name] = .num(.of(vals))
                return f
            case .top: return fresh("load", 8 * size)
            }
        }

        mutating func store(_ address: Expr, _ value: Expr, space: SpaceKind) {
            switch eval(address) {
            case .stack(let n):
                guard let k = n.singleton, let off = Int64(exactly: k) else { havocStack = true; return }
                stack.write(UInt64(bitPattern: off), value)
                for i in 0..<(value.width / 8) { writtenStack.insert(off + Int64(i)) }
            default:
                break       // stores through other pointers are not tracked
            }
        }

        mutating func fresh(_ hint: String, _ width: Int) -> Expr {
            freshCount += 1
            return Expr.sym("\(hint)#\(freshCount)@\(pc.hex)", width)
        }
    }

    struct BlockRun {
        var view: View
        var condition: (cond: Expr, taken: Address)?
        var indirect: [(site: Address, kind: IndirectResolution.Kind, value: AbsValue)] = []
    }

    /// Run a block from `entry`, stopping before `stopAt` when given.
    func run(_ block: BasicBlock, entry: VSAState, options: ValueSetOptions, stopAt: Address? = nil) -> BlockRun {
        var run = BlockRun(view: View(vsa: self, entry: entry, options: options))
        for addr in block.instructionAddresses {
            if addr == stopAt { break }
            guard let insn = decoder.decode(addr) else { break }
            run.view.pc = addr
            var uniq = ByteStore()
            var idx = 0
            var guardCount = 0
            loop: while idx < insn.ops.count, guardCount < 64 {
                guardCount += 1
                let exit = PcodeEvaluator.run(insn, from: idx, machine: &run.view, unique: &uniq)
                switch exit {
                case .done, .ret, .unsupported, .halt: break loop
                case .cbranch(let c, let t, let resume):
                    if case .address(let a) = t { run.condition = (c, a) }
                    idx = resume
                case .branch(let target):
                    if !target.isConst { run.indirect.append((addr, .jump, run.view.eval(target))) }
                    break loop
                case .call(let target, let indirect, let resume):
                    if indirect && !target.isConst { run.indirect.append((addr, .call, run.view.eval(target))) }
                    applyCall(&run.view)
                    idx = resume
                }
            }
        }
        return run
    }

    /// After a call: return registers are unknown; a pushed return address is popped.
    func applyCall(_ v: inout View) {
        for r in abi.returnRegisters { v.writeRegister(r.offset, v.fresh("ret", 8 * min(Int(r.size), 16))) }
        if abi.returnAddressStack != nil {
            let sp = abi.stackPointer
            let cur = v.readRegister(sp.offset, Int(sp.size))
            let shift = Expr.const_(abi.stackShift, cur.width)
            v.writeRegister(sp.offset, abi.stackGrowsDown ? Expr.add(cur, shift) : Expr.sub(cur, shift))
        }
    }

    /// Group written bytes into locations (runs, split at top-level register boundaries).
    private func runs<T: BinaryInteger>(_ bytes: Set<T>, split: (T) -> T?) -> [(T, Int)] {
        var out: [(T, Int)] = []
        for b in bytes.sorted() {
            if let last = out.last, last.0 + T(last.1) == b, last.1 < 16, split(b) == split(last.0) {
                out[out.count - 1].1 += 1
            } else {
                out.append((b, 1))
            }
        }
        return out
    }

    /// Exit state of a block run, refined by `overrides` (nil when the edge is infeasible).
    func exitState(_ r: BlockRun, refine: [Expr: (Int128, Int128)]) -> VSAState? {
        var view = r.view
        var overrides: [Expr: NumSet] = [:]
        for (term, (lo, hi)) in refine {
            var ev = AbsEvaluator(env: view.env)
            let cur = ev.eval(term)
            switch cur {
            case .num(let n):
                guard let c = n.clamp(lo, hi) else { return nil }
                overrides[term] = c
            case .top:
                if hi - lo < Int128(NumSet.maxValues) { overrides[term] = .of(Swift.stride(from: lo, through: hi, by: 1)) }
                else { overrides[term] = .interval(lo: lo, hi: hi, stride: 1) }
            case .stack: break
            }
        }
        var ev = AbsEvaluator(env: view.env, overrides: overrides)
        var out = r.view.entry
        if view.havocStack { out = out.filter { if case .stack = $0.key { return false }; return true } }
        func put(_ loc: VSALocation, _ v: AbsValue) {
            for k in out.keys where k.overlaps(loc) { out.removeValue(forKey: k) }
            if v != .top { out[loc] = v }
        }
        for (off, size) in runs(view.writtenRegs, split: { [self] in topLevel(containing: $0)?.varnode.offset }) {
            let e = view.regs.read(off, size) { _, _ in Expr.const_(0, 8) }
            put(.register(offset: off, size: size), ev.eval(e))
        }
        for (off, size) in runs(view.writtenStack, split: { _ in 0 }) {
            let key = UInt64(bitPattern: off)
            let e = view.stack.read(key, size) { _, _ in Expr.const_(0, 8) }
            put(.stack(offset: off, size: size), ev.eval(e))
        }
        // Refined entry values of locations the block did not overwrite.
        for (term, n) in overrides {
            var loc: VSALocation?
            if term.op == .sym { loc = view.symLoc[term.name] }
            else if term.op == .extract, term.value == 0, term.width % 8 == 0, term.args[0].op == .sym,
                    case .register(let o, _)? = view.symLoc[term.args[0].name] {
                loc = .register(offset: o, size: term.width / 8)
            }
            guard let l = loc else { continue }
            let written: Bool
            switch l {
            case .register(let o, let s): written = (0..<s).contains { view.writtenRegs.contains(o + UInt64($0)) }
            case .stack(let o, let s): written = (0..<s).contains { view.writtenStack.contains(o + Int64($0)) }
            }
            if !written {
                // Keep a wider container entry; the refined narrower view is read first.
                for k in out.keys where k.overlaps(l) && k.size <= l.size && k != l { out.removeValue(forKey: k) }
                out[l] = .num(n)
            }
        }
        return out
    }

    static func join(_ a: VSAState, _ b: VSAState) -> VSAState {
        var r: VSAState = [:]
        for (k, v) in a { if let u = b[k] { let j = v.join(u); if j != .top { r[k] = j } } }
        return r
    }

    // MARK: Analysis

    public func analyze(_ f: FunctionInfo, options: ValueSetOptions = .init()) -> ValueSetResult {
        let blocks = Dictionary(f.blocks.map { ($0.start, $0) }, uniquingKeysWith: { a, _ in a })
        let entryBlock = blocks[f.address] != nil ? f.address : (f.blocks.first?.start ?? f.address)
        let sp = abi.stackPointer
        var states: [Address: VSAState] = [entryBlock: [.register(offset: sp.offset, size: Int(sp.size)): .stack(.const_(0))]]
        var visits: [Address: Int] = [:]
        var work: [Address] = [entryBlock]
        var inWork: Set<Address> = [entryBlock]
        var total = 0
        var converged = true
        while let b = work.popLast() {
            inWork.remove(b)
            total += 1
            if total > options.maxBlockVisits { converged = false; break }
            guard let block = blocks[b], let st = states[b] else { continue }
            let r = run(block, entry: st, options: options)
            var succs = block.successors
            for ind in r.indirect where ind.kind == .jump {
                if case .num(let n) = ind.value, let xs = n.elements(limit: options.maxTargets) {
                    succs += xs.compactMap { x in x >= 0 && blocks[UInt64(truncatingIfNeeded: x)] != nil ? UInt64(truncatingIfNeeded: x) : nil }
                }
            }
            for s in Set(succs) where blocks[s] != nil {
                var refine: [Expr: (Int128, Int128)] = [:]
                if let c = r.condition, c.taken != block.end {
                    refine = Refinement.refine(c.cond, s == c.taken)
                }
                guard let out = exitState(r, refine: refine) else { continue }
                let new: VSAState
                if let old = states[s] {
                    var j = Self.join(old, out)
                    visits[s, default: 0] += 1
                    if visits[s]! > options.widenAfter {
                        for (k, v) in j { if let o = old[k] { let wv = v.widen(from: o, width: 8 * k.size); if wv == .top { j.removeValue(forKey: k) } else { j[k] = wv } } }
                    }
                    if j == old { continue }
                    new = j
                } else {
                    new = out
                }
                states[s] = new
                if inWork.insert(s).inserted { work.append(s) }
            }
        }
        // Final pass: indirect sites with the fixpoint states.
        var resolutions: [IndirectResolution] = []
        for block in f.blocks {
            guard let st = states[block.start] else { continue }
            let r = run(block, entry: st, options: options)
            for ind in r.indirect { resolutions.append(resolve(ind.site, ind.kind, ind.value, options: options)) }
        }
        resolutions.sort { $0.site < $1.site }
        return ValueSetResult(function: f.address, blockStates: states, resolutions: resolutions, blockVisits: total, converged: converged)
    }

    func resolve(_ site: Address, _ kind: IndirectResolution.Kind, _ v: AbsValue, options: ValueSetOptions) -> IndirectResolution {
        guard case .num(let n) = v, let xs = n.elements(limit: options.maxTargets) else {
            return IndirectResolution(site: site, kind: kind, targets: [], resolved: false, value: v.description)
        }
        let addrs = xs.filter { $0 >= 0 }.map { UInt64(truncatingIfNeeded: $0) }
        let code = addrs.filter { program.image.isExecutable($0) }
        let imports = addrs.filter { !program.image.isExecutable($0) }.compactMap { emulator.importName($0) }
        var r = IndirectResolution(site: site, kind: kind, targets: code.sorted(),
                                   resolved: code.count + imports.count == xs.count && !xs.isEmpty, value: v.description)
        r.imports = imports.sorted()
        if !imports.isEmpty, code.isEmpty { r.value = imports.count == 1 ? imports[0] : "{" + imports.joined(separator: ", ") + "}" }
        return r
    }

    /// Abstract value of a register (or stack slot) just before `address` executes.
    public func value(of loc: VSALocation, at address: Address, in result: ValueSetResult, function f: FunctionInfo,
                      options: ValueSetOptions = .init()) -> AbsValue? {
        guard let block = f.blocks.first(where: { address >= $0.start && address < $0.end }), let st = result.blockStates[block.start] else { return nil }
        var r = run(block, entry: st, options: options, stopAt: address)
        let e: Expr
        switch loc {
        case .register(let o, let s): e = r.view.readRegister(o, min(s, 16))
        case .stack(let o, let s):
            r.view.env["__sp0"] = .stack(.const_(0))
            e = r.view.load(Expr.add(Expr.sym("__sp0", 64), Expr.const_(o, 64)), min(s, 16), space: .ram)
        }
        return r.view.eval(e)
    }

    /// The resolved indirect targets as cross references (call or jump).
    public static func references(_ r: ValueSetResult) -> [XRef] {
        r.resolutions.flatMap { res in res.targets.map { XRef(from: res.site, to: $0, kind: res.kind == .call ? .call : .jump) } }
    }
}
