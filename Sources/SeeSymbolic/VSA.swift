public import SeeCore
public import SeeLoaders
public import SeeSleigh
public import SeeAnalysis
public import SeeEmulator
import Foundation

/// An abstract storage location (an a-loc): a register byte range, a stack slot relative to
/// the function's entry stack pointer, a global at an absolute address, or a field of the
/// memory a heap allocation site returned. Two flags record facts that joins intersect:
/// `framePrivate` (the frame's address was never stored to memory or passed to a call, so
/// stores through unknown pointers cannot reach it) and `globalsIntact` (no store through an
/// unknown pointer happened, so globals nobody stored keep their image values).
public enum VSALocation: Hashable, Sendable, Comparable {
    case register(offset: UInt64, size: Int)
    case stack(offset: Int64, size: Int)
    case global(address: UInt64, size: Int)
    case heap(site: Address, offset: Int64, size: Int)
    case framePrivate
    case globalsIntact

    /// (region kind, region id, low, high).
    var range: (Int, UInt64, Int128, Int128) {
        switch self {
        case .register(let o, let s): (0, 0, Int128(o), Int128(o) + Int128(s))
        case .stack(let o, let s): (1, 0, Int128(o), Int128(o) + Int128(s))
        case .global(let a, let s): (2, 0, Int128(a), Int128(a) + Int128(s))
        case .heap(let site, let o, let s): (3, site, Int128(o), Int128(o) + Int128(s))
        case .framePrivate: (4, 0, 0, 1)
        case .globalsIntact: (5, 0, 0, 1)
        }
    }

    func overlaps(_ o: VSALocation) -> Bool {
        let a = range, b = o.range
        return a.0 == b.0 && a.1 == b.1 && a.2 < b.3 && b.2 < a.3
    }

    public var size: Int {
        switch self {
        case .register(_, let s), .stack(_, let s), .global(_, let s), .heap(_, _, let s): s
        case .framePrivate, .globalsIntact: 1
        }
    }

    var isMemory: Bool { switch self { case .global, .heap: true; default: false } }

    public static func < (a: VSALocation, b: VSALocation) -> Bool {
        let x = a.range, y = b.range
        if x.0 != y.0 { return x.0 < y.0 }
        if x.1 != y.1 { return x.1 < y.1 }
        return x.2 != y.2 ? x.2 < y.2 : x.3 < y.3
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
    /// A writable global that no instruction outside the function is known to write (no write
    /// reference) starts as its image value. Off: writable globals start unknown.
    public var globalsFromImage = true
    /// Levels of callees analysed for a return-value summary (0: calls return ⊤).
    public var summaryDepth = 2
    /// Signed comparisons refine values the way unsigned ones do.
    public var signedRefinement = true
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
    /// Join of the return register over the function's returns (nil: it never returns).
    public var returnValue: AbsValue?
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
        case .global(let a, let s):
            return "[\(a.hex):\(s)]"
        case .heap(let site, let o, let s):
            return "heap@\(site.hex)[\(o < 0 ? "-" : "+")0x\(String(o.magnitude, radix: 16)):\(s)]"
        case .framePrivate:
            return "frame_private"
        case .globalsIntact:
            return "globals_intact"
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
        guard readOnly(a) else { return nil }
        return imageValue(a, size)
    }

    /// The image's bytes at `a` as a number in the language's byte order.
    func imageValue(_ a: Address, _ size: Int) -> UInt128? {
        guard size <= 16, let b = emulator.readMemory(a, count: size) else { return nil }
        var v: UInt128 = 0
        for (i, x) in b.enumerated() { v |= UInt128(x) << UInt128(abi.bigEndian ? 8 * (size - 1 - i) : 8 * i) }
        return v
    }

    /// The function being analysed (for `writtenElsewhere`).
    var currentBlocks: [BasicBlock] = []
    private var writeCache: [Address: Bool] = [:]

    /// Whether an instruction outside the current function is known to store into
    /// `a ..< a+size` (a write reference from constant propagation).
    func writtenElsewhere(_ a: Address, _ size: Int) -> Bool {
        if let c = writeCache[a] { return c }
        var r = false
        let lo = a >= 15 ? a - 15 : 0
        outer: for t in lo..<(a &+ UInt64(size)) {
            for x in program.xrefs(to: t) where x.kind == .write {
                let inside = currentBlocks.contains { x.from >= $0.start && x.from < $0.end }
                if !inside { r = true; break outer }
            }
        }
        writeCache[a] = r
        return r
    }

    /// Calls that return fresh heap memory.
    static let allocators: Set<String> = ["malloc", "calloc", "realloc", "reallocf", "valloc", "aligned_alloc", "strdup", "strndup",
                                          "Znwm", "Znam", "Znwj", "Znaj", "HeapAlloc", "LocalAlloc", "GlobalAlloc", "VirtualAlloc"]

    func isAllocator(_ target: Address) -> Bool {
        guard let full = emulator.importName(target) ?? program.name(at: target) else { return false }
        var n = Substring(full)
        while n.hasPrefix("_") { n = n.dropFirst() }
        if let at = n.firstIndex(of: "@") { n = n[..<at] }
        return Self.allocators.contains(String(n))
    }

    // MARK: Block machine

    struct View: PcodeMachine {
        let vsa: ValueSetAnalysis
        let entry: VSAState
        let options: ValueSetOptions
        var regs: ByteStore
        var stack: ByteStore
        var globals: ByteStore
        var heaps: [Address: ByteStore] = [:]
        var writtenRegs = Set<UInt64>()
        var writtenStack = Set<Int64>()
        var writtenGlobals = Set<UInt64>()
        var writtenHeap: [Address: Set<Int64>] = [:]
        var havocStack = false
        /// A store through an unknown pointer: every global and heap a-loc is unknown.
        var havocMemory = false
        /// Heap sites whose a-locs are all unknown (a store at an unbounded offset).
        var havocHeap = Set<Address>()
        /// The frame's address was stored to memory or passed to a call.
        var escaped: Bool
        var env: [String: AbsValue] = [:]
        var symLoc: [String: VSALocation] = [:]
        var freshCount = 0
        var pc: Address = 0
        var bigEndian: Bool { vsa.abi.bigEndian }
        /// Most addresses a load or store through a writable pointer set is split over.
        static let maxAliases = 16

        init(vsa: ValueSetAnalysis, entry: VSAState, options: ValueSetOptions) {
            self.vsa = vsa; self.entry = entry; self.options = options
            let be = vsa.abi.bigEndian
            regs = ByteStore(bigEndian: be); stack = ByteStore(bigEndian: be); globals = ByteStore(bigEndian: be)
            escaped = entry[.framePrivate] == nil
        }

        /// Low bit of sub-register `o ..< o+s` inside register `ko ..< ko+ks`.
        func subBit(_ o: UInt64, _ s: Int, in ko: UInt64, _ ks: Int) -> Int {
            bigEndian ? 8 * (Int(ko) + ks - Int(o) - s) : 8 * Int(o - ko)
        }

        /// The entry value of a location: exact entry, a truncated containing entry, the image
        /// value of a global nothing else writes, or ⊤.
        func entryValue(_ loc: VSALocation) -> AbsValue {
            if let v = entry[loc] { return v }
            switch loc {
            case .register(let o, let s):
                for (k, v) in entry {
                    guard case .register(let ko, let ks) = k, ko <= o, o + UInt64(s) <= ko + UInt64(ks), ks > s else { continue }
                    var ev = AbsEvaluator(env: ["c": v])
                    return ev.eval(Expr.extract(Expr.sym("c", 8 * min(ks, 16)), subBit(o, s, in: ko, ks), 8 * s))
                }
            case .global(let a, let s):
                if options.globalsFromImage, entry[.globalsIntact] != nil, !vsa.writtenElsewhere(a, s),
                   let v = vsa.imageValue(a, s) { return .num(.const_(Int128(v))) }
            default: break
            }
            return .top
        }

        mutating func symbol(for loc: VSALocation) -> Expr {
            let name: String
            switch loc {
            case .register(let o, let s): name = "r\(o.hex):\(s)"
            case .stack(let o, let s): name = "s\(o):\(s)"
            case .global(let a, let s): name = "g\(a.hex):\(s)"
            case .heap(let site, let o, let s): name = "h\(site.hex)\(o):\(s)"
            case .framePrivate, .globalsIntact: name = "flag"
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
                        store.bytes[r.varnode.offset + UInt64(i)] = Expr.extract(sym, store.bitOffset(i, of: Int(r.varnode.size)), 8)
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
                // Read-only tables: every entry's fixed value.
                var vals: [Int128] = []
                var fixed = true
                for a in addrs {
                    guard a >= 0, let v = vsa.readValue(UInt64(truncatingIfNeeded: a), size) else { fixed = false; break }
                    vals.append(Int128(v))
                }
                if fixed {
                    if vals.count == 1 { return Expr.const_(vals[0], 8 * size) }
                    let f = fresh("table", 8 * size)
                    env[f.name] = .num(.of(vals))
                    return f
                }
                // Writable memory: the global a-locs (stored values, or image values nobody else writes).
                guard addrs.count <= Self.maxAliases, addrs.allSatisfy({ $0 >= 0 }) else { return fresh("load", 8 * size) }
                return joined(addrs.map { a in
                    let u = UInt64(truncatingIfNeeded: a)
                    return vsa.readOnly(u) ? vsa.readValue(u, size).map { Expr.const_($0, 8 * size) } ?? fresh("load", 8 * size) : loadGlobal(u, size)
                }, 8 * size)
            case .heap(let site, let n):
                guard let offs = n.elements(limit: Self.maxAliases) else { return fresh("load", 8 * size) }
                return joined(offs.map { loadHeap(site, Int64(truncatingIfNeeded: $0), size) }, 8 * size)
            case .top: return fresh("load", 8 * size)
            }
        }

        /// One expression whose abstract value joins those of `es`.
        mutating func joined(_ es: [Expr], _ width: Int) -> Expr {
            if es.count == 1 { return es[0] }
            let v = es.dropFirst().reduce(eval(es[0])) { $0.join(eval($1)) }
            let f = fresh("join", width)
            env[f.name] = v
            return f
        }

        /// Read `size` bytes of a byte store, filling bytes nobody wrote from `entrySymbol`.
        mutating func readStore(_ store: inout ByteStore, _ key: UInt64, _ size: Int, entry loc: VSALocation) -> Expr {
            if store.has(key, size) { return store.read(key, size) { _, _ in Expr.const_(0, 8) } }
            if (0..<size).contains(where: { store.bytes[key &+ UInt64($0)] != nil }) {
                var me = self
                let e = store.read(key, size) { st, b in let f = me.fresh("mem", 8); st.bytes[b] = f; return f }
                freshCount = me.freshCount
                return e
            }
            let sym = symbol(for: loc)
            store.write(key, sym)
            return sym
        }

        mutating func loadGlobal(_ a: UInt64, _ size: Int) -> Expr {
            var g = globals
            let e = readStore(&g, a, size, entry: .global(address: a, size: size))
            globals = g
            return e
        }

        mutating func loadHeap(_ site: Address, _ off: Int64, _ size: Int) -> Expr {
            var h = heaps[site] ?? ByteStore(bigEndian: bigEndian)
            let e = readStore(&h, UInt64(bitPattern: off), size, entry: .heap(site: site, offset: off, size: size))
            heaps[site] = h
            return e
        }

        mutating func storeGlobal(_ a: UInt64, _ value: Expr) {
            globals.write(a, value)
            for i in 0..<(value.width / 8) { writtenGlobals.insert(a &+ UInt64(i)) }
        }

        mutating func storeHeap(_ site: Address, _ off: Int64, _ value: Expr) {
            var h = heaps[site] ?? ByteStore(bigEndian: bigEndian)
            h.write(UInt64(bitPattern: off), value)
            heaps[site] = h
            for i in 0..<(value.width / 8) { writtenHeap[site, default: []].insert(off + Int64(i)) }
        }

        /// A store through an unknown pointer: globals and heap a-locs become unknown, and the
        /// frame too once its address escaped.
        mutating func havocAll() {
            havocMemory = true
            globals = ByteStore(bigEndian: bigEndian); writtenGlobals = []
            heaps = [:]; writtenHeap = [:]
            if escaped { havocStack = true }
        }

        mutating func store(_ address: Expr, _ value: Expr, space: SpaceKind) {
            let size = value.width / 8
            if case .stack = eval(value) { escaped = true }
            switch eval(address) {
            case .stack(let n):
                guard let k = n.singleton, let off = Int64(exactly: k) else { havocStack = true; return }
                stack.write(UInt64(bitPattern: off), value)
                for i in 0..<size { writtenStack.insert(off + Int64(i)) }
            case .num(let n):
                guard let addrs = n.elements(limit: Self.maxAliases), addrs.allSatisfy({ $0 >= 0 }) else { havocAll(); return }
                if addrs.count == 1 { storeGlobal(UInt64(truncatingIfNeeded: addrs[0]), value); return }
                // Weak update: each possible target keeps its old value or takes the new one.
                for a in addrs {
                    let u = UInt64(truncatingIfNeeded: a)
                    let old = loadGlobal(u, size)
                    storeGlobal(u, joined([old, value], 8 * size))
                }
            case .heap(let site, let n):
                guard let offs = n.elements(limit: Self.maxAliases) else { havocHeap.insert(site); heaps[site] = nil; writtenHeap[site] = nil; return }
                // Strong update of the most recent allocation at the site; weak for several offsets.
                if offs.count == 1 { storeHeap(site, Int64(truncatingIfNeeded: offs[0]), value); return }
                for o in offs {
                    let off = Int64(truncatingIfNeeded: o)
                    let old = loadHeap(site, off, size)
                    storeHeap(site, off, joined([old, value], 8 * size))
                }
            case .top:
                havocAll()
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
        /// Return-register value where the block returns.
        var returnValue: AbsValue?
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
                case .done, .unsupported, .halt: break loop
                case .ret:
                    if let r = abi.returnRegisters.last {
                        let v = run.view.eval(run.view.readRegister(r.offset, min(Int(r.size), 16)))
                        run.returnValue = run.returnValue.map { $0.join(v) } ?? v
                    }
                    break loop
                case .cbranch(let c, let t, let resume):
                    if case .address(let a) = t { run.condition = (c, a) }
                    idx = resume
                case .branch(let target):
                    // Indirect even when the target folded to a constant (e.g. through memory).
                    if !target.isConst || insn.ops.contains(where: { $0.code == .branchind }) {
                        run.indirect.append((addr, .jump, run.view.eval(target)))
                    }
                    break loop
                case .call(let target, let indirect, let resume):
                    let tv = run.view.eval(target)
                    if indirect { run.indirect.append((addr, .call, tv)) }
                    applyCall(&run.view, target: tv, site: addr, options: options)
                    idx = resume
                }
            }
        }
        return run
    }

    private var summaries: [Address: AbsValue] = [:]
    private var summarising = Set<Address>()

    /// The abstract return value of the function at `target` (⊤ when unknown).
    func returnSummary(_ target: Address, options: ValueSetOptions) -> AbsValue {
        if let s = summaries[target] { return s }
        guard options.summaryDepth > 0, !summarising.contains(target), let f = program.function(at: target),
              f.kind == .normal, !f.blocks.isEmpty else { return .top }
        summarising.insert(target)
        var o = options
        o.summaryDepth -= 1
        o.maxBlockVisits = min(o.maxBlockVisits, 4000)
        let saved = currentBlocks
        let r = analyze(f, options: o)
        currentBlocks = saved
        summarising.remove(target)
        // Values relative to the callee's own frame mean nothing to the caller.
        var v = r.returnValue ?? .top
        if case .stack = v { v = .top }
        if !r.converged { v = .top }
        summaries[target] = v
        return v
    }

    /// After a call: the return register gets the allocation site (allocators), the callee's
    /// summary, or ⊤; memory the callee may write through escaping pointers, and globals other
    /// functions write, become unknown; a pushed return address is popped.
    func applyCall(_ v: inout View, target: AbsValue, site: Address, options: ValueSetOptions) {
        // Pointer arguments escape to the callee.
        for a in abi.argumentRegisters {
            switch v.eval(v.readRegister(a.offset, min(Int(a.size), 16))) {
            case .stack(let n):
                v.escaped = true
                // The callee may write the frame from the pointer upward (toward the entry SP).
                let from = n.lo
                for loc in v.entry.keys {
                    if case .stack(let o, let s) = loc, Int128(o) + Int128(s) > from {
                        v.stack.write(UInt64(bitPattern: o), v.fresh("callee", 8 * min(s, 16)))
                        for i in 0..<s { v.writtenStack.insert(o + Int64(i)) }
                    }
                }
                for o in v.writtenStack where Int128(o) >= from { v.stack.bytes[UInt64(bitPattern: o)] = v.fresh("callee", 8) }
            case .heap(let s, _):
                v.havocHeap.insert(s); v.heaps[s] = nil; v.writtenHeap[s] = nil
            default: break
            }
        }
        // Globals that other functions store to may have changed.
        for loc in v.entry.keys {
            if case .global(let a, let s) = loc, writtenElsewhere(a, s) { v.storeGlobal(a, v.fresh("callee", 8 * min(s, 16))) }
        }
        for b in v.writtenGlobals where writtenElsewhere(b, 1) { v.globals.bytes[b] = v.fresh("callee", 8) }
        let constTarget: Address? = {
            if case .num(let n) = target, let t = n.singleton, t >= 0 { return UInt64(truncatingIfNeeded: t) }
            return nil
        }()
        for (i, r) in abi.returnRegisters.reversed().enumerated() {
            let w = 8 * min(Int(r.size), 16)
            let e = v.fresh("ret", w)
            if i == 0, let t = constTarget {
                v.env[e.name] = isAllocator(t) ? .heap(site: site, .const_(0)) : returnSummary(t, options: options)
            }
            v.writeRegister(r.offset, e)
        }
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
    func exitState(_ r: BlockRun, refine: [Expr: Refinement.Bound]) -> VSAState? {
        var view = r.view
        var overrides: [Expr: NumSet] = [:]
        for (term, bound) in refine {
            var ev = AbsEvaluator(env: view.env)
            let cur = ev.eval(term)
            switch cur {
            case .num(let n):
                guard let c = bound.apply(n, width: term.width) else { return nil }
                overrides[term] = c
            case .top:
                if let c = bound.asSet(width: term.width) { overrides[term] = c }
            case .stack, .heap: break
            }
        }
        var ev = AbsEvaluator(env: view.env, overrides: overrides)
        var out = r.view.entry
        func drop(_ p: (VSALocation) -> Bool) { out = out.filter { !p($0.key) } }
        if view.havocStack { drop { if case .stack = $0 { return true }; return false } }
        if view.havocMemory { drop { $0.isMemory || $0 == .globalsIntact } }
        if !view.havocHeap.isEmpty { drop { if case .heap(let s, _, _) = $0 { return view.havocHeap.contains(s) }; return false } }
        if view.escaped { out.removeValue(forKey: .framePrivate) }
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
        for (a, size) in runs(view.writtenGlobals, split: { _ in 0 }) {
            let e = view.globals.read(a, size) { _, _ in Expr.const_(0, 8) }
            put(.global(address: a, size: size), ev.eval(e))
        }
        for (site, bytes) in view.writtenHeap {
            guard let store = view.heaps[site] else { continue }
            var st = store
            for (off, size) in runs(bytes, split: { _ in 0 }) {
                let e = st.read(UInt64(bitPattern: off), size) { _, _ in Expr.const_(0, 8) }
                put(.heap(site: site, offset: off, size: size), ev.eval(e))
            }
        }
        // Refined entry values of locations the block did not overwrite.
        for (term, n) in overrides {
            var loc: VSALocation?
            if term.op == .sym { loc = view.symLoc[term.name] }
            else if term.op == .extract, term.width % 8 == 0, term.args[0].op == .sym,
                    case .register(let o, let s)? = view.symLoc[term.args[0].name] {
                // The sub-register holding these bits (byte order decides its offset).
                let lowByte = Int(term.value) / 8, n = term.width / 8
                if Int(term.value) % 8 == 0, lowByte + n <= s {
                    loc = .register(offset: abi.bigEndian ? o + UInt64(s - lowByte - n) : o + UInt64(lowByte), size: n)
                }
            }
            guard let l = loc else { continue }
            let written: Bool
            switch l {
            case .register(let o, let s): written = (0..<s).contains { view.writtenRegs.contains(o + UInt64($0)) }
            case .stack(let o, let s): written = view.havocStack || (0..<s).contains { view.writtenStack.contains(o + Int64($0)) }
            case .global(let a, let s): written = view.havocMemory || (0..<s).contains { view.writtenGlobals.contains(a &+ UInt64($0)) }
            case .heap(let site, let o, let s):
                written = view.havocMemory || view.havocHeap.contains(site) || (0..<s).contains { view.writtenHeap[site]?.contains(o + Int64($0)) == true }
            case .framePrivate, .globalsIntact: written = true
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
        currentBlocks = f.blocks
        var states: [Address: VSAState] = [entryBlock: [.register(offset: sp.offset, size: Int(sp.size)): .stack(.const_(0)),
                                                        .framePrivate: .const_(1), .globalsIntact: .const_(1)]]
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
                var refine: [Expr: Refinement.Bound] = [:]
                if let c = r.condition, c.taken != block.end {
                    refine = Refinement.refine(c.cond, s == c.taken, signed: options.signedRefinement)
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
        var returnValue: AbsValue?
        for block in f.blocks {
            guard let st = states[block.start] else { continue }
            let r = run(block, entry: st, options: options)
            for ind in r.indirect { resolutions.append(resolve(ind.site, ind.kind, ind.value, options: options)) }
            if let rv = r.returnValue { returnValue = returnValue.map { $0.join(rv) } ?? rv }
        }
        resolutions.sort { $0.site < $1.site }
        return ValueSetResult(function: f.address, blockStates: states, resolutions: resolutions, blockVisits: total,
                              converged: converged, returnValue: returnValue)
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
        case .global(let a, let s):
            e = r.view.loadGlobal(a, min(s, 16))
        case .heap(let site, let o, let s):
            e = r.view.loadHeap(site, o, min(s, 16))
        case .framePrivate, .globalsIntact:
            return st[loc]
        }
        return r.view.eval(e)
    }

    /// The resolved indirect targets as cross references (call or jump).
    public static func references(_ r: ValueSetResult) -> [XRef] {
        r.resolutions.flatMap { res in res.targets.map { XRef(from: res.site, to: $0, kind: res.kind == .call ? .call : .jump) } }
    }
}
