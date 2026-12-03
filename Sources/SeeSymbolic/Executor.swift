public import SeeCore
public import SeeLoaders
public import SeeSleigh
public import SeeAnalysis
public import SeeEmulator
import Foundation

public enum SearchStrategy: String, Sendable, CaseIterable { case dfs, bfs }

public struct SymbolicOptions: Sendable {
    public var strategy: SearchStrategy = .dfs
    /// Times one instruction may run on a single path before the path is dropped.
    public var loopBound = 8
    /// Total states (paths) created before the search stops.
    public var maxStates = 4096
    /// Total instructions executed over all paths.
    public var maxSteps = 200_000
    /// Instructions on a single path.
    public var maxPathSteps = 20_000
    /// Nested calls stepped into before further calls are skipped.
    public var maxCallDepth = 4
    public var callPolicy: CallPolicy = .skipImports
    /// Per-target overrides (`skip` with an optional concrete return value, or `stepInto`).
    public var callHooks: [Address: CallHook] = [:]
    /// Registers with concrete starting values (others start as symbols named after them).
    public var registers: [String: UInt64] = [:]
    /// Concrete bytes placed in memory before the run.
    public var memory: [(address: Address, bytes: [UInt8])] = []
    /// Symbolic buffers: each byte is a symbol `name[i]`.
    public var symbolicMemory: [(address: Address, size: Int, name: String)] = []
    /// Paths reaching these addresses are dropped.
    public var avoid: Set<Address> = []
    /// Stop after this many paths reached the target.
    public var maxSolutions = 1
    /// Indirect branch/call targets enumerated per symbolic target.
    public var maxIndirectTargets = 16
    /// Possible addresses a symbolic pointer may take and still be modelled exactly: a load becomes
    /// an if-then-else over them, a store a conditional write at each.
    public var maxPointerValues = 32
    /// Stores through pointers with more possible values are kept as symbolic writes (a lazy
    /// array: later loads compare their address with each); beyond this many, they are concretised.
    public var maxSymbolicWrites = 16
    /// System calls (`syscall`, `svc`, `int 0x80`, …): nil picks the ABI from the image format
    /// (Mach-O: macOS, ELF: Linux, otherwise none).
    public var syscalls: SyscallABI? = nil
    /// Skipped imports with a model (malloc/calloc/realloc/free, memset/memcpy/memmove, strlen)
    /// run that model instead of returning a fresh symbol.
    public var modelLibrary = true
    /// Skipped calls overwrite the convention's caller-saved registers with fresh symbols.
    public var clobberCallerSaved = true
    /// Bytes of writable memory a skipped call havocs behind each concrete pointer argument
    /// (0: none).
    public var havocPointerArguments = 64
    /// Most bytes one `read` system call or modelled memset/memcpy writes.
    public var maxModelBytes = 4096
    /// Wall-clock limit in seconds.
    public var timeout: Double = 30
    /// SAT conflicts per solver call.
    public var conflictBudget = 200_000
    /// Calling convention for argument names and frame setup (as in `EmulatorOptions`).
    public var callingConvention: String? = nil

    public init() {}
}

/// A branch decision on a path.
public struct PathDecision: Sendable, Hashable {
    public var address: Address
    /// Where execution went.
    public var target: Address
    public var taken: Bool
    public var kind: String
}

/// One symbolic path.
public struct SymState: @unchecked Sendable {
    public internal(set) var pc: Address
    var resume = 0
    var regs = ByteStore()
    var mem = ByteStore()
    /// Path condition (each a width-1 expression).
    public internal(set) var constraints: [Expr] = []
    /// A satisfying assignment of `constraints` (symbols absent are free).
    public internal(set) var witness: [String: UInt128] = [:]
    var visits: [Address: Int] = [:]
    public internal(set) var steps = 0
    var callStack: [Address] = []
    public internal(set) var decisions: [PathDecision] = []
    /// Executed instruction addresses (capped).
    public internal(set) var trace: [Address] = []
    var freshCount = 0
    /// Stores through pointers with many possible values, oldest first.
    var symWrites: [SymWrite] = []
    /// For bytes stored concretely after symbolic writes: how many symbolic writes they supersede.
    var memGen: [UInt64: Int] = [:]
    /// Memory handed out by the heap, mmap and brk models.
    public internal(set) var regions: [MemRegion] = []
    var heapNext: UInt64 = 0
    var brk: UInt64 = 0
    /// Bytes consumed so far from each input stream (`stdin`, `fd3`, …) by the read model.
    var streams: [String: Int] = [:]
    /// Entry stack pointer of each frame stepped into (innermost last).
    var frameTops: [UInt64] = []
    /// The exit status, when the path ended in an exit system call.
    public internal(set) var exitStatus: Expr?

    static let traceCap = 4096
}

/// A store through a symbolic pointer that may alias many addresses.
struct SymWrite: @unchecked Sendable {
    var address: Expr
    var value: Expr
    var size: Int
    /// Unsigned bounds of `address` under the path condition at the time of the store.
    var lo: UInt64
    var hi: UInt64
}

/// A block of memory from the heap / mmap / brk models.
public struct MemRegion: Sendable, Hashable {
    public enum Fill: String, Sendable { case zero, symbolic }
    public var base: UInt64
    public var size: UInt64
    public var fill: Fill
    /// Name of the allocating call (symbols of uninitialised bytes are `name@base[i]`).
    public var source: String
}

/// How a path ended.
public enum PathEnd: String, Sendable {
    case reached, returned, exited, loopBound = "loop_bound", avoided, pathLimit = "path_limit", invalid, unimplemented
    case noReturn = "noreturn", unsupported, infeasible, solverLimit = "solver_limit", unresolved
}

public struct ExplorationStats: Sendable {
    public var states = 0
    public var steps = 0
    public var solverCalls = 0
    public var ends: [String: Int] = [:]
    /// Every feasible path was followed to its end (no budget ran out).
    public var exhaustive = true
    /// Which budget stopped the search, when one did.
    public var stoppedBy: String?
    public var elapsed: Double = 0
}

public struct Exploration {
    /// States positioned at the target (before it executes).
    public var reached: [SymState]
    /// States that returned past the start function (when collected).
    public var returned: [SymState]
    public var stats: ExplorationStats
}

/// Symbolic execution over SLEIGH p-code. Registers and memory hold bit-vector expressions;
/// memory is the program image (concrete, read through the emulator's paged memory with
/// loader fixups) with a symbolic overlay. Paths fork at branches whose condition the native
/// SAT solver finds satisfiable both ways.
///
/// Bound to one SLEIGH engine; use `SymbolicEngine.with(program:)` for a scoped run.
public final class SymbolicEngine {
    public let program: Program
    public let options: SymbolicOptions
    let engine: SleighEngine
    let emulator: Emulator
    public let abi: MachineABI
    let decoder: PcodeDecoder
    public let solver = BVSolver()
    private let topLevel: [RegisterInfo]
    private var registerNames: [UInt64: String] = [:]
    public internal(set) var stats = ExplorationStats()
    private var deadline = Date.distantFuture
    /// Entry stack pointer of the starting frame.
    public private(set) var entrySP: UInt64 = 0
    /// System-call numbering in effect (`.none`: syscalls are plain CALLOTHERs).
    public let syscallABI: SyscallABI
    /// Registers a skipped call overwrites (caller-saved, from the calling convention).
    let clobberRegisters: [Varnode]
    /// Where the heap / mmap model hands out memory.
    let heapBase: UInt64

    public init(program: Program, engine: SleighEngine, options: SymbolicOptions = .init()) throws(SeeError) {
        self.program = program
        self.options = options
        self.engine = engine
        var eo = EmulatorOptions()
        eo.callingConvention = options.callingConvention
        emulator = try Emulator(program: program, engine: engine, options: eo)
        abi = emulator.abi
        decoder = PcodeDecoder(engine: engine)
        topLevel = emulator.topLevelRegisters.sorted { $0.varnode.offset < $1.varnode.offset }
        solver.conflictBudget = options.conflictBudget
        syscallABI = options.syscalls ?? Self.defaultSyscallABI(program.image.format)
        clobberRegisters = Self.callerSaved(emulator: emulator, engine: engine, abi: abi)
        heapBase = Self.heapBase(abi: abi, image: program.image)
    }

    /// Run `body` with an engine from the program's pool.
    public static func with<R>(program: Program, options: SymbolicOptions = .init(),
                               _ body: (SymbolicEngine) throws(SeeError) -> R) throws(SeeError) -> R {
        do {
            return try program.engines.withEngine { e -> R in
                let s = try SymbolicEngine(program: program, engine: e, options: options)
                return try body(s)
            }
        } catch let e as SeeError {
            throw e
        } catch {
            throw .engine("\(error)")
        }
    }

    // MARK: Names

    public func registerName(offset: UInt64, size: Int) -> String? {
        engine.registerName(Varnode(space: abi.registerSpace, offset: offset, size: Int32(size)))
    }

    /// Names of the integer argument registers, in order.
    public var argumentRegisterNames: [String] {
        abi.argumentRegisters.compactMap { registerName(offset: $0.offset, size: Int($0.size)) }
    }

    public var returnRegisterName: String? {
        abi.returnRegisters.first.flatMap { registerName(offset: $0.offset, size: Int($0.size)) }
    }

    func registerVarnode(_ name: String) throws(SeeError) -> Varnode {
        guard let v = engine.registerVarnode(named: name) ?? engine.registerVarnode(named: name.uppercased()) ?? engine.registerVarnode(named: name.lowercased()) else {
            throw .invalidArgument(field: "register", message: "unknown register '\(name)' for \(engine.languageID)")
        }
        return v
    }

    private func topLevel(containing off: UInt64) -> RegisterInfo? {
        var lo = 0, hi = topLevel.count - 1, best: RegisterInfo?
        while lo <= hi {
            let mid = (lo + hi) / 2
            if topLevel[mid].varnode.offset <= off { best = topLevel[mid]; lo = mid + 1 } else { hi = mid - 1 }
        }
        guard let b = best, off < b.varnode.offset + UInt64(b.varnode.size) else { return nil }
        return b
    }

    // MARK: State setup

    public func initialState(at start: Address) throws(SeeError) -> SymState {
        var s = SymState(pc: start)
        s.regs.bigEndian = abi.bigEndian
        s.mem.bigEndian = abi.bigEndian
        s.heapNext = heapBase
        s.brk = heapBase &+ 0x4000_0000
        let sp = abi.stackPointer
        let top = abi.stackGrowsDown ? abi.stackTop : abi.stackLow
        entrySP = abi.stackGrowsDown ? top &- abi.stackShift : top &+ abi.stackShift
        if let spName = options.registers.first(where: { (try? registerVarnode($0.key)) == sp })?.value { entrySP = spName }
        s.regs.write(sp.offset, Expr.const_(entrySP, 8 * Int(sp.size)))
        if let slot = abi.returnAddressStack {
            s.mem.write(entrySP &+ UInt64(bitPattern: slot.offset), Expr.const_(abi.sentinel, 8 * slot.size))
        } else if let ra = abi.returnAddressRegister {
            s.regs.write(ra.offset, Expr.const_(abi.sentinel, 8 * Int(ra.size)))
        }
        for (name, value) in options.registers.sorted(by: { $0.key < $1.key }) {
            let v = try registerVarnode(name)
            let w = 8 * min(Int(v.size), 16)
            s.regs.write(v.offset, Expr.const_(UInt128(value), w))
        }
        for m in options.memory {
            for (i, b) in m.bytes.enumerated() { s.mem.bytes[m.address &+ UInt64(i)] = Expr.const_(UInt64(b), 8) }
        }
        for m in options.symbolicMemory {
            for i in 0..<m.size { s.mem.bytes[m.address &+ UInt64(i)] = Expr.sym("\(m.name)[\(i)]", 8) }
        }
        return s
    }

    // MARK: Machine view

    struct View: PcodeMachine {
        var s: SymState
        let ctx: SymbolicEngine

        mutating func readRegister(_ offset: UInt64, _ size: Int) -> Expr {
            let ctx = self.ctx
            return s.regs.read(offset, size) { store, byte in
                if let r = ctx.topLevel(containing: byte) {
                    let w = min(Int(r.varnode.size), 16)
                    if byte < r.varnode.offset + UInt64(w) {
                        let sym = Expr.sym(r.name.lowercased(), 8 * w)
                        for i in 0..<w where store.bytes[r.varnode.offset + UInt64(i)] == nil {
                            store.bytes[r.varnode.offset + UInt64(i)] = Expr.extract(sym, store.bitOffset(i, of: w), 8)
                        }
                        return store.bytes[byte]!
                    }
                }
                let e = Expr.sym("reg_\(byte.hex)", 8)
                store.bytes[byte] = e
                return e
            }
        }

        mutating func writeRegister(_ offset: UInt64, _ value: Expr) { s.regs.write(offset, value) }

        var bigEndian: Bool { ctx.abi.bigEndian }

        mutating func userOp(_ name: String, _ inputs: [Expr], outputBytes: Int) -> UserOpOutcome {
            ctx.syscall(&self, name: name, inputs: inputs, outputBytes: outputBytes)
        }

        static func pointer(_ address: Expr) -> Expr {
            address.width > 64 ? Expr.extract(address, 0, 64) : Expr.zext(address, 64)
        }

        mutating func load(_ address: Expr, _ size: Int, space: SpaceKind) -> Expr {
            guard let a = address.constValue else {
                let ptr = Self.pointer(address)
                let (vals, complete) = ctx.possible(ptr, in: &s, limit: ctx.options.maxPointerValues)
                guard let first = vals.first else { return fresh("load", 8 * size) }
                if complete && vals.count > 1 {
                    // Exact: an if-then-else over every address the pointer can hold.
                    var r = loadConcrete(UInt64(truncatingIfNeeded: first), size)
                    for v in vals.dropFirst() {
                        r = Expr.ite(Expr.eq(ptr, Expr.const_(v, 64)), loadConcrete(UInt64(truncatingIfNeeded: v), size), r)
                    }
                    return r
                }
                // Too many targets: concretise to one address.
                if !complete || vals.count > 1 { ctx.constrain(&s, Expr.eq(ptr, Expr.const_(first, 64))) }
                return loadConcrete(UInt64(truncatingIfNeeded: first), size)
            }
            return loadConcrete(UInt64(truncatingIfNeeded: a), size)
        }

        /// Memory at a concrete address: written bytes, model regions, the image; then every
        /// later symbolic write that may cover a byte.
        mutating func loadConcrete(_ a: UInt64, _ size: Int) -> Expr {
            let ctx = self.ctx
            let regions = s.regions
            let base = s.mem.read(a, size) { store, byte in
                let e = ctx.initialByte(byte, regions: regions)
                store.bytes[byte] = e
                return e
            }
            guard !s.symWrites.isEmpty else { return base }
            return applySymbolicWrites(a, size, base)
        }

        func applySymbolicWrites(_ a: UInt64, _ size: Int, _ base: Expr) -> Expr {
            var bytes: [Expr] = (0..<size).map { Expr.extract(base, s.mem.bitOffset($0, of: size), 8) }
            var changed = false
            for (idx, w) in s.symWrites.enumerated() {
                // Bytes a+j with w.lo ≤ a+j-k ≤ w.hi for some k < w.size.
                let (end, wrapped) = w.hi.addingReportingOverflow(UInt64(w.size))
                guard a &+ UInt64(size) > w.lo, wrapped || a <= end else { continue }
                for j in 0..<size {
                    let byteAddr = a &+ UInt64(j)
                    if let g = s.memGen[byteAddr], g > idx { continue }
                    for k in 0..<w.size {
                        let start = byteAddr &- UInt64(k)
                        guard start >= w.lo && start <= w.hi else { continue }
                        let cond = Expr.eq(w.address, Expr.const_(start, 64))
                        if cond.isFalse { continue }
                        bytes[j] = Expr.ite(cond, Expr.extract(w.value, s.mem.bitOffset(k, of: w.size), 8), bytes[j])
                        changed = true
                    }
                }
            }
            guard changed else { return base }
            var acc = bytes[0]
            for b in bytes.dropFirst() { acc = bigEndian ? Expr.concat(acc, b) : Expr.concat(b, acc) }
            return acc
        }

        /// A concrete store; it supersedes the symbolic writes made so far.
        mutating func storeConcrete(_ a: UInt64, _ value: Expr) {
            s.mem.write(a, value)
            if !s.symWrites.isEmpty {
                for i in 0..<(value.width / 8) { s.memGen[a &+ UInt64(i)] = s.symWrites.count }
            }
        }

        mutating func store(_ address: Expr, _ value: Expr, space: SpaceKind) {
            let ptr = Self.pointer(address)
            if let a = ptr.constValue { storeConcrete(UInt64(truncatingIfNeeded: a), value); return }
            let (vals, complete) = ctx.possible(ptr, in: &s, limit: ctx.options.maxPointerValues)
            guard let first = vals.first else { return }
            if complete {
                if vals.count == 1 { storeConcrete(UInt64(truncatingIfNeeded: first), value); return }
                // A conditional write at every possible address.
                let n = value.width / 8
                for v in vals {
                    let a = UInt64(truncatingIfNeeded: v)
                    let old = loadConcrete(a, n)
                    storeConcrete(a, Expr.ite(Expr.eq(ptr, Expr.const_(v, 64)), value, old))
                }
                return
            }
            if s.symWrites.count < ctx.options.maxSymbolicWrites,
               let lo = ctx.solver.extreme(of: ptr, assuming: s.constraints, maximum: false),
               let hi = ctx.solver.extreme(of: ptr, assuming: s.constraints, maximum: true) {
                ctx.stats.solverCalls += 2
                s.symWrites.append(SymWrite(address: ptr, value: value, size: value.width / 8,
                                            lo: UInt64(truncatingIfNeeded: lo), hi: UInt64(truncatingIfNeeded: hi)))
                return
            }
            ctx.constrain(&s, Expr.eq(ptr, Expr.const_(first, 64)))
            storeConcrete(UInt64(truncatingIfNeeded: first), value)
        }

        mutating func fresh(_ hint: String, _ width: Int) -> Expr {
            s.freshCount += 1
            return Expr.sym("\(hint)#\(s.freshCount)@\(s.pc.hex)", width)
        }
    }

    /// The value of a memory byte nobody wrote: image bytes are concrete; the stack and
    /// unmapped memory are symbols (`stack[±off]` relative to the entry stack pointer, `mem_ADDR`).
    func initialByte(_ a: UInt64, regions: [MemRegion] = []) -> Expr {
        for r in regions where a >= r.base && a &- r.base < r.size {
            return r.fill == .zero ? Expr.const_(0, 8) : Expr.sym("\(r.source)@\(r.base.hex)[\(a &- r.base)]", 8)
        }
        if a >= abi.stackLow && a < abi.stackTop &+ 0x10000 {
            let off = Int64(bitPattern: a &- entrySP)
            return Expr.sym("stack[\(off < 0 ? "-" : "+")0x\(String(off.magnitude, radix: 16))]", 8)
        }
        if let b = emulator.readMemory(a, count: 1)?.first { return Expr.const_(UInt64(b), 8) }
        return Expr.sym("mem_\(a.hex)", 8)
    }

    // MARK: Solver helpers

    func check(_ s: SymState, _ extra: [Expr]) -> BVSolver.Result {
        stats.solverCalls += 1
        return solver.check(assuming: s.constraints + extra)
    }

    /// Add a constraint that the witness may not satisfy; refresh the witness.
    func constrain(_ s: inout SymState, _ c: Expr) {
        if c.isTrue { return }
        s.constraints.append(c)
        if c.evaluate(s.witness) & 1 == 1 { return }
        if check(s, []) == .sat { s.witness = solver.model() }
    }

    /// Possible values of `e` on path `s` (constants short-circuit).
    func possible(_ e: Expr, in s: inout SymState, limit: Int) -> ([UInt128], Bool) {
        if let c = e.constValue { return ([c], true) }
        stats.solverCalls += 1
        // The witness value first, so a single answer is the one the path already allows.
        let wv = e.evaluate(s.witness)
        let (vals, complete) = solver.values(of: e, assuming: s.constraints, limit: limit)
        if vals.isEmpty { return ([wv], false) }
        return (vals.contains(wv) ? [wv] + vals.filter { $0 != wv } : vals, complete)
    }

    // MARK: Stepping

    enum Step {
        case next([SymState])
        case end(PathEnd, SymState)
    }

    /// Execute one instruction (or the rest of one) of `s`.
    func step(_ s0: SymState) -> [Step] {
        var s = s0
        guard let insn = decoder.decode(s.pc) else { return [.end(.invalid, s)] }
        if insn.unimplemented { return [.end(.unimplemented, s)] }
        if s.resume == 0 {
            s.steps += 1
            stats.steps += 1
            if s.trace.count < SymState.traceCap { s.trace.append(s.pc) }
        }
        var view = View(s: s, ctx: self)
        var uniq = ByteStore()
        let exit = PcodeEvaluator.run(insn, from: s.resume, machine: &view, unique: &uniq, userOpName: { [engine] in engine.userOpName($0) })
        s = view.s
        func advanced(_ st: SymState, resume: Int) -> SymState {
            var t = st
            if resume < insn.ops.count && resume > 0 { t.resume = resume } else { t.pc = insn.next; t.resume = 0 }
            return t
        }
        switch exit {
        case .done:
            var t = s
            t.pc = insn.next
            t.resume = 0
            return [.next([t])]
        case .unsupported(let m):
            _ = m
            return [.end(.unsupported, s)]
        case .halt:
            return [.end(.exited, s)]
        case .branch(let target):
            return resolve(target, in: s, kind: "indirect_jump").map { (t, st) -> Step in
                var n = st
                n.pc = t; n.resume = 0
                return t == abi.sentinel ? .end(.returned, n) : .next([n])
            }
        case .ret(let target):
            return resolve(target, in: s, kind: "return").map { (t, st) -> Step in
                var n = st
                if t == abi.sentinel { return .end(.returned, n) }
                if let top = n.callStack.last, top == t {
                    n.callStack.removeLast()
                    if !n.frameTops.isEmpty { n.frameTops.removeLast() }
                }
                n.pc = t; n.resume = 0
                return .next([n])
            }
        case .cbranch(let cond, let taken, let resume):
            func takenState(_ st: SymState) -> SymState {
                var t = st
                switch taken {
                case .address(let a): t.pc = a; t.resume = 0
                case .index(let k):
                    if k >= insn.ops.count { t.pc = insn.next; t.resume = 0 } else { t.resume = k }
                }
                return t
            }
            let wv = cond.evaluate(s.witness) & 1 == 1
            var out: [SymState] = []
            for side in [true, false] {
                let c = side ? cond : Expr.not(cond)
                var t = s
                t.constraints.append(c)
                if side != wv {
                    switch check(s, [c]) {
                    case .sat: t.witness = solver.model()
                    case .unsat: stats.ends[PathEnd.infeasible.rawValue, default: 0] += 1; continue
                    case .unknown: stats.ends[PathEnd.solverLimit.rawValue, default: 0] += 1; stats.exhaustive = false; continue
                    }
                }
                t = side ? takenState(t) : advanced(t, resume: resume)
                if case .address(let a) = taken {
                    t.decisions.append(PathDecision(address: insn.address, target: side ? a : t.pc, taken: side, kind: "branch"))
                }
                out.append(t)
            }
            if out.count > 1 { stats.states += 1 }
            return [.next(out)]
        case .call(let target, _, let resume):
            return resolve(target, in: s, kind: "indirect_call").map { (t, st) -> Step in
                callStep(st, target: t, insn: insn, resume: resume)
            }
        }
    }

    private func callStep(_ s: SymState, target t: Address, insn: LInsn, resume: Int) -> Step {
        var n = s
        let hook = options.callHooks[t]
        var stepInto: Bool
        switch hook {
        case .stepInto?: stepInto = true
        case .skip?: stepInto = false
        case nil:
            let isImport = emulator.importName(t) != nil
            let hasCode = program.image.isExecutable(t)
            switch options.callPolicy {
            case .skipAll: stepInto = false
            case .skipImports, .stepInto: stepInto = !isImport && hasCode
            }
            if n.callStack.count >= options.maxCallDepth { stepInto = false }
        }
        if t == abi.sentinel { return .end(.returned, n) }
        if stepInto {
            n.callStack.append(insn.next)
            var view = View(s: n, ctx: self)
            let sp = view.readRegister(abi.stackPointer.offset, Int(abi.stackPointer.size))
            n = view.s
            n.frameTops.append(sp.constValue.map { UInt64(truncatingIfNeeded: $0) } ?? entrySP)
            n.pc = t
            n.resume = 0
            return .next([n])
        }
        if emulator.isNoReturnTarget(t) { return .end(.noReturn, n) }
        // A modelled library function replaces the generic skip.
        if hook == nil, options.modelLibrary, let name = emulator.importName(t) ?? program.name(at: t),
           let modelled = modelCall(n, name: name, insn: insn, resume: resume) {
            return modelled
        }
        // Caller-saved registers and memory behind pointer arguments become unknown.
        n = havocForSkippedCall(n, site: insn.address)
        // Skip: pop a pushed return address, put a value in the return register.
        if abi.returnAddressStack != nil {
            let sp = abi.stackPointer
            var view = View(s: n, ctx: self)
            let cur = view.readRegister(sp.offset, Int(sp.size))
            let shift = Expr.const_(abi.stackShift, cur.width)
            view.writeRegister(sp.offset, abi.stackGrowsDown ? Expr.add(cur, shift) : Expr.sub(cur, shift))
            n = view.s
        }
        if let r = abi.returnRegisters.last {
            let w = 8 * min(Int(r.size), 16)
            let value: Expr
            if case .skip(let rv?)? = hook {
                value = Expr.const_(rv, w)
            } else {
                n.freshCount += 1
                let name = emulator.importName(t) ?? program.name(at: t) ?? t.hex
                value = Expr.sym("ret_\(name)#\(n.freshCount)@\(insn.address.hex)", w)
            }
            n.regs.write(r.offset, value)
        }
        if resume < insn.ops.count && resume > 0 { n.resume = resume } else { n.pc = insn.next; n.resume = 0 }
        return .next([n])
    }

    /// Concrete targets of a control transfer, each with the state constrained to it.
    private func resolve(_ target: Expr, in s: SymState, kind: String) -> [(Address, SymState)] {
        let t64 = target.width > 64 ? Expr.extract(target, 0, 64) : Expr.zext(target, 64)
        if let c = t64.constValue { return [(UInt64(truncatingIfNeeded: c), s)] }
        var st = s
        let (vals, complete) = possible(t64, in: &st, limit: options.maxIndirectTargets)
        if !complete { stats.exhaustive = false }
        return vals.map { v in
            var n = st
            let c = Expr.eq(t64, Expr.const_(v, 64))
            n.constraints.append(c)
            if c.evaluate(n.witness) & 1 == 0, check(n, []) == .sat { n.witness = solver.model() }
            let a = UInt64(truncatingIfNeeded: v)
            n.decisions.append(PathDecision(address: s.pc, target: a, taken: true, kind: kind))
            return (a, n)
        }
    }

    // MARK: Exploration

    /// Explore from `start`. Paths stop at `target` (collected), at `avoid` addresses, when they
    /// return past the start (collected when `collectReturns`), or when a bound is hit.
    public func explore(from start: Address, target: Address?, collectReturns: Bool = false) throws(SeeError) -> Exploration {
        let t0 = Date()
        deadline = t0.addingTimeInterval(options.timeout)
        stats = ExplorationStats()
        stats.states = 1
        var work: [SymState] = [try initialState(at: start)]
        var head = 0
        var reached: [SymState] = []
        var returned: [SymState] = []
        func end(_ e: PathEnd) { stats.ends[e.rawValue, default: 0] += 1 }

        outer: while head < work.count {
            var s: SymState
            if options.strategy == .dfs { s = work.removeLast() } else { s = work[head]; head += 1 }
            while true {
                if reached.count >= options.maxSolutions { stats.stoppedBy = "max_solutions"; break outer }
                if stats.steps >= options.maxSteps { stats.stoppedBy = "max_steps"; stats.exhaustive = false; break outer }
                if stats.states >= options.maxStates { stats.stoppedBy = "max_states"; stats.exhaustive = false; break outer }
                if stats.steps & 255 == 0, Date() > deadline { stats.stoppedBy = "timeout"; stats.exhaustive = false; break outer }
                if s.resume == 0 {
                    if let target, s.pc == target { end(.reached); reached.append(s); break }
                    if options.avoid.contains(s.pc) { end(.avoided); break }
                    let v = (s.visits[s.pc] ?? 0) + 1
                    if v > options.loopBound { end(.loopBound); stats.exhaustive = false; break }
                    s.visits[s.pc] = v
                    if s.steps >= options.maxPathSteps { end(.pathLimit); stats.exhaustive = false; break }
                }
                var nexts: [SymState] = []
                for r in step(s) {
                    switch r {
                    case .next(let ss): nexts += ss
                    case .end(let e, let st):
                        end(e)
                        if e == .returned && collectReturns { returned.append(st) }
                    }
                }
                if nexts.isEmpty { break }
                if nexts.count == 1 { s = nexts[0]; continue }
                stats.states += nexts.count - 1
                if options.strategy == .dfs {
                    // Continue with the first; the others wait (last pushed runs first).
                    work.append(contentsOf: nexts.dropFirst().reversed())
                    s = nexts[0]
                    continue
                }
                work.append(contentsOf: nexts)
                break
            }
            if options.strategy == .bfs && head > 4096 { work.removeFirst(head); head = 0 }
        }
        if stats.stoppedBy != nil && stats.stoppedBy != "max_solutions" { stats.exhaustive = false }
        stats.elapsed = Date().timeIntervalSince(t0)
        return Exploration(reached: reached, returned: returned, stats: stats)
    }

    // MARK: Reading a state

    /// Value of a register on a path, as an expression.
    public func register(_ name: String, in s: SymState) throws(SeeError) -> Expr {
        let v = try registerVarnode(name)
        var view = View(s: s, ctx: self)
        return view.readRegister(v.offset, min(Int(v.size), 16))
    }

    /// Value of memory on a path.
    public func memory(_ address: Address, size: Int, in s: SymState) -> Expr {
        var view = View(s: s, ctx: self)
        return view.loadConcrete(address, min(size, 16))
    }

    /// Run the instruction at the state's pc and report the conditional branch it ends with:
    /// (condition, taken target, fall-through), or nil when it has none.
    public func branchCondition(in s: SymState) -> (cond: Expr, taken: Address?, fallthrough: Address)? {
        guard let insn = decoder.decode(s.pc) else { return nil }
        var view = View(s: s, ctx: self)
        var uniq = ByteStore()
        var index = 0
        while true {
            let exit = PcodeEvaluator.run(insn, from: index, machine: &view, unique: &uniq)
            switch exit {
            case .cbranch(let c, let t, let resume):
                if case .address(let a) = t { return (c, a, insn.next) }
                index = resume
                if resume >= insn.ops.count { return nil }
            case .branch(let target):
                // Constant-folded conditional branch: report the fixed outcome.
                if let a = target.constValue {
                    let taken = UInt64(truncatingIfNeeded: a)
                    let hasCB = insn.ops.contains { $0.code == .cbranch }
                    return hasCB ? (Expr.trueExpr, taken, insn.next) : nil
                }
                return nil
            case .done:
                guard let cb = insn.ops.last(where: { $0.code == .cbranch && $0.ins[0].kind != .constant }) else { return nil }
                return (Expr.falseExpr, cb.ins[0].offset, insn.next)
            default: return nil
            }
        }
    }

    /// Solver-backed facts about an expression on one path.
    public struct ValueFacts: Sendable {
        public var values: [UInt128]
        public var complete: Bool
        public var minimum: UInt128?
        public var maximum: UInt128?
    }

    public func facts(_ e: Expr, in s: SymState, limit: Int) -> ValueFacts {
        if let c = e.constValue { return ValueFacts(values: [c], complete: true, minimum: c, maximum: c) }
        stats.solverCalls += 1
        let (vals, complete) = solver.values(of: e, assuming: s.constraints, limit: limit)
        if complete { return ValueFacts(values: vals.sorted(), complete: true, minimum: vals.min(), maximum: vals.max()) }
        let lo = solver.extreme(of: e, assuming: s.constraints, maximum: false)
        let hi = solver.extreme(of: e, assuming: s.constraints, maximum: true)
        return ValueFacts(values: vals.sorted(), complete: false, minimum: lo, maximum: hi)
    }

    /// Concrete inputs from a path's witness: argument registers, symbolic buffers, and every
    /// other symbol the path condition mentions.
    public func inputs(of s: SymState) -> [(name: String, value: String, constrained: Bool)] {
        var mentioned: [String: Int] = [:]
        for c in s.constraints { for (k, w) in c.symbols { mentioned[k] = w } }
        var out: [(String, String, Bool)] = []
        var done = Set<String>()
        for name in argumentRegisterNames {
            let n = name.lowercased()
            // Partial views (edi of rdi) are covered by the top-level symbol.
            let top = topLevel.first { r in abi.argumentRegisters.contains { $0.offset == r.varnode.offset } && r.name.lowercased() == n }?.name.lowercased() ?? n
            guard done.insert(top).inserted else { continue }
            out.append((top, "0x" + String(s.witness[top] ?? 0, radix: 16), mentioned[top] != nil))
        }
        for m in options.symbolicMemory {
            var bytes: [UInt8] = []
            var any = false
            for i in 0..<m.size {
                let k = "\(m.name)[\(i)]"
                done.insert(k)
                if mentioned[k] != nil { any = true }
                bytes.append(UInt8(truncatingIfNeeded: s.witness[k] ?? 0))
            }
            out.append((m.name, bytes.map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined(), any))
        }
        for k in mentioned.keys.sorted() where !done.contains(k) {
            out.append((k, "0x" + String(s.witness[k] ?? 0, radix: 16), true))
        }
        return out
    }
}
