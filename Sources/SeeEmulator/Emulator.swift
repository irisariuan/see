public import SeeCore
public import SeeLoaders
public import SeeSleigh
public import SeeAnalysis
import Foundation
import Synchronization

/// Register metadata for one language, computed once per process.
struct RegisterTable: Sendable {
    let registers: [RegisterInfo]            // register space only
    let byName: [String: Varnode]           // lower-cased names
    let topLevel: [RegisterInfo]            // not contained in a larger register, offset-ordered
    let end: UInt64                         // max offset + size

    static let cache = Mutex<[String: RegisterTable]>([:])

    static func get(_ engine: SleighEngine, registerSpace: Int32) -> RegisterTable {
        if let t = cache.withLock({ $0[engine.languageID] }) { return t }
        let regs = engine.allRegisters().filter { $0.varnode.space == registerSpace }
        var byName: [String: Varnode] = [:]
        for r in regs { byName[r.name.lowercased()] = r.varnode }
        let sorted = regs.sorted { $0.varnode.offset != $1.varnode.offset ? $0.varnode.offset < $1.varnode.offset : $0.varnode.size > $1.varnode.size }
        var top: [RegisterInfo] = []
        var maxEnd: UInt64 = 0
        for r in sorted {
            let e = r.varnode.offset + UInt64(r.varnode.size)
            if e > maxEnd { top.append(r); maxEnd = e }
        }
        let t = RegisterTable(registers: regs, byName: byName, topLevel: top, end: maxEnd)
        cache.withLock { $0[engine.languageID] = t }
        return t
    }
}

/// Space kinds used by the interpreter.
enum SK {
    static let const: UInt8 = 0
    static let reg: UInt8 = 1
    static let uniq: UInt8 = 2
    static let ram: UInt8 = 3
    static let other: UInt8 = 4
}

struct VN {
    var kind: UInt8
    var size: Int
    var offset: UInt64
    static let none = VN(kind: SK.other, size: 0, offset: 0)
}

struct Op {
    var code: PcodeOpcode
    var hasOut: Bool
    var wide: Bool
    var nin: Int
    var out: VN
    var a: VN
    var b: VN
    var c: VN
    var rest: [VN]

    @inline(__always) func input(_ i: Int) -> VN {
        switch i {
        case 0: a
        case 1: b
        case 2: c
        default: rest[i - 3]
        }
    }
}

final class Decoded {
    let address: Address
    let next: Address
    let ops: [Op]
    let text: String
    let unimplemented: Bool
    /// The instruction bytes it was decoded from (empty when decoded from the image).
    let bytes: [UInt8]
    init(address: Address, next: Address, ops: [Op], text: String, unimplemented: Bool, bytes: [UInt8] = []) {
        self.address = address
        self.next = next
        self.ops = ops
        self.text = text
        self.unimplemented = unimplemented
        self.bytes = bytes
    }
}

enum Flow {
    case next
    case jump(Address)
    case branchInd(Address)
    case call(Address)
    case ret(Address)
    case stop(StopReason)
}

/// A p-code emulator over one program image. Instructions are decoded through SLEIGH (cached
/// per address) and their p-code is interpreted against a register file, a per-instruction
/// unique space and sparse copy-on-touch RAM layered over the image.
///
/// Not thread-safe; bound to the engine it was created with (use `Emulator.run` for a scoped
/// one-shot run on a pooled engine).
public final class Emulator {
    public let program: Program
    public let image: LoadedImage
    public var options: EmulatorOptions
    let engine: SleighEngine

    let regs: FlatSpace
    let uniq: FlatSpace
    let mem: PagedMemory
    let table: RegisterTable
    private var spaceKinds: [UInt8] = []
    private var spaceIDKinds: [UInt64: UInt8] = [:]
    /// Address-unit size (wordsize) per space id: pointer values into a space with a word size
    /// above 1 count words, so byte address = value × wordsize.
    private var spaceIDWords: [UInt64: Int] = [:]
    /// Byte offset of each space in emulated memory (0 except separate memories, see init).
    private var spaceBase: [UInt64] = []
    private var spaceIDBase: [UInt64: UInt64] = [:]
    /// Byte offset of the stack's space in emulated memory.
    private(set) var stackBase: UInt64 = 0
    /// Emulated-memory byte address of stack-space address `a`.
    @inline(__always) func stackByte(_ a: UInt64) -> UInt64 { stackBase &+ a }

    public let pointerSize: Int
    public let sentinel: Address
    public let stackTop: Address
    /// Lowest stack address (the stack region is `stackLow..<stackTop`).
    public let stackLow: Address
    let sp: VN
    /// Return address in a register (link register), or nil when it is on the stack.
    let returnAddress: VN?
    /// Return address on the stack: offset from the stack pointer on entry, and size.
    let raStack: (offset: Int64, size: Int)?
    var raOnStack: Bool { raStack != nil }
    /// Bytes a call moves the stack pointer by (the pushed return address).
    let stackShift: UInt64
    let stackGrowsDown: Bool
    /// Integer return value registers, most significant first (usually one).
    let retRegs: [VN]
    var retReg: VN? { retRegs.first }
    /// Integer parameter registers, in order.
    let argRegs: [VN]
    /// Offset of the first stack argument from the stack pointer on entry, and slot alignment.
    let stackArgs: (offset: Int64, align: Int)?
    /// Size of one integer argument (the cspec's pointer size).
    public let argumentSize: Int
    /// The calling convention used for arguments, return value and return address (nil when
    /// the language has no compiler spec the emulator could read).
    public let callingConvention: CallingConvention?
    let pcReg: VN?
    let pcName: String?

    private var cache: [Address: Decoded] = [:]
    /// Cached instruction addresses by page (for invalidation on writes).
    private var cachePages: [UInt64: [Address]] = [:]
    private var invalidated = 0
    /// The decode of an instruction that overwrote its own bytes and branched back to itself
    /// (a `rep` iteration): the processor keeps executing the instruction it fetched until
    /// control leaves it, so this decode is used for its address until then.
    private var pinned: Decoded?
    /// Instructions whose own bytes were changed while they executed.
    private var selfOverwrites = 0
    /// Address-unit size of the code space (2 on word-addressed program memory such as AVR).
    /// Varnode offsets are byte offsets, but computed branch targets (BRANCHIND, CALLIND,
    /// RETURN) and return addresses on the stack count words, as LOAD/STORE pointers do.
    var codeWordSize = 1
    /// Byte address of a computed code target `v` (in code-space words).
    @inline(__always) func codeTarget(_ v: UInt128) -> Address { UInt64(truncatingIfNeeded: v) &* UInt64(codeWordSize) }
    /// Registers a skipped call overwrites (caller-saved, minus the return registers and SP).
    let clobbered: [VN]
    // OS model state (EmulatorOS.swift).
    var heap: EmulatorHeap?
    var output: [UInt8] = []
    var syscallCounts: [String: Int] = [:]
    var exitRequest: Int64?
    /// Files, threads, TLS, modules and handlers (EmulatorProcess.swift).
    var process: EmuProcess?
    /// Addresses that stand for library functions (dlsym / GetProcAddress stubs, export
    /// stubs of synthetic DLLs), by function name.
    var syntheticFunctions: [Address: String] = [:]
    /// A control transfer a modelled call asked for, done once the call has returned.
    var pendingAction: PendingAction?
    /// Index of the instruction being executed.
    var currentStep = 0
    /// Registers before the current instruction, kept while a fault handler is registered.
    private var preRegs: [UInt8] = []
    private var importStubs: [Address: String] = [:]
    private var spSet = false
    private var raSet = false
    /// Integer arguments, placed per the calling convention: parameter registers first, then
    /// stack slots (32-bit x86 cdecl: all on the stack).
    public var arguments: [UInt64] = []

    // Run state
    var fault: StopReason?
    var curPC: Address = 0
    private var tracing = false
    private var traceWrites: [(VN, UInt128)] = []
    private var skipped: [String: Int] = [:]
    private var pcodeOps = 0

    public init(program: Program, engine: SleighEngine, options: EmulatorOptions = .init()) throws(SeeError) {
        self.program = program
        image = program.image
        self.engine = engine
        self.options = options
        pointerSize = image.architecture.pointerSize
        let is64 = pointerSize == 8

        guard let regSpace = engine.spaces.first(where: { $0.name == "register" }) else {
            throw .unsupported("language \(engine.languageID) has no register space")
        }
        let table = RegisterTable.get(engine, registerSpace: regSpace.index)
        self.table = table
        let bigEndian = engine.languageID.split(separator: ":").dropFirst().first == "BE"
        regs = FlatSpace(capacity: Int(table.end) + 64)
        regs.bigEndian = bigEndian
        uniq = FlatSpace(capacity: 1 << 16)
        uniq.bigEndian = bigEndian
        let importBase: UInt64 = is64 ? 0xFFFF_FF00_0000_0000 : 0xFFF0_0000
        mem = PagedMemory(image: image, importBase: importBase, bigEndian: bigEndian)
        mem.lenient = options.lenientMemory

        let maxIndex = Int(engine.spaces.map(\.index).max() ?? 0)
        spaceKinds = [UInt8](repeating: SK.other, count: maxIndex + 1)
        for s in engine.spaces where s.index >= 0 {
            let k: UInt8
            switch s.kind {
            case .constant: k = SK.const
            case .internal: k = SK.uniq
            case .processor: k = s.name == "register" ? SK.reg : SK.ram
            default: k = SK.other
            }
            spaceKinds[Int(s.index)] = k
            spaceIDKinds[engine.spaceID(s.index)] = k
            let w = max(1, Int(s.wordSize))
            spaceIDWords[engine.spaceID(s.index)] = w
            if s.index == engine.codeSpace { codeWordSize = w }
        }
        func vn(_ n: String) -> VN? { table.byName[n.lowercased()].map { VN(kind: SK.reg, size: Int($0.size), offset: $0.offset) } }

        // Calling convention from the compiler spec (the user's choice, else the default).
        let cc: CallingConvention?
        do {
            cc = try CallingConventions.resolve(languageID: image.languageID, name: options.callingConvention)
        } catch {
            if options.callingConvention != nil { throw error }
            cc = nil
        }
        callingConvention = cc
        argumentSize = max(1, min(8, cc?.pointerSize ?? pointerSize))

        // Separate memories (Harvard machines): the stack's space gets its own byte range in
        // emulated memory when it is not the code space (AVR `mem`, 8051 `INTMEM`), at the
        // avr-gcc data offset 0x800000 unless `spaceBases` says otherwise. Other spaces share
        // the code space's bytes unless `spaceBases` names them.
        spaceBase = [UInt64](repeating: 0, count: maxIndex + 1)
        let codeName = engine.spaces.first { $0.index == engine.codeSpace }?.name
        for s in engine.spaces where s.index >= 0 && s.kind == .processor && s.name != "register" {
            if let b = options.spaceBases[s.name] { spaceBase[Int(s.index)] = b }
            else if s.name == cc?.stackSpace, s.name != codeName { spaceBase[Int(s.index)] = 0x80_0000 }
        }
        let bases = spaceBase
        stackBase = engine.spaces.first { $0.name == cc?.stackSpace }.map { bases[Int($0.index)] } ?? 0
        var separate: [Range<UInt64>] = []
        for s in engine.spaces where s.index >= 0 && spaceBase[Int(s.index)] != 0 {
            spaceIDBase[engine.spaceID(s.index)] = spaceBase[Int(s.index)]
            // A separate memory is backed as a whole (AVR maps R0–R31 and I/O into it).
            let size = s.addressSize >= 4 ? UInt64(1) << 32 : UInt64(1) << UInt64(8 * max(1, s.addressSize))
            separate.append(spaceBase[Int(s.index)]..<(spaceBase[Int(s.index)] &+ size))
        }

        // Address width of the data space: 16-bit targets need a stack and sentinel below 64K.
        let addrBytes = min(pointerSize, Int(engine.spaces.first { $0.index == engine.codeSpace }?.addressSize ?? Int32(pointerSize)))
        if addrBytes <= 2 {
            let segs = program.image.segments
            let mapped = { (r: Range<UInt64>) in segs.contains { $0.vmaddr < r.upperBound && r.lowerBound < $0.vmaddr &+ $0.vmsize } }
            let sent: UInt64 = [0xDEA0, 0xBEE0, 0x5EE0, 0x7EE0, 0x3EE0, 0xFEE0, 0x1EE0].first { !mapped($0..<($0 + 0x10)) } ?? 0xDEA0
            let size = min(options.stackSize, 0x1000)
            let top: UInt64 = [0xF000, 0xC000, 0x8000, 0x4000, 0x2000].first { t in !mapped((t - size)..<(t + 0x100)) && !((t - size)..<(t + 0x100)).contains(sent) } ?? 0xF000
            sentinel = sent
            stackTop = top
            stackLow = top - size
            mem.extraRanges = [(stackBase + stackLow)..<(stackBase + stackTop + 0x100)] + separate
        } else {
            sentinel = is64 ? 0x5EE0_DEAD_0000 : 0x5EE0_DEA0
            stackTop = is64 ? 0x7FF0_0000_0000 : 0xBFF0_0000
            stackLow = stackTop - options.stackSize
            mem.extraRanges = [(stackBase + stackLow)..<(stackBase + stackTop + 0x10000)] + separate
        }

        guard let spv = cc.flatMap({ table.byName[$0.stackPointer.lowercased()] }) ?? engine.stackPointerVarnode else {
            throw .unsupported("no stack pointer for \(engine.languageID)")
        }
        sp = VN(kind: SK.reg, size: Int(spv.size), offset: spv.offset)
        stackGrowsDown = cc?.stackGrowsDown ?? true
        let shift = cc.map { UInt64(max(0, $0.stackShift)) } ?? 0

        // Return address: the cspec's <returnaddress>, the engine's view of it, a pushed slot
        // when the call moves the stack, else the conventional link register.
        var raReg: VN?
        var raSlot: (offset: Int64, size: Int)?
        switch cc?.returnAddress {
        case .register(let n)?: raReg = vn(n)
        case .stack(let o, let sz)?: raSlot = (o, sz)
        case nil: break
        }
        if raReg == nil && raSlot == nil, let ra = engine.returnAddressVarnode {
            let k = Int(ra.space) < spaceKinds.count ? spaceKinds[Int(ra.space)] : SK.other
            if k == SK.reg { raReg = VN(kind: SK.reg, size: Int(ra.size), offset: ra.offset) }
            else { raSlot = (Int64(bitPattern: ra.offset), Int(ra.size)) }
        }
        if raReg == nil && raSlot == nil {
            if shift > 0 {
                // AVR pushes post-decrement: the return address sits one byte above SP.
                raSlot = (engine.languageID.hasPrefix("avr8") ? 1 : 0, min(Int(shift), pointerSize))
            } else if let lr = ["lr", "x30", "ra", "pr", "lp", "o7", "rp", "blink"].lazy.compactMap(vn).first {
                raReg = lr
            } else {
                raSlot = (0, pointerSize)
            }
        }
        returnAddress = raReg
        raStack = raSlot
        stackShift = raSlot != nil ? max(shift, UInt64(raSlot!.size)) : shift

        if let cc {
            retRegs = Self.pieces(cc.outputRegisters.compactMap { r in vn(r.name) }, covering: argumentSize)
            argRegs = cc.inputRegisters.compactMap { vn($0.name) }
            stackArgs = cc.stackOffset.map { ($0, cc.stackAlign) }
        } else {
            retRegs = []
            argRegs = []
            stackArgs = (Int64(pointerSize), pointerSize)
        }
        var kill: [VN] = []
        if let cc {
            var names = cc.inputRegisters.map(\.name) + cc.killedByCall
            names.removeAll { n in cc.unaffected.contains { $0.caseInsensitiveCompare(n) == .orderedSame } }
            let keep = retRegs + [sp]
            func overlaps(_ a: VN, _ b: VN) -> Bool { a.offset < b.offset + UInt64(b.size) && b.offset < a.offset + UInt64(a.size) }
            for n in names {
                guard let v = vn(n), v.size <= 16, !keep.contains(where: { overlaps($0, v) }), !kill.contains(where: { overlaps($0, v) }) else { continue }
                kill.append(v)
            }
        }
        clobbered = kill
        let pcn = ["pc", "rip", "eip"].first { table.byName[$0] != nil }
        pcName = pcn
        pcReg = pcn.flatMap(vn)

        for imp in image.imports where imp.site == .stub { importStubs[imp.address] = imp.name }
        for f in program.functions() where f.kind == .importStub {
            importStubs[f.address] = f.importName ?? program.name(at: f.address) ?? "import"
        }
    }

    /// The leading registers of `regs` whose sizes add up to at least `size` (one register
    /// when the first is wide enough): how a value wider than one register is joined.
    static func pieces(_ regs: [VN], covering size: Int) -> [VN] {
        var out: [VN] = []
        var total = 0
        for r in regs where total < size {
            out.append(r)
            total += r.size
        }
        return out
    }

    /// One-shot run on a pooled engine.
    public static func run(program: Program, start: Address, options: EmulatorOptions = .init(),
                           setup: (Emulator) throws(SeeError) -> Void = { _ in }) throws(SeeError) -> EmulationResult {
        do {
            return try program.engines.withEngine { e -> EmulationResult in
                let emu = try Emulator(program: program, engine: e, options: options)
                try setup(emu)
                return emu.run(from: start)
            }
        } catch let e as SeeError {
            throw e
        } catch {
            throw .engine("\(error)")
        }
    }

    // MARK: Registers

    /// Every register name of the language (register space).
    public var registerNames: [String] { table.registers.map(\.name) }

    func registerVN(_ name: String) throws(SeeError) -> VN {
        guard let v = table.byName[name.lowercased()] else {
            let hint = table.byName.keys.filter { $0.hasPrefix(String(name.lowercased().prefix(1))) }.sorted().prefix(12)
            throw .invalidArgument(field: "registers", message: "unknown register '\(name)' for \(engine.languageID)" +
                                   (hint.isEmpty ? "" : " (e.g. \(hint.joined(separator: ", ")))"))
        }
        return VN(kind: SK.reg, size: Int(v.size), offset: v.offset)
    }

    private func noteSet(_ v: VN) {
        func overlaps(_ a: VN, _ b: VN) -> Bool { a.offset < b.offset + UInt64(b.size) && b.offset < a.offset + UInt64(a.size) }
        if overlaps(v, sp) { spSet = true }
        if let ra = returnAddress, overlaps(v, ra) { raSet = true }
    }

    public func setRegister(_ name: String, _ value: UInt64) throws(SeeError) {
        let v = try registerVN(name)
        regs.store(v.offset, min(v.size, 16), UInt128(value))
        if v.size > 16 { regs.store(v.offset + 16, min(v.size - 16, 16), 0) }
        noteSet(v)
    }

    public func setRegister(_ name: String, bytes: [UInt8]) throws(SeeError) {
        let v = try registerVN(name)
        guard bytes.count <= v.size else {
            throw .invalidArgument(field: "registers", message: "\(name) holds \(v.size) bytes; got \(bytes.count)")
        }
        (regs.base + Int(v.offset)).initializeMemory(as: UInt8.self, repeating: 0, count: v.size)
        // `bytes` are least significant first; big-endian register files store them reversed.
        let ordered = regs.bigEndian ? ([UInt8](repeating: 0, count: v.size - bytes.count) + bytes.reversed()) : bytes
        ordered.withUnsafeBytes { (regs.base + Int(v.offset)).copyMemory(from: $0.baseAddress!, byteCount: ordered.count) }
        noteSet(v)
    }

    public func register(_ name: String) throws(SeeError) -> RegisterValue {
        let v = try registerVN(name)
        return value(of: v, name: name)
    }

    func value(of v: VN, name: String, in base: UnsafeRawPointer? = nil) -> RegisterValue {
        let p = (base ?? UnsafeRawPointer(regs.base)) + Int(v.offset)
        let raw = Array(UnsafeRawBufferPointer(start: p, count: v.size))
        return RegisterValue(name: name, bytes: regs.bigEndian ? raw.reversed() : raw)
    }

    // MARK: Memory

    /// Write bytes before running (maps zero pages for unmapped addresses). Not reported as a
    /// memory write in the result.
    public func writeMemory(_ address: Address, _ bytes: [UInt8]) {
        bytes.withUnsafeBytes { _ = mem.writeBytes(address, from: $0.baseAddress!, count: bytes.count, map: true, markDirty: false) }
    }

    public func readMemory(_ address: Address, count: Int) -> [UInt8]? { mem.readBytes(address, count: count) }

    // MARK: Decoding

    private func toVN(_ v: Varnode) -> VN {
        let k = (v.space >= 0 && Int(v.space) < spaceKinds.count) ? spaceKinds[Int(v.space)] : SK.other
        var off = v.offset
        if k == SK.const, v.size > 0, v.size < 8 { off &= (UInt64(1) << UInt64(8 * v.size)) - 1 }
        if k == SK.reg { regs.ensure(v.offset + UInt64(v.size) + 16) }
        if k == SK.uniq { uniq.ensure(v.offset + UInt64(v.size) + 16) }
        if k == SK.ram, Int(v.space) < spaceBase.count { off &+= spaceBase[Int(v.space)] }
        return VN(kind: k, size: Int(v.size), offset: off)
    }

    private func decode(_ addr: Address) -> Decoded? {
        if let d = cache[addr] { return d }
        if let p = pinned, p.address == addr { return p }
        let insn: Instruction?
        var raw: [UInt8] = []
        if options.decodeFromMemory {
            // Up to 32 bytes from emulated memory (the longest instruction plus a delay slot).
            let bytes = mem.readAvailable(addr, count: 32)
            guard !bytes.isEmpty else { return nil }
            insn = engine.decode(at: addr, bytes: bytes, text: true, pcode: true)
            if let insn {
                let n = insn.length
                mem.markCode(addr, n)
                raw = Array(bytes.prefix(n))
            }
        } else {
            insn = engine.decode(at: addr, text: true, pcode: true)
        }
        guard let insn else { return nil }
        var ops: [Op] = []
        ops.reserveCapacity(insn.pcode.count)
        for p in insn.pcode {
            var ins = p.inputs.map(toVN)
            if p.opcode == .load || p.opcode == .store, let first = p.inputs.first {
                // size carries the space's word size: LOAD/STORE pointers count words.
                // and offset the space's kind (low byte) and memory base (above it).
                ins[0] = VN(kind: SK.const, size: spaceIDWords[first.offset] ?? 1,
                            offset: UInt64(spaceIDKinds[first.offset] ?? SK.other) | ((spaceIDBase[first.offset] ?? 0) << 8))
            }
            let out = p.output.map(toVN) ?? .none
            var wide = out.size > 16
            for (i, v) in ins.enumerated() where v.size > 16 && !(i == 0 && (p.opcode == .load || p.opcode == .store)) { wide = true }
            ops.append(Op(code: p.opcode, hasOut: p.output != nil, wide: wide, nin: ins.count, out: out,
                          a: ins.count > 0 ? ins[0] : .none, b: ins.count > 1 ? ins[1] : .none, c: ins.count > 2 ? ins[2] : .none,
                          rest: ins.count > 3 ? Array(ins[3...]) : []))
        }
        let units = max(1, insn.length)
        let d = Decoded(address: addr, next: addr &+ UInt64(units), ops: ops, text: insn.text, unimplemented: insn.unimplemented, bytes: raw)
        cache[addr] = d
        if options.decodeFromMemory {
            let lo = addr, hi = lo &+ UInt64(max(1, insn.length))
            let first = lo >> UInt64(PagedMemory.pageBits), last = (hi &- 1) >> UInt64(PagedMemory.pageBits)
            cachePages[first, default: []].append(addr)
            if last != first { cachePages[last, default: []].append(addr) }
        }
        return d
    }

    /// Drop cached decodes on pages written since the last check.
    private func invalidateWrittenCode() {
        for page in mem.takeCodeWrites() {
            guard let addrs = cachePages.removeValue(forKey: page) else { continue }
            for a in addrs where cache.removeValue(forKey: a) != nil { invalidated += 1 }
        }
    }

    /// Text of the instruction at `addr` (decoded through the cache).
    public func instructionText(at addr: Address) -> String? { decode(addr)?.text }

    /// Address of the instruction after the one at `addr` (as decoded from emulated memory).
    public func nextAddress(after addr: Address) -> Address? { decode(addr)?.next }

    // MARK: Value access

    @inline(__always) func get(_ v: VN) -> UInt128 {
        switch v.kind {
        case SK.const: return UInt128(v.offset)
        case SK.reg: return regs.load(v.offset, v.size)
        case SK.uniq: return uniq.load(v.offset, v.size)
        case SK.ram:
            if let x = mem.read(v.offset, v.size) { return x }
            if fault == nil { fault = .invalidMemory(address: mem.faultAddress, pc: curPC, write: false) }
            return 0
        default:
            if fault == nil { fault = .unimplemented(pc: curPC, detail: "unsupported address space") }
            return 0
        }
    }

    @inline(__always) func set(_ v: VN, _ x: UInt128) {
        switch v.kind {
        case SK.reg:
            regs.store(v.offset, v.size, x)
            if tracing { traceWrites.append((v, x & mask(v.size))) }
        case SK.uniq: uniq.store(v.offset, v.size, x)
        case SK.ram:
            if !mem.write(v.offset, v.size, x), fault == nil {
                fault = .invalidMemory(address: mem.faultAddress, pc: curPC, write: true)
            }
        case SK.const: break  // writes to constants are discarded
        default:
            if fault == nil { fault = .unimplemented(pc: curPC, detail: "unsupported address space") }
        }
    }

    @inline(__always) private func loadFrom(_ kind: UInt64, _ addr: UInt64, _ size: Int) -> UInt128 {
        switch UInt8(truncatingIfNeeded: kind) {
        case SK.ram: return get(VN(kind: SK.ram, size: size, offset: addr))
        case SK.reg: return get(VN(kind: SK.reg, size: size, offset: addr))
        default:
            if fault == nil { fault = .unimplemented(pc: curPC, detail: "LOAD from unsupported space") }
            return 0
        }
    }

    // MARK: Execution

    func userOpName(_ op: Op) -> String {
        engine.userOpName(op.a.offset) ?? "userop\(op.a.offset)"
    }

    /// Windows exception code of a trap user op: x86 `int3` (swi 3), `int1` (swi 1), `ud0/1/2`.
    func trapCode(_ name: String, _ op: Op) -> UInt64? {
        switch name.lowercased() {
        case "swi" where op.nin > 1:
            switch get(op.b) & 0xff {
            case 3: return 0x8000_0003
            case 1: return 0x8000_0004
            default: return nil
            }
        case "invalidinstructionexception": return 0xC000_001D
        default: return nil
        }
    }

    /// Execute one decoded instruction.
    private func execute(_ d: Decoded) -> Flow {
        let ops = d.ops
        let n = ops.count
        var i = 0
        var budget = 1 << 20
        while i < n {
            budget -= 1
            if budget == 0 { return .stop(.unimplemented(pc: d.address, detail: "p-code loop inside one instruction")) }
            pcodeOps &+= 1
            let op = ops[i]
            if op.wide {
                if let r = executeWide(op) { return .stop(r) }
                if let f = fault { return .stop(f) }
                i += 1
                continue
            }
            switch op.code {
            case .copy, .cast: set(op.out, get(op.a))
            case .load:
                var addr = UInt64(truncatingIfNeeded: get(op.b))
                if op.a.size > 1 { addr &*= UInt64(op.a.size) }
                addr &+= op.a.offset >> 8
                set(op.out, loadFrom(op.a.offset, addr, op.out.size))
            case .store:
                var addr = UInt64(truncatingIfNeeded: get(op.b))
                if op.a.size > 1 { addr &*= UInt64(op.a.size) }
                addr &+= op.a.offset >> 8
                let val = get(op.c)
                switch UInt8(truncatingIfNeeded: op.a.offset) {
                case SK.ram: set(VN(kind: SK.ram, size: op.c.size, offset: addr), val)
                case SK.reg: set(VN(kind: SK.reg, size: op.c.size, offset: addr), val)
                default: return .stop(.unimplemented(pc: d.address, detail: "STORE to unsupported space"))
                }
            case .branch:
                if op.a.kind == SK.const {
                    i += Int(Int32(truncatingIfNeeded: op.a.offset))
                    if i < 0 || i > n { return .stop(.unimplemented(pc: d.address, detail: "relative branch out of range")) }
                    continue
                }
                return .jump(op.a.offset)
            case .cbranch:
                if get(op.b) != 0 {
                    if let f = fault { return .stop(f) }
                    if op.a.kind == SK.const {
                        i += Int(Int32(truncatingIfNeeded: op.a.offset))
                        if i < 0 || i > n { return .stop(.unimplemented(pc: d.address, detail: "relative branch out of range")) }
                        continue
                    }
                    return .jump(op.a.offset)
                }
            case .branchind:
                let t = codeTarget(get(op.a))
                if let f = fault { return .stop(f) }
                return .branchInd(t)
            case .call:
                return .call(op.a.offset)
            case .callind:
                let t = codeTarget(get(op.a))
                if let f = fault { return .stop(f) }
                return .call(t)
            case .return:
                let t = codeTarget(get(op.a))
                if let f = fault { return .stop(f) }
                return .ret(t)
            case .callother:
                let name = userOpName(op)
                // int3 / int1 / ud2 raise an exception when a handler could take it.
                if process != nil, let code = trapCode(name, op), dispatchArmed {
                    return .stop(.exception(code: code, pc: d.address))
                }
                if options.syscalls != .none, Self.syscallOps.contains(name.lowercased()) {
                    if let r = handleSyscall(op, name: name) { return .stop(r) }
                    if let f = fault { return .stop(f) }
                    i += 1
                    continue
                }
                if options.callOther == .stop { return .stop(.callOther(pc: d.address, name: name)) }
                skipped["callother \(name)", default: 0] += 1
                if op.hasOut { set(op.out, op.nin > 1 ? get(op.b) : 0) }
            default:
                if let r = arith(op, d.address) { return .stop(r) }
            }
            if let f = fault { return .stop(f) }
            i += 1
        }
        return .next
    }

    @inline(__always) private func mask(_ n: Int) -> UInt128 { n >= 16 ? .max : (UInt128(1) << UInt128(8 * n)) &- 1 }
    @inline(__always) private func sx(_ v: UInt128, _ n: Int) -> Int128 {
        let s = UInt128(128 - 8 * min(max(n, 1), 16))
        return Int128(bitPattern: v << s) >> Int128(s)
    }
    @inline(__always) private func b(_ c: Bool) -> UInt128 { c ? 1 : 0 }

    /// Single and double precision go through the host's `Double` (correctly rounded for
    /// float too, since a double holds more than twice float's precision); every other format
    /// (half, x87 extended, IEEE quad) through `SoftFloat`.
    private func toF(_ v: UInt128, _ n: Int) -> Double? {
        switch n {
        case 4: Double(Float(bitPattern: UInt32(truncatingIfNeeded: v)))
        case 8: Double(bitPattern: UInt64(truncatingIfNeeded: v))
        default: nil
        }
    }
    private func fromF(_ d: Double, _ n: Int) -> UInt128? {
        switch n {
        case 4: UInt128(Float(d).bitPattern)
        case 8: UInt128(d.bitPattern)
        default: nil
        }
    }
    @inline(__always) private func native(_ sizes: Int...) -> Bool { sizes.allSatisfy { $0 == 4 || $0 == 8 } }
    private func soft(_ v: UInt128, _ n: Int) -> SoftFloat? { FloatFormat.bytes(n).map { SoftFloat(bits: v, format: $0) } }
    private func pack(_ x: SoftFloat, _ n: Int) -> UInt128? { FloatFormat.bytes(n).map { x.bits($0) } }
    /// Integer, boolean, float and miscellaneous data ops. Returns a stop reason on failure.
    private func arith(_ op: Op, _ pc: Address) -> StopReason? {
        let n = op.a.size
        switch op.code {
        case .intEqual: set(op.out, b(get(op.a) == get(op.b)))
        case .intNotEqual: set(op.out, b(get(op.a) != get(op.b)))
        case .intLess: set(op.out, b(get(op.a) < get(op.b)))
        case .intLessEqual: set(op.out, b(get(op.a) <= get(op.b)))
        case .intSLess: set(op.out, b(sx(get(op.a), n) < sx(get(op.b), op.b.size)))
        case .intSLessEqual: set(op.out, b(sx(get(op.a), n) <= sx(get(op.b), op.b.size)))
        case .intZext: set(op.out, get(op.a))
        case .intSext: set(op.out, UInt128(bitPattern: sx(get(op.a), n)))
        case .intAdd, .ptrsub: set(op.out, get(op.a) &+ get(op.b))
        case .intSub: set(op.out, get(op.a) &- get(op.b))
        case .ptradd: set(op.out, get(op.a) &+ get(op.b) &* get(op.c))
        case .intCarry:
            let x = get(op.a), y = get(op.b)
            set(op.out, b(((x &+ y) & mask(n)) < x || (n >= 16 && x.addingReportingOverflow(y).overflow)))
        case .intSCarry:
            let x = get(op.a), y = get(op.b), r = (x &+ y) & mask(n)
            set(op.out, (((x ^ r) & (y ^ r)) >> UInt128(8 * n - 1)) & 1)
        case .intSBorrow:
            let x = get(op.a), y = get(op.b), r = (x &- y) & mask(n)
            set(op.out, (((x ^ y) & (x ^ r)) >> UInt128(8 * n - 1)) & 1)
        case .int2Comp: set(op.out, 0 &- get(op.a))
        case .intNegate: set(op.out, ~get(op.a))
        case .intXor: set(op.out, get(op.a) ^ get(op.b))
        case .intAnd: set(op.out, get(op.a) & get(op.b))
        case .intOr: set(op.out, get(op.a) | get(op.b))
        case .intLeft:
            let x = get(op.a), s = get(op.b)
            set(op.out, s >= UInt128(8 * op.out.size) ? 0 : x << s)
        case .intRight:
            let x = get(op.a), s = get(op.b)
            set(op.out, s >= UInt128(8 * n) ? 0 : x >> s)
        case .intSRight:
            let x = sx(get(op.a), n), s = get(op.b)
            set(op.out, UInt128(bitPattern: s >= UInt128(8 * n) ? (x < 0 ? -1 : 0) : x >> Int128(s)))
        case .intMult: set(op.out, get(op.a) &* get(op.b))
        case .intDiv, .intRem:
            let x = get(op.a), y = get(op.b)
            guard y != 0 else { return .divisionByZero(pc: pc) }
            set(op.out, op.code == .intDiv ? x / y : x % y)
        case .intSDiv, .intSRem:
            let x = sx(get(op.a), n), y = sx(get(op.b), op.b.size)
            guard y != 0 else { return .divisionByZero(pc: pc) }
            let r = op.code == .intSDiv ? x.dividedReportingOverflow(by: y).partialValue : x.remainderReportingOverflow(dividingBy: y).partialValue
            set(op.out, UInt128(bitPattern: r))
        case .boolNegate: set(op.out, (get(op.a) & 1) ^ 1)
        case .boolXor: set(op.out, (get(op.a) ^ get(op.b)) & 1)
        case .boolAnd: set(op.out, get(op.a) & get(op.b) & 1)
        case .boolOr: set(op.out, (get(op.a) | get(op.b)) & 1)
        case .piece: set(op.out, (get(op.a) << UInt128(8 * op.b.size)) | get(op.b))
        case .subpiece:
            let s = op.b.offset
            set(op.out, s >= 16 ? 0 : get(op.a) >> UInt128(8 * s))
        case .popcount: set(op.out, UInt128(get(op.a).nonzeroBitCount))
        case .lzcount: set(op.out, UInt128(get(op.a).leadingZeroBitCount - (128 - 8 * min(n, 16))))
        case .insert:
            // out = in0 with bits [pos, pos+size) replaced by in1
            let pos = Int(get(op.c)), sz = op.nin > 3 ? Int(get(op.rest[0])) : 0
            guard pos >= 0, sz >= 0, pos + sz <= 128 else { return .unimplemented(pc: pc, detail: "INSERT out of range") }
            let m = (sz >= 128 ? UInt128.max : (UInt128(1) << UInt128(sz)) &- 1) << UInt128(pos)
            set(op.out, (get(op.a) & ~m) | ((get(op.b) << UInt128(pos)) & m))
        case .zpull, .spull:
            let pos = Int(get(op.b)), sz = Int(get(op.c))
            guard pos >= 0, sz > 0, pos + sz <= 128 else { return .unimplemented(pc: pc, detail: "\(op.code) out of range") }
            var v = get(op.a) >> UInt128(pos)
            if sz < 128 {
                v &= (UInt128(1) << UInt128(sz)) &- 1
                if op.code == .spull, (v >> UInt128(sz - 1)) & 1 == 1 { v |= ~((UInt128(1) << UInt128(sz)) &- 1) }
            }
            set(op.out, v)
        case .floatEqual, .floatNotEqual, .floatLess, .floatLessEqual:
            let r: Bool
            if native(n, op.b.size), let x = toF(get(op.a), n), let y = toF(get(op.b), op.b.size) {
                switch op.code {
                case .floatEqual: r = x == y
                case .floatNotEqual: r = x != y
                case .floatLess: r = x < y
                default: r = x <= y
                }
            } else {
                guard let x = soft(get(op.a), n), let y = soft(get(op.b), op.b.size) else { return floatSize(op, pc) }
                let c = SoftFloat.compare(x, y)
                switch op.code {
                case .floatEqual: r = c == 0
                case .floatNotEqual: r = c != 0
                case .floatLess: r = c.map { $0 < 0 } ?? false
                default: r = c.map { $0 <= 0 } ?? false
                }
            }
            set(op.out, b(r))
        case .floatNan:
            guard let x = soft(get(op.a), n) else { return floatSize(op, pc) }
            set(op.out, b(x.isNaN))
        case .floatAdd, .floatSub, .floatMult, .floatDiv:
            if native(n, op.b.size, op.out.size), let x = toF(get(op.a), n), let y = toF(get(op.b), op.b.size) {
                let r: Double
                switch op.code {
                case .floatAdd: r = x + y
                case .floatSub: r = x - y
                case .floatMult: r = x * y
                default: r = x / y
                }
                guard let v = fromF(r, op.out.size) else { return floatSize(op, pc) }
                set(op.out, v)
            } else {
                guard let x = soft(get(op.a), n), let y = soft(get(op.b), op.b.size) else { return floatSize(op, pc) }
                let r: SoftFloat
                switch op.code {
                case .floatAdd: r = x + y
                case .floatSub: r = x - y
                case .floatMult: r = x * y
                default: r = x / y
                }
                guard let v = pack(r, op.out.size) else { return floatSize(op, pc) }
                set(op.out, v)
            }
        case .floatNeg, .floatAbs, .floatSqrt, .floatCeil, .floatFloor, .floatRound, .floatFloat2Float:
            if native(n, op.out.size), let x = toF(get(op.a), n) {
                let r: Double
                switch op.code {
                case .floatNeg: r = -x
                case .floatAbs: r = abs(x)
                case .floatSqrt: r = x.squareRoot()
                case .floatCeil: r = x.rounded(.up)
                case .floatFloor: r = x.rounded(.down)
                case .floatRound: r = x.rounded(.toNearestOrAwayFromZero)
                default: r = x
                }
                guard let v = fromF(r, op.out.size) else { return floatSize(op, pc) }
                set(op.out, v)
            } else {
                guard let x = soft(get(op.a), n) else { return floatSize(op, pc) }
                let r: SoftFloat
                switch op.code {
                case .floatNeg: r = x.negated
                case .floatAbs: r = x.magnitude
                case .floatSqrt: r = x.squareRoot()
                case .floatCeil: r = x.rounded(.up)
                case .floatFloor: r = x.rounded(.down)
                case .floatRound: r = x.rounded(.nearestAway)
                default: r = x
                }
                guard let v = pack(r, op.out.size) else { return floatSize(op, pc) }
                set(op.out, v)
            }
        case .floatInt2Float:
            let x = sx(get(op.a), n)
            switch op.out.size {
            case 4: set(op.out, UInt128(Float(x).bitPattern))
            case 8: set(op.out, UInt128(Double(x).bitPattern))
            default:
                // Exact, then rounded once (x87 holds any 64-bit integer exactly).
                guard let v = pack(SoftFloat(x), op.out.size) else { return floatSize(op, pc) }
                set(op.out, v)
            }
        case .floatTrunc:
            guard let x = soft(get(op.a), n) else { return floatSize(op, pc) }
            set(op.out, UInt128(bitPattern: x.truncatedInteger(bits: 8 * min(op.out.size, 16))))
        default:
            return .unimplemented(pc: pc, detail: "p-code op \(op.code)")
        }
        return nil
    }

    private func floatSize(_ op: Op, _ pc: Address) -> StopReason {
        .unimplemented(pc: pc, detail: "\(op.code) on \(op.a.size)-byte operand (supported: 2-byte half, 4/8/16-byte IEEE, 10/12-byte x87 extended)")
    }

    // MARK: Wide (> 16 byte) operands, byte-wise

    private func getBytes(_ v: VN) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: v.size)
        switch v.kind {
        case SK.const:
            for i in 0..<min(8, v.size) { out[i] = UInt8(truncatingIfNeeded: v.offset >> UInt64(8 * i)) }
        case SK.reg: out.withUnsafeMutableBytes { $0.baseAddress!.copyMemory(from: regs.base + Int(v.offset), byteCount: v.size) }
        case SK.uniq: out.withUnsafeMutableBytes { $0.baseAddress!.copyMemory(from: uniq.base + Int(v.offset), byteCount: v.size) }
        case SK.ram:
            if let b = mem.readBytes(v.offset, count: v.size) { out = b }
            else if fault == nil { fault = .invalidMemory(address: mem.faultAddress, pc: curPC, write: false) }
        default:
            if fault == nil { fault = .unimplemented(pc: curPC, detail: "unsupported address space") }
        }
        return out
    }

    private func setBytes(_ v: VN, _ src: [UInt8]) {
        var bytes = src
        if bytes.count < v.size { bytes += [UInt8](repeating: 0, count: v.size - bytes.count) }
        switch v.kind {
        case SK.reg:
            bytes.withUnsafeBytes { (regs.base + Int(v.offset)).copyMemory(from: $0.baseAddress!, byteCount: v.size) }
            if tracing, v.size <= 16 { traceWrites.append((v, regs.load(v.offset, v.size))) }
        case SK.uniq: bytes.withUnsafeBytes { (uniq.base + Int(v.offset)).copyMemory(from: $0.baseAddress!, byteCount: v.size) }
        case SK.ram:
            let ok = bytes.withUnsafeBytes { mem.writeBytes(v.offset, from: $0.baseAddress!, count: v.size) }
            if !ok, fault == nil { fault = .invalidMemory(address: mem.faultAddress, pc: curPC, write: true) }
        case SK.const: break
        default:
            if fault == nil { fault = .unimplemented(pc: curPC, detail: "unsupported address space") }
        }
    }

    private func executeWide(_ op: Op) -> StopReason? {
        switch op.code {
        case .copy, .cast, .intZext: setBytes(op.out, Array(getBytes(op.a).prefix(op.out.size)))
        case .intSext:
            let x = getBytes(op.a)
            let fill: UInt8 = (x.last ?? 0) & 0x80 != 0 ? 0xff : 0
            setBytes(op.out, x + [UInt8](repeating: fill, count: max(0, op.out.size - x.count)))
        case .load:
            let addr = (UInt64(truncatingIfNeeded: get(op.b)) &* UInt64(max(1, op.a.size))) &+ (op.a.offset >> 8)
            guard UInt8(truncatingIfNeeded: op.a.offset) == SK.ram else { return .unimplemented(pc: curPC, detail: "wide LOAD from unsupported space") }
            setBytes(op.out, getBytes(VN(kind: SK.ram, size: op.out.size, offset: addr)))
        case .store:
            let addr = (UInt64(truncatingIfNeeded: get(op.b)) &* UInt64(max(1, op.a.size))) &+ (op.a.offset >> 8)
            guard UInt8(truncatingIfNeeded: op.a.offset) == SK.ram else { return .unimplemented(pc: curPC, detail: "wide STORE to unsupported space") }
            setBytes(VN(kind: SK.ram, size: op.c.size, offset: addr), getBytes(op.c))
        case .piece: setBytes(op.out, getBytes(op.b) + getBytes(op.a))
        case .subpiece:
            let x = getBytes(op.a), s = Int(op.b.offset)
            setBytes(op.out, s < x.count ? Array(x[s..<min(x.count, s + op.out.size)]) : [])
        case .intAnd, .intOr, .intXor:
            let x = getBytes(op.a), y = getBytes(op.b)
            let r = zip(x, y).map { op.code == .intAnd ? $0 & $1 : op.code == .intOr ? $0 | $1 : $0 ^ $1 }
            setBytes(op.out, r)
        case .intNegate: setBytes(op.out, getBytes(op.a).map { ~$0 })
        case .intEqual: set(op.out, b(getBytes(op.a) == getBytes(op.b)))
        case .intNotEqual: set(op.out, b(getBytes(op.a) != getBytes(op.b)))
        case .callother:
            let name = userOpName(op)
            if options.callOther == .stop { return .callOther(pc: curPC, name: name) }
            skipped["callother \(name)", default: 0] += 1
            if op.hasOut { setBytes(op.out, op.nin > 1 ? Array(getBytes(op.b).prefix(op.out.size)) : []) }
        default:
            return .unimplemented(pc: curPC, detail: "\(op.code) on operands wider than 16 bytes")
        }
        return nil
    }

    // MARK: Calls

    /// Import name if `target` is an import stub or a bound import pointer value.
    public func importName(_ target: Address) -> String? {
        if target >= mem.importBase {
            let idx = (target - mem.importBase) / PagedMemory.importStride
            if idx < UInt64(image.importNames.count) { return image.importNames[Int(idx)] }
            return nil
        }
        if let n = importStubs[target] { return n }
        if let n = syntheticFunctions[target] { return n }
        if image.section(containing: target)?.kind == .symbolStubs { return program.name(at: target) ?? "stub_\(target.hex)" }
        return nil
    }

    private func isSynthetic(_ target: Address) -> Bool { target >= mem.importBase && target < mem.importBase + UInt64(max(1, image.importNames.count)) * PagedMemory.importStride }

    /// Return value to use when skipping `target`, or nil to step into it.
    private func skipValue(_ target: Address) -> UInt64? {
        if isSynthetic(target) {
            if case .skip(let rv)? = options.callHooks[target] { return rv ?? options.defaultReturnValue }
            return options.defaultReturnValue
        }
        switch options.callHooks[target] {
        case .skip(let rv)?: return rv ?? options.defaultReturnValue
        case .stepInto?: return nil
        case nil: break
        }
        if options.stopAddresses.contains(target) { return nil }
        if !image.isExecutable(target) && !image.isMapped(target) { return options.defaultReturnValue }
        switch options.callPolicy {
        case .skipAll: return options.defaultReturnValue
        case .skipImports, .stepInto: return importName(target) != nil ? options.defaultReturnValue : nil
        }
    }

    static let noReturnNames: Set<String> = [
        "exit", "_exit", "_Exit", "abort", "__assert_rtn", "__stack_chk_fail", "__cxa_throw", "__cxa_rethrow",
        "objc_exception_throw", "objc_exception_rethrow", "objc_terminate", "pthread_exit", "longjmp", "_longjmp",
        "siglongjmp", "err", "errx", "verr", "verrx", "swift_unexpectedError", "abort_with_reason", "abort_with_payload",
        "__libcpp_verbose_abort", "_os_crash", "__chk_fail", "_dyld_fatal_error", "_swift_stdlib_reportFatalError",
        "dispatch_main", "NSApplicationMain", "UIApplicationMain", "xpc_main",
    ]

    /// Whether a skipped call to `target` never returns (exit, abort, err, __stack_chk_fail, …).
    func isNoReturn(_ target: Address) -> Bool {
        if program.function(at: target)?.isNoReturn == true { return true }
        guard var n = importName(target).map(ELFSymbolVersion.baseName) else { return false }
        if n.hasPrefix("_") { n.removeFirst() }
        return Self.noReturnNames.contains(n)
    }

    func setReturn(_ v: UInt64) { storeJoined(retRegs, v) }

    /// Overwrite caller-saved registers after a skipped call.
    private func clobber() {
        guard options.clobberCallerSaved else { return }
        for r in clobbered { regs.store(r.offset, r.size, UInt128(options.clobberValue)) }
    }

    /// Store `v` across `pieces`, the first most significant (a single register zero-extends).
    func storeJoined(_ pieces: [VN], _ v: UInt64) {
        var rest = pieces.reduce(0) { $0 + $1.size }
        for r in pieces {
            rest -= r.size
            regs.store(r.offset, r.size, rest >= 16 ? 0 : UInt128(v) >> UInt128(8 * rest))
        }
    }

    /// The return value registers as one value (pieces joined, most significant first).
    private func returnValue() -> RegisterValue? {
        guard let first = retRegs.first else { return nil }
        func name(_ r: VN) -> String { table.registers.first { $0.varnode.offset == r.offset && Int($0.varnode.size) == r.size }?.name ?? "ret" }
        if retRegs.count == 1 { return value(of: first, name: name(first)) }
        var v: UInt128 = 0
        for r in retRegs { v = (v << UInt128(8 * r.size)) | regs.load(r.offset, r.size) }
        let size = min(16, retRegs.reduce(0) { $0 + $1.size })
        return RegisterValue(name: retRegs.map(name).joined(separator: ":"), bytes: (0..<size).map { UInt8(truncatingIfNeeded: v >> UInt128(8 * $0)) })
    }

    /// Stack pointer after popping (`by` > 0) or pushing (`by` < 0) bytes, per growth direction.
    func spAdjusted(_ sp: UInt64, pop by: Int64) -> UInt64 {
        stackGrowsDown ? sp &+ UInt64(bitPattern: by) : sp &- UInt64(bitPattern: by)
    }

    func spValue() -> UInt64 { UInt64(truncatingIfNeeded: regs.load(sp.offset, sp.size)) }
    func setSP(_ v: UInt64) { regs.store(sp.offset, sp.size, UInt128(v)) }

    /// Pop/read the return address as a RET would.
    private func popReturn() -> Address? {
        if let ra = returnAddress { return codeTarget(regs.load(ra.offset, ra.size)) }
        let s = spValue()
        let slot = raStack ?? (0, pointerSize)
        guard let v = mem.read(stackByte(s &+ UInt64(bitPattern: slot.offset)), slot.size) else { return nil }
        setSP(spAdjusted(s, pop: Int64(stackShift)))
        return codeTarget(v)
    }

    // MARK: Run

    /// Run from `start` until a stop condition.
    public func run(from start: Address) -> EmulationResult {
        prepare()
        return resume(from: start)
    }

    private var prepared = false

    /// Stack, return address and arguments, once per emulator.
    private func prepare() {
        guard !prepared else { return }
        prepared = true
        // Stack and return-address setup.
        // The caller's stack pointer (keep 16 bytes clear above it), then the call: the stack
        // moves by the convention's stack shift and the return address is planted.
        if !spSet { setSP(stackGrowsDown ? stackTop : stackLow) }
        let entrySP = spAdjusted(spValue(), pop: -Int64(stackShift))
        setSP(entrySP)
        // The planted return address counts code-space words, like the one a call pushes.
        let raValue = UInt128(sentinel / UInt64(codeWordSize))
        if let slot = raStack {
            _ = mem.write(stackByte(entrySP &+ UInt64(bitPattern: slot.offset)), slot.size, raValue)
        } else if let ra = returnAddress, !raSet {
            regs.store(ra.offset, ra.size, raValue)
        }
        // Arguments: parameter registers in order (joined when narrower than an argument),
        // then stack slots from the convention's first stack offset.
        var nextReg = 0
        var stackIndex: Int64 = 0
        for v in arguments {
            let rest = Array(argRegs[min(nextReg, argRegs.count)...])
            let pieces = Self.pieces(rest, covering: argumentSize)
            if !pieces.isEmpty, pieces.reduce(0, { $0 + $1.size }) >= argumentSize {
                storeJoined(pieces, v)
                nextReg += pieces.count
            } else if let st = stackArgs {
                nextReg = argRegs.count
                let slot = Int64((argumentSize + st.align - 1) / st.align * st.align)
                _ = mem.write(stackByte(entrySP &+ UInt64(bitPattern: st.offset + stackIndex * slot)), argumentSize, UInt128(v))
                stackIndex += 1
            }
        }
        if options.modelLibrary || options.syscalls != .none { setUpHeap(); setUpProcess() }
        mem.clearDirty()                     // the process model's own setup (TCB, PEB, DLL images) is not a program write
    }

    /// Continue from `start` with the current registers and memory (no stack or argument
    /// setup after the first run). Written memory accumulates across runs; the register diff
    /// and call list cover this run only. Change `options` (stop addresses, hooks) in between.
    public func resume(from start: Address) -> EmulationResult {
        prepare()
        let t0 = Date()
        let before = regs.snapshot()
        exitRequest = nil

        var pc = start
        var steps = 0
        var stop: StopReason = .maxSteps
        var calls: [CallEvent] = []
        var callCount = 0
        var trace: [TraceEntry] = []
        pcodeOps = 0
        skipped = [:]
        let traceRange = options.traceRange

        func recordCall(_ site: Address, _ target: Address, _ rv: UInt64?, tail: Bool, modeled: Bool = false) {
            callCount += 1
            guard calls.count < options.maxCallEvents else { return }
            calls.append(CallEvent(step: steps, site: site, target: target, name: importName(target) ?? program.name(at: target),
                                   skipped: rv != nil, returnValue: rv, tailCall: tail, modeled: modeled))
        }
        /// A skipped call: the library model's result (and its stack cleanup) when it knows
        /// the function, else the default return value; then clobber caller-saved registers.
        func skipCall(_ target: Address, _ rv: UInt64) -> (UInt64, modeled: Bool, pop: UInt64)? {
            let hook = options.callHooks[target]
            if options.modelLibrary, hook == nil || hook == .skip(returnValue: nil),
               let name = importName(target) ?? program.name(at: target),
               let m = modelCall(name) {
                if let f = fault { stop = f; return nil }
                clobber()
                setReturn(m.value)
                return (m.value, true, m.calleePops)
            }
            clobber()
            setReturn(rv)
            return (rv, false, 0)
        }

        loop: while true {
            // SPARC-style returns land a few bytes past the link value.
            if pc &- sentinel <= 8 { stop = .returned; break }
            // A thread's start routine or an exception / signal handler returned.
            if process != nil, pc == threadSentinel || pc == handlerSentinel {
                let rv = UInt64(truncatingIfNeeded: retRegs.first.map { regs.load($0.offset, $0.size) } ?? 0)
                switch pc == threadSentinel ? finishThread(result: rv, at: pc) : continueDispatch(value: rv) {
                case .success(let next): pc = next; continue loop
                case .failure(let r): stop = r; break loop
                }
            }
            if steps >= options.maxSteps { stop = .maxSteps; break }
            if steps > 0, options.stopAddresses.contains(pc) { stop = .stopAddress(pc); break }
            if options.stopOnWrittenCode, mem.isDirty(pc) { stop = .executedWrittenMemory(pc: pc); break }
            guard let d = decode(pc) else {
                stop = .invalidInstruction(address: pc, detail: image.isMapped(pc) ? "undecodable bytes" : "address is not mapped in the image")
                break
            }
            curPC = pc
            if let r = pcReg { regs.store(r.offset, r.size, UInt128(pc)) }
            if d.unimplemented {
                if options.unimplementedInstructions == .stop { stop = .unimplemented(pc: pc, detail: "instruction '\(d.text)' has no p-code semantics"); break }
                skipped["unimplemented \(d.text.split(separator: " ").first ?? "")", default: 0] += 1
            }
            tracing = traceRange?.contains(steps) ?? false
            if tracing { traceWrites.removeAll(keepingCapacity: true) }
            currentStep = steps
            steps += 1
            let armed = process != nil && dispatchArmed
            if armed { regs.copy(into: &preRegs) }
            let flow = execute(d)
            if tracing {
                let writes = traceWrites.map { (v, x) -> TraceEntry.Write in
                    let name = engine.registerName(Varnode(space: 0, offset: v.offset, size: Int32(v.size)).withRegisterSpace(of: self)) ?? "reg[\(v.offset.hex):\(v.size)]"
                    return .init(register: name, value: x.hexString)
                }
                trace.append(TraceEntry(step: steps - 1, address: d.address, text: d.text, writes: writes))
            }
            fault = nil
            if options.decodeFromMemory, !mem.codeWrites.isEmpty {
                invalidateWrittenCode()
                // Did the instruction change its own bytes? It ran to completion with the
                // bytes it was fetched from (as the processor does); if it branches back to
                // itself (a `rep` iteration) it keeps that decode until control leaves it.
                if !d.bytes.isEmpty, mem.readBytes(d.address, count: d.bytes.count) != d.bytes {
                    if pinned !== d { selfOverwrites += 1 }
                    if case .jump(let t) = flow, t == d.address { pinned = d } else { pinned = nil }
                } else if pinned === d, case .jump(let t) = flow, t == d.address {
                    // still looping in the pinned instruction
                } else {
                    pinned = nil
                }
            } else if pinned != nil {
                if case .jump(let t) = flow, t == pinned!.address {} else { pinned = nil }
            }
            switch flow {
            case .next: pc = d.next
            case .jump(let t), .branchInd(let t):
                if importName(t) != nil, let rv = skipValue(t) {
                    // Tail call into an import: skip it and return to our caller.
                    if isNoReturn(t) && !modelHandlesNoReturn(t) {
                        recordCall(d.address, t, rv, tail: true)
                        stop = .noReturnCall(pc: d.address, target: t, name: importName(t) ?? program.name(at: t) ?? t.hex); break loop
                    }
                    guard let (v, modeled, pop) = skipCall(t, rv) else { break loop }
                    recordCall(d.address, t, v, tail: true, modeled: modeled)
                    guard let r = popReturn() else { stop = .invalidMemory(address: spValue(), pc: d.address, write: false); break loop }
                    if pop > 0 { setSP(spAdjusted(spValue(), pop: Int64(pop))) }
                    pc = r
                } else {
                    pc = t
                }
            case .call(let t):
                if let rv = skipValue(t) {
                    if isNoReturn(t) && !modelHandlesNoReturn(t) {
                        recordCall(d.address, t, rv, tail: false)
                        stop = .noReturnCall(pc: d.address, target: t, name: importName(t) ?? program.name(at: t) ?? t.hex); break loop
                    }
                    guard let (v, modeled, pop) = skipCall(t, rv) else { break loop }
                    recordCall(d.address, t, v, tail: false, modeled: modeled)
                    if stackShift > 0 || pop > 0 { setSP(spAdjusted(spValue(), pop: Int64(stackShift + pop))) }
                    pc = d.next
                } else {
                    recordCall(d.address, t, nil, tail: false)
                    pc = t
                }
            case .ret(let t): pc = t
            case .stop(let r):
                // A registered exception / signal handler may take the fault.
                if armed, let next = deliverFault(r, at: d.address, saved: preRegs) {
                    pc = next
                    continue loop
                }
                stop = r
                break loop
            }
            if let action = pendingAction {
                pendingAction = nil
                switch performPending(action, at: pc) {
                case .success(let next): pc = next
                case .failure(let r): stop = r; break loop
                }
            }
        }
        tracing = false
        if let r = pcReg { regs.store(r.offset, r.size, UInt128(pc)) }

        // Register diff.
        var changed: [RegisterChange] = []
        before.withUnsafeBytes { old in
            for r in table.topLevel {
                let v = VN(kind: SK.reg, size: Int(r.varnode.size), offset: r.varnode.offset)
                if r.name.lowercased() == pcName { continue }
                guard Int(v.offset) + v.size <= old.count else { continue }
                if memcmp(old.baseAddress! + Int(v.offset), regs.base + Int(v.offset), v.size) != 0 {
                    changed.append(RegisterChange(name: r.name, before: value(of: v, name: r.name, in: old.baseAddress!),
                                                  after: value(of: v, name: r.name)))
                }
            }
            if options.includeSubRegisters {
                let top = Set(table.topLevel.map(\.name))
                let pcVN = pcReg
                for r in table.registers where !top.contains(r.name) {
                    let v = VN(kind: SK.reg, size: Int(r.varnode.size), offset: r.varnode.offset)
                    guard v.size > 0, Int(v.offset) + v.size <= old.count else { continue }
                    if let pc = pcVN, v.offset >= pc.offset, v.offset < pc.offset + UInt64(pc.size) { continue }
                    if memcmp(old.baseAddress! + Int(v.offset), regs.base + Int(v.offset), v.size) != 0 {
                        changed.append(RegisterChange(name: r.name, before: value(of: v, name: r.name, in: old.baseAddress!),
                                                      after: value(of: v, name: r.name)))
                    }
                }
            }
        }
        let requested = options.readRegisters.compactMap { try? register($0) }

        // Memory writes.
        let stackRange = mem.extraRanges.first ?? 0..<0
        var writes: [MemoryWrite] = []
        var budget = options.maxMemoryReportBytes
        var total = 0
        for r in mem.dirtyRanges() {
            let size = Int(r.upperBound - r.lowerBound)
            total += size
            let take = min(size, max(0, budget))
            budget -= take
            let bytes = take > 0 ? (mem.readBytes(r.lowerBound, count: take) ?? []) : []
            let region: MemoryWrite.Region = stackRange.contains(r.lowerBound) ? .stack : image.isMapped(r.lowerBound) ? .image
                : heap?.contains(r.lowerBound) == true ? .heap : .other
            writes.append(MemoryWrite(address: r.lowerBound, size: size, bytes: bytes, region: region))
        }
        let reads = options.readMemory.map { MemoryRead(address: $0.address, bytes: mem.readBytes($0.address, count: max(0, min($0.count, 1 << 20)))) }

        var result = EmulationResult(start: start, stop: stop, steps: steps, pcodeOps: pcodeOps, finalPC: pc, sentinel: sentinel,
                                     returnValue: returnValue(),
                                     changedRegisters: changed, requestedRegisters: requested, memoryWrites: writes, memoryWriteBytes: total,
                                     memoryReads: reads, calls: calls, callCount: callCount, trace: trace, skipped: skipped,
                                     elapsed: Date().timeIntervalSince(t0), callingConvention: callingConvention?.name,
                                     output: output, allocations: heap?.allocations ?? [], syscalls: syscallCounts,
                                     invalidatedInstructions: invalidated, selfOverwrites: selfOverwrites)
        if let p = process {
            result.files = p.files.filter { p.written.contains($0.key) }
            result.threads = p.threads.dropFirst().map { ThreadInfo(id: $0.id, start: $0.start, argument: $0.argument, state: $0.state, result: $0.result) }
            result.exceptions = p.events
            result.loadedModules = p.loaded
        }
        return result
    }

    /// Maximal runs of bytes written since the first run started, address-ordered.
    public func writtenRanges() -> [Range<Address>] { mem.dirtyRanges() }

    /// Whether `address` lies in the emulator's stack.
    public func isStack(_ address: Address) -> Bool { (mem.extraRanges.first ?? 0..<0).contains(address) }

    /// Whether `address` lies in the modelled heap or mmap area.
    public func isHeap(_ address: Address) -> Bool { heap?.contains(address) ?? false }

    var registerSpaceIndex: Int32 { table.registers.first?.varnode.space ?? 0 }
}

extension Varnode {
    func withRegisterSpace(of e: Emulator) -> Varnode { Varnode(space: e.registerSpaceIndex, offset: offset, size: size) }
}

extension UInt128 {
    var hexString: String { "0x" + String(self, radix: 16) }
}
