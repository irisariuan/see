public import SeeCore
public import SeeLoaders
public import SeeSleigh
public import Foundation
import Synchronization

// Automatic stack frame recovery: stack-pointer and frame-pointer tracking over SLEIGH p-code.
//
// Offsets are relative to the stack pointer at function entry (entry SP = 0), the same
// convention as both decompilers (Ghidra's stack space and the native StackFramePass):
// locals are negative, the caller's frame (incoming stack arguments, and on x86 the return
// address at 0) is at or above 0. User edits live in SeeTypes (`StackFrames`); this file only
// derives what the code shows.

/// One instruction's access to a stack slot.
public struct StackAccess: Sendable, Hashable, Codable {
    public enum Kind: String, Sendable, Codable, CaseIterable { case read, write, addressOf = "address_of" }
    public var instruction: Address
    /// Entry-relative offset of the first byte accessed.
    public var offset: Int64
    public var size: Int
    public var kind: Kind
    /// The constant the operand adds to its base register (`#0x28` in `[sp, #0x28]`), when the
    /// address was formed as register + constant in this instruction. Listings replace it.
    public var displacement: Int64?

    public init(instruction: Address, offset: Int64, size: Int, kind: Kind, displacement: Int64?) {
        self.instruction = instruction
        self.offset = offset
        self.size = size
        self.kind = kind
        self.displacement = displacement
    }
}

/// What a frame slot holds.
public enum StackSlotRole: String, Sendable, Codable, CaseIterable {
    case local
    case argument
    case savedRegister = "saved_register"
    case returnAddress = "return_address"
}

/// A slot found by analysis.
public struct AutoStackSlot: Sendable, Hashable, Codable {
    public var offset: Int64
    public var size: Int
    public var role: StackSlotRole
    /// Saved register name (lower case) for `.savedRegister`.
    public var register: String?
    /// False when the size was inferred from the gap to the next slot (an address-taken buffer).
    public var sizeKnown: Bool

    public init(offset: Int64, size: Int, role: StackSlotRole, register: String? = nil, sizeKnown: Bool = true) {
        self.offset = offset
        self.size = size
        self.role = role
        self.register = register
        self.sizeKnown = sizeKnown
    }
}

/// The automatically derived frame of one function.
public struct AutoStackFrame: Sendable, Hashable, Codable {
    public var function: Address
    /// Deepest stack pointer below entry (bytes of locals, saved registers and outgoing area).
    public var frameSize: Int64
    /// Lowest offset of the caller's frame: incoming stack arguments start here (x86: pointer
    /// size, past the return address; others: 0).
    public var argumentBase: Int64
    /// Entry offset of the return address when it is on the stack (x86 on entry; AArch64/ARM
    /// when the link register is spilled).
    public var returnAddressOffset: Int64?
    /// Frame pointer register and the entry offset it holds after the prologue.
    public var frameRegister: String?
    public var frameRegisterOffset: Int64?
    public var pointerSize: Int
    /// Slots by offset, non-overlapping.
    public var slots: [AutoStackSlot]
    /// Every recognised stack access, by instruction.
    public var accesses: [StackAccess]
    /// True when the stack pointer could not be followed through part of the function (an
    /// unknown adjustment such as `and rsp, -16` without a frame pointer, or `alloca`).
    public var incomplete: Bool

    public init(function: Address, pointerSize: Int) {
        self.function = function
        frameSize = 0
        argumentBase = 0
        self.pointerSize = pointerSize
        slots = []
        accesses = []
        incomplete = false
    }

    public func slot(containing offset: Int64) -> AutoStackSlot? {
        slots.first { $0.offset <= offset && offset < $0.offset + Int64(max(1, $0.size)) }
    }
}

// MARK: Analysis

public enum StackFrameAnalysis {
    /// Callee-saved (and frame/link) registers per architecture, lower case.
    static func calleeSaved(_ arch: CPUArchitecture) -> Set<String> {
        switch arch {
        case .arm64, .arm64e:
            var s: Set<String> = ["x29", "x30", "fp", "lr"]
            for i in 19...28 { s.insert("x\(i)") }
            for i in 8...15 { s.insert("d\(i)"); s.insert("q\(i)") }
            return s
        case .x86_64: return ["rbx", "rbp", "r12", "r13", "r14", "r15", "rdi", "rsi"]
        case .x86: return ["ebx", "ebp", "esi", "edi"]
        case .arm:
            var s: Set<String> = ["lr", "r14"]
            for i in 4...11 { s.insert("r\(i)") }
            for i in 8...15 { s.insert("d\(i)") }
            return s
        default: return []
        }
    }

    static func linkRegisters(_ arch: CPUArchitecture) -> Set<String> {
        switch arch {
        case .arm64, .arm64e: ["x30", "lr"]
        case .arm: ["lr", "r14"]
        default: []
        }
    }

    static func frameRegisters(_ arch: CPUArchitecture) -> [String] {
        switch arch {
        case .arm64, .arm64e: ["x29", "fp"]
        case .x86_64: ["rbp"]
        case .x86: ["ebp"]
        case .arm: ["r11", "r7", "fp"]
        default: []
        }
    }

    /// Derive the frame of `function` with one pooled engine.
    public static func analyze(program: Program, function f: FunctionInfo) -> AutoStackFrame? {
        guard f.kind == .normal else { return nil }
        return try? program.engines.withEngine { e in analyze(engine: e, image: program.image, function: f) }
    }

    /// A tracked value: entry-relative stack offset, or a constant.
    enum Val: Equatable {
        case stack(Int64)
        case const(UInt64)
    }

    public static func analyze(engine: SleighEngine, image: LoadedImage, function f: FunctionInfo) -> AutoStackFrame? {
        let arch = image.architecture
        let ptr = arch.pointerSize
        guard let sp = engine.stackPointerVarnode else { return nil }
        var frame = AutoStackFrame(function: f.address, pointerSize: ptr)
        let ra = engine.returnAddressVarnode
        let registerSpace = sp.space
        let raOnStack = ra.map { $0.space != registerSpace } ?? false
        if raOnStack {
            frame.returnAddressOffset = 0
            frame.argumentBase = Int64(ptr)
        }
        let saved = calleeSaved(arch)
        let links = linkRegisters(arch)
        let framers = frameRegisters(arch)
        let uniqueSpaces = Set(engine.spaces.filter { $0.name == "unique" }.map(\.index))
        var nameCache: [Varnode: String] = [:]
        func regName(_ v: Varnode) -> String? {
            guard v.space == registerSpace else { return nil }
            if let n = nameCache[v] { return n }
            let n = engine.registerName(v)?.lowercased() ?? ""
            nameCache[v] = n
            return n.isEmpty ? nil : n
        }

        // Decode every instruction once (p-code only).
        let blocks = f.blocks.sorted { $0.start < $1.start }
        guard !blocks.isEmpty else { return nil }
        var decoded: [[Instruction]] = []
        decoded.reserveCapacity(blocks.count)
        for b in blocks {
            decoded.append(b.instructionAddresses.compactMap { engine.decode(at: $0, text: false, pcode: true) })
        }
        var blockIndex: [Address: Int] = [:]
        for (i, b) in blocks.enumerated() { blockIndex[b.start] = i }
        let entryBlock = blockIndex[f.address] ?? 0

        typealias State = [Varnode: Val]
        func sext(_ v: UInt64, _ size: Int32) -> Int64 {
            guard size < 8 else { return Int64(bitPattern: v) }
            let bits = UInt64(size) * 8
            let m = v & ((1 << bits) - 1)
            return (m >> (bits - 1)) & 1 == 1 ? Int64(bitPattern: m | ~((1 << bits) - 1)) : Int64(m)
        }
        func mask(_ v: UInt64, _ size: Int32) -> UInt64 { size >= 8 ? v : v & ((1 << (UInt64(size) * 8)) - 1) }

        var accesses: [Address: [StackAccess]] = [:]
        var savedSlots: [Int64: (size: Int, register: String, isLink: Bool)] = [:]
        var minSP: Int64 = 0
        var incomplete = false
        var frameRegister: (String, Int64)?

        /// Run one instruction over `s`. When `record` is set, accesses are recorded.
        func step(_ insn: Instruction, _ s: inout State, record: Bool, prologue: inout Set<Varnode>?) {
            var temps: [Varnode: Val] = [:]
            var disp: [Varnode: Int64] = [:]   // displacement of values formed in this instruction
            var found: [StackAccess] = []
            var origin: [Varnode: Varnode] = [:]  // temporaries copied from a register
            let hasCall = insn.pcode.contains { $0.opcode == .call || $0.opcode == .callind }
            func value(_ v: Varnode) -> Val? {
                if engine.isConstSpace(v.space) { return .const(v.offset) }
                if uniqueSpaces.contains(v.space) { return temps[v] }
                return s[v]
            }
            func write(_ out: Varnode?, _ val: Val?, _ d: Int64?) {
                guard let out else { return }
                if uniqueSpaces.contains(out.space) {
                    temps[out] = val
                    disp[out] = d
                    return
                }
                guard out.space == registerSpace else { return }
                // Drop anything overlapping the written register (sub-register writes).
                for k in s.keys where k.space == out.space && k.offset < out.offset + UInt64(out.size) && out.offset < k.offset + UInt64(k.size) {
                    s.removeValue(forKey: k)
                }
                prologue?.insert(out)
                if let val { s[out] = val }
                disp[out] = d
                if record, let val, case .stack(let o) = val, let n = regName(out) {
                    if out == sp { if !hasCall { minSP = min(minSP, o) } }
                    else if framers.contains(n), frameRegister == nil { frameRegister = (n, o) }
                    else if !framers.contains(n), d != nil, !hasCall {
                        // A stack address in an ordinary register: the slot is address-taken.
                        found.append(StackAccess(instruction: insn.address, offset: o, size: 0, kind: .addressOf, displacement: d))
                    }
                }
            }
            for op in insn.pcode {
                let ins = op.inputs
                switch op.opcode {
                case .copy:
                    if let out = op.output, uniqueSpaces.contains(out.space) {
                        origin[out] = uniqueSpaces.contains(ins[0].space) ? origin[ins[0]] : (ins[0].space == registerSpace ? ins[0] : nil)
                    }
                    let v = value(ins[0])
                    write(op.output, v, v == nil ? nil : (disp[ins[0]] ?? (uniqueSpaces.contains(ins[0].space) ? nil : 0)))
                case .intAdd, .intSub:
                    guard ins.count == 2, let out = op.output else { write(op.output, nil, nil); continue }
                    let a = value(ins[0]), b = value(ins[1])
                    switch (a, b) {
                    case (.stack(let o)?, .const(let c)?):
                        let k = sext(c, ins[1].size)
                        let d = op.opcode == .intAdd ? k : -k
                        write(out, .stack(o &+ d), (disp[ins[0]] ?? 0) &+ d)
                    case (.const(let c)?, .stack(let o)?) where op.opcode == .intAdd:
                        let k = sext(c, ins[0].size)
                        write(out, .stack(o &+ k), (disp[ins[1]] ?? 0) &+ k)
                    case (.const(let x)?, .const(let y)?):
                        write(out, .const(mask(op.opcode == .intAdd ? x &+ y : x &- y, out.size)), nil)
                    default:
                        write(out, nil, nil)
                    }
                case .intZext, .intSext:
                    if case .const(let c)? = value(ins[0]) {
                        write(op.output, .const(op.opcode == .intSext ? UInt64(bitPattern: sext(c, ins[0].size)) : c), nil)
                    } else if case .stack(let o)? = value(ins[0]) {
                        write(op.output, .stack(o), disp[ins[0]])
                    } else { write(op.output, nil, nil) }
                case .intLeft:
                    if case .const(let a)? = value(ins[0]), case .const(let b)? = value(ins[1]), let out = op.output {
                        write(out, .const(mask(b >= 64 ? 0 : a << b, out.size)), nil)
                    } else { write(op.output, nil, nil) }
                case .subpiece:
                    // Low part of a stack address (32-bit views of 64-bit registers) keeps the value.
                    if case .stack(let o)? = value(ins[0]), ins.count == 2, ins[1].offset == 0 {
                        write(op.output, .stack(o), disp[ins[0]])
                    } else { write(op.output, nil, nil) }
                case .load:
                    guard ins.count >= 2 else { write(op.output, nil, nil); continue }
                    if case .stack(let o)? = value(ins[1]), let out = op.output {
                        found.append(StackAccess(instruction: insn.address, offset: o, size: Int(out.size), kind: .read, displacement: disp[ins[1]]))
                    }
                    write(op.output, nil, nil)
                case .store:
                    guard ins.count >= 3 else { continue }
                    if case .stack(let o)? = value(ins[1]) {
                        let v = uniqueSpaces.contains(ins[2].space) ? (origin[ins[2]] ?? ins[2]) : ins[2]
                        if !(hasCall && raOnStack) {
                            found.append(StackAccess(instruction: insn.address, offset: o, size: Int(v.size), kind: .write, displacement: disp[ins[1]]))
                        }
                        // Callee-saved registers spilled in the prologue (entry value, not yet written).
                        if record, let pro = prologue, let n = regName(v), saved.contains(n) || links.contains(n),
                           !pro.contains(where: { $0.space == v.space && $0.offset < v.offset + UInt64(v.size) && v.offset < $0.offset + UInt64($0.size) }) {
                            if savedSlots[o] == nil { savedSlots[o] = (Int(v.size), n, links.contains(n)) }
                        }
                    }
                case .call, .callind:
                    break
                case .branch, .cbranch, .branchind, .return:
                    break
                default:
                    write(op.output, nil, nil)
                }
            }
            if hasCall {
                // The callee pops the return address the call pushed; caller-saved registers die.
                if raOnStack, case .stack(let o)? = s[sp] { s[sp] = .stack(o + Int64(ptr)) }
                s = s.filter { k, v in
                    guard case .stack = v else { return false }
                    if k == sp { return true }
                    guard let n = regName(k) else { return false }
                    return saved.contains(n)
                }
                prologue = nil
            }
            if record {
                if s[sp] == nil { incomplete = true }
                if !found.isEmpty { accesses[insn.address, default: []].append(contentsOf: found) }
            }
        }

        // Forward dataflow to a fixed point, then one recording pass.
        let n = blocks.count
        var inState = [State?](repeating: nil, count: n)
        var outState = [State?](repeating: nil, count: n)
        inState[entryBlock] = [sp: .stack(0)]
        var preds = [[Int]](repeating: [], count: n)
        for (i, b) in blocks.enumerated() {
            for succ in b.successors { if let j = blockIndex[succ] { preds[j].append(i) } }
        }
        var changed = true
        var rounds = 0
        while changed && rounds < 12 {
            changed = false
            rounds += 1
            for b in 0..<n {
                var s: State
                if b == entryBlock { s = [sp: .stack(0)] } else {
                    var acc: State?
                    for p in preds[b] {
                        guard let o = outState[p] else { continue }
                        if let a = acc { acc = a.filter { o[$0.key] == $0.value } } else { acc = o }
                    }
                    guard let a = acc else { continue }
                    s = a
                }
                if outState[b] != nil, inState[b] == s { continue }
                inState[b] = s
                var none: Set<Varnode>? = nil
                for insn in decoded[b] { step(insn, &s, record: false, prologue: &none) }
                if outState[b] != s { outState[b] = s; changed = true }
            }
        }
        for b in 0..<n {
            guard var s = inState[b] else { continue }
            var prologue: Set<Varnode>? = b == entryBlock ? [] : nil
            for insn in decoded[b] { step(insn, &s, record: true, prologue: &prologue) }
        }

        // Slots: saved registers first, then the widest access at each offset.
        var bySlot: [Int64: AutoStackSlot] = [:]
        for (o, v) in savedSlots {
            let role: StackSlotRole = v.isLink ? .returnAddress : .savedRegister
            bySlot[o] = AutoStackSlot(offset: o, size: v.size, role: role, register: v.register)
            if v.isLink { frame.returnAddressOffset = o }
        }
        if raOnStack, bySlot[0] == nil { bySlot[0] = AutoStackSlot(offset: 0, size: ptr, role: .returnAddress) }
        let all = accesses.values.flatMap { $0 }.sorted { ($0.instruction, $0.offset) < ($1.instruction, $1.offset) }
        var addressTaken = Set<Int64>()
        for a in all {
            if a.kind == .addressOf { addressTaken.insert(a.offset); continue }
            guard a.size > 0 else { continue }
            if var e = bySlot[a.offset] {
                if e.role == .local || e.role == .argument { e.size = max(e.size, a.size); bySlot[a.offset] = e }
            } else {
                bySlot[a.offset] = AutoStackSlot(offset: a.offset, size: a.size, role: a.offset >= frame.argumentBase ? .argument : .local)
            }
        }
        // Address-taken slots without loads or stores of their own: size runs to the next slot.
        for o in addressTaken where bySlot[o] == nil {
            bySlot[o] = AutoStackSlot(offset: o, size: 0, role: o >= frame.argumentBase ? .argument : .local, sizeKnown: false)
        }
        var sorted = bySlot.values.sorted { $0.offset < $1.offset }
        for i in sorted.indices where !sorted[i].sizeKnown {
            let o = sorted[i].offset
            var limit = i + 1 < sorted.count ? sorted[i + 1].offset : (o < 0 ? 0 : o + Int64(ptr))
            if o < 0 && limit > 0 { limit = 0 }
            sorted[i].size = Int(max(1, limit - o))
        }
        // Non-overlapping: a slot inside an earlier one folds into it; a partial overlap truncates.
        var slots: [AutoStackSlot] = []
        for s in sorted {
            if var last = slots.last, last.offset + Int64(last.size) > s.offset {
                if s.offset + Int64(s.size) <= last.offset + Int64(last.size) { continue }
                last.size = Int(s.offset - last.offset)
                slots[slots.count - 1] = last
            }
            slots.append(s)
        }
        frame.slots = slots
        frame.accesses = all
        frame.frameSize = -minSP
        frame.incomplete = incomplete
        if let fr = frameRegister { frame.frameRegister = fr.0; frame.frameRegisterOffset = fr.1 }
        if let lowest = slots.first?.offset, -lowest > frame.frameSize { frame.frameSize = -lowest }
        return frame
    }
}

// MARK: Cache and analyzer

/// Derived frames of one program, computed on demand (or by the `stack-frames` analyzer) and
/// kept while the function's blocks and the image's bytes are unchanged.
public final class StackFrameCache: @unchecked Sendable {
    private struct Entry {
        var function: FunctionInfo
        var patchGeneration: Int
        var frame: AutoStackFrame?
    }
    private let entries = Mutex<[Address: Entry]>([:])
    weak var program: Program?

    init(program: Program) { self.program = program }

    private struct WeakEntry: @unchecked Sendable {
        weak var program: Program?
        let cache: StackFrameCache
    }
    private static let registry = Mutex<[ObjectIdentifier: WeakEntry]>([:])

    public static func forProgram(_ program: Program) -> StackFrameCache {
        registry.withLock { r in
            if let e = r[ObjectIdentifier(program)], e.program === program { return e.cache }
            r = r.filter { $0.value.program != nil }
            let c = StackFrameCache(program: program)
            r[ObjectIdentifier(program)] = WeakEntry(program: program, cache: c)
            return c
        }
    }

    /// The frame of the function at (or containing) `address`.
    public func frame(for address: Address) -> AutoStackFrame? {
        guard let program, let f = program.function(at: address) ?? program.function(containing: address) else { return nil }
        return frame(of: f)
    }

    public func frame(of f: FunctionInfo) -> AutoStackFrame? {
        guard let program else { return nil }
        let gen = program.image.patchGeneration
        if let e = entries.withLock({ $0[f.address] }), e.function == f, e.patchGeneration == gen { return e.frame }
        let frame = StackFrameAnalysis.analyze(program: program, function: f)
        entries.withLock { $0[f.address] = Entry(function: f, patchGeneration: gen, frame: frame) }
        return frame
    }

    /// Whether a current frame is cached (no analysis).
    public func cachedFrame(for address: Address) -> AutoStackFrame?? {
        guard let program, let f = program.function(at: address) else { return nil }
        guard let e = entries.withLock({ $0[address] }), e.function == f, e.patchGeneration == program.image.patchGeneration else { return nil }
        return .some(e.frame)
    }

    public var count: Int { entries.withLock { $0.count } }

    public func removeAll() { entries.withLock { $0.removeAll() } }
}

extension BuiltinAnalyzers {
    public static let stackFrames = "stack-frames"

    /// Precomputes every function's stack frame. Frames are also derived on demand (listing,
    /// frame editor, `get_stack_frame`), so the analyzer is off by default; enable it to pay the
    /// cost up front or to get the summary note.
    static let stackFrameAnalyzer = AnalyzerDescriptor(
        id: stackFrames, name: "Stack frames",
        summary: "Derives each function's stack frame (locals, saved registers, return address, stack arguments and their accesses) from stack- and frame-pointer tracking over p-code.",
        stage: .late, priority: 900, defaultEnabled: false, supportsScope: true
    ) { ctx in
        let cache = StackFrameCache.forProgram(ctx.program)
        let fns = ctx.program.functions().filter { $0.kind == .normal && ctx.scope.overlaps($0) }
        let total = fns.count
        let done = Atomic<Int>(0)
        let slots = Atomic<Int>(0)
        let chunk = max(1, (total + Parallel.activeCores * 4 - 1) / max(1, Parallel.activeCores * 4))
        let chunks = stride(from: 0, to: total, by: chunk).map { Array(fns[$0..<min(total, $0 + chunk)]) }
        DispatchQueue.concurrentPerform(iterations: chunks.count) { i in
            for f in chunks[i] {
                if ctx.isCancelled { return }
                if let fr = cache.frame(of: f) { slots.add(fr.slots.count, ordering: .relaxed) }
            }
            let d = done.add(chunks[i].count, ordering: .relaxed).newValue
            if i % 8 == 0 { ctx.progress("Stack frames \(d)/\(total)") }
        }
        ctx.note("\(total) frames, \(slots.load(ordering: .relaxed)) slots")
    }
}
