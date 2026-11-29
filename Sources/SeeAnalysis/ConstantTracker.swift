import SeeCore
import SeeLoaders
import SeeSleigh

/// Block-local constant propagation over p-code (the core of Ghidra's operand/constant reference
/// analyzers). Tracks register and temporary values within a basic block and records data
/// references for loads, stores and computed addresses (ADRP+ADD, RIP-relative LEA, GOT loads).
struct ConstantTracker {
    let engine: SleighEngine
    let image: LoadedImage
    let pointerSize: Int
    let isARM: Bool
    let trackable: Set<Int32>
    var values: [Varnode: UInt64] = [:]

    init(engine: SleighEngine, image: LoadedImage) {
        self.engine = engine
        self.image = image
        pointerSize = image.architecture.pointerSize
        isARM = image.architecture == .arm64 || image.architecture == .arm64e || image.architecture == .arm
        trackable = Set(engine.spaces.filter { $0.name == "register" || $0.name == "unique" }.map(\.index))
        values.reserveCapacity(64)
    }

    mutating func reset() { values.removeAll(keepingCapacity: true) }

    @inline(__always)
    func mask(_ v: UInt64, _ size: Int32) -> UInt64 { size >= 8 ? v : v & ((1 << (UInt64(size) * 8)) - 1) }

    @inline(__always)
    func value(_ v: Varnode) -> UInt64? {
        if engine.isConstSpace(v.space) { return v.offset }
        return values[v]
    }

    mutating func set(_ out: Varnode?, _ v: UInt64?) {
        guard let out, trackable.contains(out.space) else { return }
        if let v { values[out] = mask(v, out.size) } else { values.removeValue(forKey: out) }
    }

    mutating func process(_ insn: Instruction, refs: inout [XRef]) {
        var seen = Set<Address>()
        func add(_ to: Address, _ kind: XRefKind) {
            guard image.isMapped(to), seen.insert(to).inserted else { return }
            refs.append(XRef(from: insn.address, to: to, kind: kind))
        }
        for op in insn.pcode {
            let ins = op.inputs
            switch op.opcode {
            case .copy:
                let v = value(ins[0])
                set(op.output, v)
                if let v, let out = op.output, Int(out.size) == pointerSize, isRegister(out), image.isMapped(v) {
                    if engine.isConstSpace(ins[0].space) {
                        // Literal / RIP-relative addresses. Skip bare ADRP pages (completed by the ADD).
                        if !(isARM && v & 0xfff == 0), image.section(containing: v)?.kind != .code { add(v, .addressOf) }
                    } else if !trackable.contains(ins[0].space) || !isRegister(ins[0]) {
                        // A computed address (e.g. ADRP+ADD via a temporary) landing in a register.
                        add(v, .addressOf)
                    }
                }
            case .intAdd, .intSub, .intAnd, .intOr, .intXor, .intLeft, .intRight, .intMult:
                guard ins.count == 2, let a = value(ins[0]), let b = value(ins[1]) else { set(op.output, nil); continue }
                let r: UInt64
                switch op.opcode {
                case .intAdd: r = a &+ b
                case .intSub: r = a &- b
                case .intAnd: r = a & b
                case .intOr: r = a | b
                case .intXor: r = a ^ b
                case .intLeft: r = b >= 64 ? 0 : a << b
                case .intRight: r = b >= 64 ? 0 : a >> b
                default: r = a &* b
                }
                set(op.output, r)
                if op.opcode == .intAdd, let out = op.output, isRegister(out), out.size == Int32(pointerSize), image.isMapped(r) {
                    add(r, image.isExecutable(r) ? .addressOf : .addressOf)
                }
            case .intZext:
                set(op.output, value(ins[0]))
            case .intSext:
                if let v = value(ins[0]) {
                    let bits = UInt64(ins[0].size) * 8
                    let sign: UInt64 = bits < 64 ? 1 << (bits - 1) : 0
                    set(op.output, (bits < 64 && v & sign != 0) ? v | ~((1 << bits) - 1) : v)
                } else { set(op.output, nil) }
            case .subpiece:
                if let v = value(ins[0]), let s = value(ins[1]) { set(op.output, s >= 8 ? 0 : v >> (s * 8)) } else { set(op.output, nil) }
            case .piece:
                if let hi = value(ins[0]), let lo = value(ins[1]) {
                    let sh = UInt64(ins[1].size) * 8
                    set(op.output, sh >= 64 ? lo : (hi << sh) | lo)
                } else { set(op.output, nil) }
            case .load:
                guard ins.count == 2, let addr = value(ins[1]) else { set(op.output, nil); continue }
                add(addr, .read)
                var loaded: UInt64?
                if let out = op.output {
                    if Int(out.size) == pointerSize { loaded = image.pointer(at: addr) }
                    else if image.segment(containing: addr)?.protection.contains(.write) == false {
                        switch out.size {
                        case 1: loaded = image.readInteger(UInt8.self, at: addr).map(UInt64.init)
                        case 2: loaded = image.readInteger(UInt16.self, at: addr).map(UInt64.init)
                        case 4: loaded = image.readInteger(UInt32.self, at: addr).map(UInt64.init)
                        default: loaded = nil
                        }
                    }
                }
                set(op.output, loaded)
            case .store:
                if ins.count == 3, let addr = value(ins[1]) { add(addr, .write) }
            case .callind, .branchind:
                if let t = value(ins[0]), image.isExecutable(t) { add(t, op.opcode == .callind ? .call : .jump) }
            default:
                set(op.output, nil)
            }
        }
    }

    @inline(__always)
    func isRegister(_ v: Varnode) -> Bool { trackable.contains(v.space) && engine.spaceName(v.space) == "register" }
}
