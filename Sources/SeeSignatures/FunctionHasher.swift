public import SeeCore
public import SeeLoaders
public import SeeSleigh
public import SeeAnalysis
import Foundation
import Synchronization

/// Computes `FunctionHash`es. Per-instruction work is allocation-free apart from the decoder's
/// own p-code array; whole programs are hashed in parallel, one SLEIGH engine per worker.
public enum FunctionHasher {
    /// Names of every symbol that is not automatic, keyed by address. Built once per program so
    /// workers do not contend on the program lock.
    public static func knownNames(_ program: Program) -> [Address: String] {
        var out: [Address: String] = [:]
        for s in program.allSymbols() where s.source != .auto && !AutoName.isAutomatic(s.name) {
            out[s.address] = Demangler.stripUnderscore(s.name)
        }
        return out
    }

    /// Hash many functions in parallel. Results keep the input order; functions that cannot be
    /// decoded are dropped.
    public static func hashAll(_ program: Program, functions: [FunctionInfo], names: [Address: String]? = nil) -> [FunctionHash] {
        guard !functions.isEmpty else { return [] }
        let names = names ?? knownNames(program)
        let workers = max(1, min(program.engines.maxEngines, ProcessInfo.processInfo.activeProcessorCount))
        let chunk = max(16, (functions.count + workers * 8 - 1) / (workers * 8))
        let chunks = (functions.count + chunk - 1) / chunk
        let results = Mutex([(Int, [FunctionHash?])]())
        DispatchQueue.concurrentPerform(iterations: chunks) { c in
            let lo = c * chunk, hi = min(functions.count, lo + chunk)
            let part: [FunctionHash?] = (try? program.engines.withEngine { engine in
                var ctx = HashContext(engine: engine, image: program.image)
                return (lo..<hi).map { ctx.hash(functions[$0], names: names) }
            }) ?? Array(repeating: nil, count: hi - lo)
            results.withLock { $0.append((lo, part)) }
        }
        var hashes = results.withLock { $0 }.sorted { $0.0 < $1.0 }.flatMap { $0.1 }.compactMap { $0 }
        // Child hashes: the full hashes of callees hashed in this pass.
        var byAddress: [Address: UInt64] = [:]
        byAddress.reserveCapacity(hashes.count)
        for h in hashes { byAddress[h.address] = h.fullHash }
        for i in hashes.indices {
            var set = Set<UInt64>()
            for c in hashes[i].callees where c != hashes[i].address { if let fh = byAddress[c] { set.insert(fh) } }
            hashes[i].calleeHashes = set.sorted()
        }
        // Call context: callers (addresses, full hashes, names) and referenced strings.
        var callers: [Address: Set<Address>] = [:]
        for f in program.functions() { for c in f.callees where c != f.address { callers[c, default: []].insert(f.address) } }
        let strings = stringTable(program)
        for i in hashes.indices {
            let cs = (callers[hashes[i].address] ?? []).sorted()
            hashes[i].callers = cs
            hashes[i].callerHashes = Array(Set(cs.compactMap { byAddress[$0] })).sorted()
            hashes[i].callerNames = Array(Set(cs.compactMap { names[$0] })).sorted()
            if let f = program.function(at: hashes[i].address) {
                hashes[i].stringHashes = Array(Set(program.xrefs(fromFunction: f).compactMap { strings[$0.to] })).sorted()
            }
        }
        return hashes
    }

    /// FNV-1a of every string literal's value, by address.
    static func stringTable(_ program: Program) -> [Address: UInt64] {
        var out: [Address: UInt64] = [:]
        for s in program.strings() {
            var h = Hash64()
            for b in s.value.utf8 { h.byte(b) }
            out[s.address] = h.value
        }
        return out
    }

    /// Hash a single function.
    public static func hash(_ program: Program, function: FunctionInfo, names: [Address: String]? = nil) -> FunctionHash? {
        let names = names ?? knownNames(program)
        return try? program.engines.withEngine { engine in
            var ctx = HashContext(engine: engine, image: program.image)
            return ctx.hash(function, names: names)
        }
    }
}

/// Reusable per-worker state.
struct HashContext {
    let engine: SleighEngine
    let image: LoadedImage
    let arch: CPUArchitecture
    let registerSpace: Int32
    let uniqueSpace: Int32
    var scratch = [UInt8](repeating: 0, count: 32)
    /// Span of the image's segments, widened by 256 MiB: absolute values in it are treated as
    /// addresses even when nothing is mapped there (BSS past the file, absolute symbols).
    let nearLow: UInt64
    let nearHigh: UInt64

    init(engine: SleighEngine, image: LoadedImage) {
        self.engine = engine
        self.image = image
        arch = image.architecture
        registerSpace = engine.spaces.first { $0.name == "register" }?.index ?? -1
        uniqueSpace = engine.spaces.first { $0.name == "unique" }?.index ?? -1
        let segs = image.segments.filter { $0.vmsize > 0 }
        let lo = segs.map(\.vmaddr).min() ?? 0, hi = segs.map { $0.vmaddr &+ $0.vmsize }.max() ?? 0
        nearLow = lo > 0x1000_0000 ? lo - 0x1000_0000 : 0x10000
        nearHigh = hi &+ 0x1000_0000
    }

    /// Whether an absolute value is (probably) an address of this image.
    @inline(__always) func isAddressLike(_ v: UInt64) -> Bool {
        image.isMapped(v) || (v >= max(nearLow, 0x10000) && v < nearHigh)
    }

    /// arm64: instructions of MOVZ/MOVK chains that build a mapped address (their imm16 is a
    /// relocated piece of the address). Chains are followed within a basic block.
    func arm64AddressChains(_ blocks: [BasicBlock]) -> Set<Address> {
        var out = Set<Address>()
        for b in blocks {
            var value = [UInt64](repeating: 0, count: 32)
            var chain = [[Address]](repeating: [], count: 32)
            guard let raw = image.bytes(at: b.start, count: Int(b.size)) else { continue }
            var off = 0
            var a = b.start
            for len in b.lengths {
                defer { off += Int(len); a += UInt64(len) }
                guard len == 4, off + 4 <= raw.count else { continue }
                let w = UInt32(raw[off]) | UInt32(raw[off + 1]) << 8 | UInt32(raw[off + 2]) << 16 | UInt32(raw[off + 3]) << 24
                let rd = Int(w & 31), shift = UInt64((w >> 21) & 3) * 16, imm = UInt64((w >> 5) & 0xFFFF)
                if w & 0x7F80_0000 == 0x5280_0000 {                                   // MOVZ
                    value[rd] = imm << shift
                    chain[rd] = [a]
                } else if w & 0x7F80_0000 == 0x7280_0000, !chain[rd].isEmpty {       // MOVK
                    value[rd] = value[rd] & ~(0xFFFF << shift) | imm << shift
                    chain[rd].append(a)
                    if value[rd] >= 0x1000, image.isMapped(value[rd]) { out.formUnion(chain[rd]) }
                } else if rd < 31 {
                    chain[rd] = []                                                    // conservatively: rd overwritten
                }
            }
        }
        return out
    }

    mutating func hash(_ f: FunctionInfo, names: [Address: String]) -> FunctionHash? {
        guard f.kind != .importStub, !f.blocks.isEmpty else { return nil }
        let blocks = f.blocks.sorted { $0.start < $1.start }
        let low = f.lowAddress, high = f.highAddress
        var full = Hash64(), specific = Hash64(), loose = Hash64()
        var tokens: [UInt32] = []
        var count = 0, masked = 0
        var adrpRegs: UInt32 = 0
        let isARM64 = arch == .arm64 || arch == .arm64e
        let movChains = isARM64 ? arm64AddressChains(blocks) : []
        for b in blocks {
            // Block boundaries are part of the shape (layout is identical for identical code).
            full.byte(0xB1); specific.byte(0xB1)
            var a = b.start
            for len in b.lengths {
                defer { a += UInt64(len) }
                let l = Int(len)
                guard l > 0, l <= scratch.count, let raw = image.bytes(at: a, count: l) else { return nil }
                guard let insn = engine.decode(at: a, text: false, pcode: true) else {
                    // Undecodable: hash raw bytes so the function still has a fingerprint.
                    for i in 0..<l { full.byte(raw[i]); specific.byte(raw[i]) }
                    continue
                }
                count += 1
                for i in 0..<l { scratch[i] = raw[i] }
                let hit: Bool
                switch arch {
                case .arm64, .arm64e:
                    hit = maskARM64(length: l, adrpRegs: &adrpRegs, movChain: movChains.contains(a))
                default:
                    hit = maskByValues(insn, length: l)
                }
                loosePcode(insn, into: &loose, tokens: &tokens)
                if hit {
                    // Relocated operands can change the p-code shape (e.g. a zero page offset
                    // drops an add), so relocated instructions contribute their masked encoding.
                    masked += 1
                    full.byte(0xCE)
                    for i in 0..<l { full.byte(scratch[i]) }
                } else {
                    hashPcode(insn, into: &full)
                }
                specific.byte(UInt8(truncatingIfNeeded: l))
                for i in 0..<l { specific.byte(scratch[i]) }
                // Intra-function control flow is position independent: keep it as an offset.
                if let t = insn.target, insn.flow != .call, t >= low, t < high {
                    specific.byte(0xE7)
                    specific.word(t &- f.address)
                }
            }
        }
        guard count > 0 else { return nil }
        var calleeNames: [String] = []
        for c in f.callees where c != f.address { if let n = names[c] { calleeNames.append(n) } }
        calleeNames = Array(Set(calleeNames)).sorted()
        var h = FunctionHash(address: f.address, fullHash: full.value, specificHash: specific.value,
                             size: Int(f.byteSize), instructionCount: count, calleeCount: Set(f.callees).count,
                             callees: f.callees, calleeNames: calleeNames, maskedInstructions: masked)
        h.looseHash = loose.value
        h.minhash = FuzzyHash.minhash(tokens)
        return h
    }

    /// Register- and relocation-tolerant p-code: opcodes, operand kinds (register, constant,
    /// memory, temporary) and output sizes. Register identities, constants and addresses are
    /// dropped, and copies and flag updates are skipped, so register allocation and small
    /// scheduling differences leave it unchanged. Also collects the per-op tokens for MinHash.
    @inline(__always)
    private func loosePcode(_ insn: Instruction, into h: inout Hash64, tokens: inout [UInt32]) {
        for op in insn.pcode {
            if op.opcode == .copy { continue }
            if let o = op.output, o.space == registerSpace, o.size == 1 { continue }
            var t = UInt32(truncatingIfNeeded: op.opcode.rawValue) & 0xFF
            t |= UInt32(min(op.output?.size ?? 0, 15)) << 8
            for (k, v) in op.inputs.prefix(3).enumerated() {
                let kind: UInt32 = v.space == registerSpace ? 1 : engine.isConstSpace(v.space) ? 2 : v.space == uniqueSpace ? 3 : 0
                t |= kind << (12 + 2 * UInt32(k))
            }
            tokens.append(t)
            h.word(UInt64(t), bytes: 3)
        }
    }

    /// Structural p-code hash: opcodes, register identities and sizes; constants, memory
    /// addresses and unique temporaries (whose offsets derive from the instruction address)
    /// are masked.
    @inline(__always)
    private func hashPcode(_ insn: Instruction, into h: inout Hash64) {
        h.byte(0xC0)
        h.byte(insn.flow.rawValue)
        for op in insn.pcode {
            h.word(UInt64(op.opcode.rawValue), bytes: 1)
            if let o = op.output { varnode(o, &h) } else { h.byte(0xFF) }
            for v in op.inputs { varnode(v, &h) }
        }
    }

    @inline(__always)
    private func varnode(_ v: Varnode, _ h: inout Hash64) {
        h.byte(UInt8(truncatingIfNeeded: v.space))
        h.byte(UInt8(truncatingIfNeeded: v.size))
        if v.space == registerSpace { h.word(v.offset, bytes: 4) }
    }

    // MARK: arm64 / arm64e encoding masks

    /// Relocatable-field mask for one 32-bit AArch64 instruction word. `adrpRegs` tracks
    /// registers holding an ADRP page so the following ADD/LDR/STR page offset is masked too.
    static func arm64RelocationMask(_ w: UInt32, adrpRegs: inout UInt32) -> UInt32 {
        let rd = w & 31
        let rn = (w >> 5) & 31
        if w & 0x7C00_0000 == 0x1400_0000 { return 0x03FF_FFFF }                 // B, BL imm26
        if w & 0xFF00_0000 == 0x5400_0000 { return 0x00FF_FFE0 }                 // B.cond, BC.cond imm19
        if w & 0x7E00_0000 == 0x3400_0000 { return 0x00FF_FFE0 }                 // CBZ, CBNZ imm19
        if w & 0x7E00_0000 == 0x3600_0000 { return 0x0007_FFE0 }                 // TBZ, TBNZ imm14
        if w & 0x1F00_0000 == 0x1000_0000 {                                       // ADR, ADRP
            if w & 0x8000_0000 != 0 { adrpRegs |= 1 << rd } else { adrpRegs &= ~(1 << rd) }
            return 0x60FF_FFE0
        }
        if w & 0x3B00_0000 == 0x1800_0000 { return 0x00FF_FFE0 }                 // LDR (literal), PRFM literal
        if w & 0x7F80_0000 == 0x1100_0000 {                                       // ADD (immediate), sh = 0
            let tracked = rn != 31 && adrpRegs & (1 << rn) != 0
            if rd != 31 { adrpRegs &= ~(1 << rd) }
            return tracked ? 0x003F_FC00 : 0
        }
        if w & 0x3B00_0000 == 0x3900_0000 {                                       // LDR/STR (unsigned offset)
            let tracked = rn != 31 && adrpRegs & (1 << rn) != 0
            let isLoad = w & 0x0040_0000 != 0
            if isLoad && rd != 31 { adrpRegs &= ~(1 << rd) }
            return tracked ? 0x003F_FC00 : 0
        }
        return 0
    }

    private mutating func maskARM64(length: Int, adrpRegs: inout UInt32, movChain: Bool) -> Bool {
        guard length == 4 else { return false }
        let w = UInt32(scratch[0]) | UInt32(scratch[1]) << 8 | UInt32(scratch[2]) << 16 | UInt32(scratch[3]) << 24
        let m = movChain ? 0x001F_FFE0 : HashContext.arm64RelocationMask(w, adrpRegs: &adrpRegs)
        guard m != 0 else { return false }
        let r = w & ~m
        scratch[0] = UInt8(truncatingIfNeeded: r); scratch[1] = UInt8(truncatingIfNeeded: r >> 8)
        scratch[2] = UInt8(truncatingIfNeeded: r >> 16); scratch[3] = UInt8(truncatingIfNeeded: r >> 24)
        return true
    }

    // MARK: Generic / x86-64: mask encoded fields whose value is a mapped address

    /// Collects every value the p-code says this instruction refers to (branch/call targets,
    /// constants and RAM varnodes that land on mapped addresses) and zeroes the instruction
    /// bytes that encode them, as rel8/rel32 displacements from the next instruction or as
    /// absolute 32/64-bit values.
    private mutating func maskByValues(_ insn: Instruction, length l: Int) -> Bool {
        var values: (UInt64, UInt64, UInt64, UInt64) = (0, 0, 0, 0)
        var n = 0
        // Every value of 0x1000 or more is a candidate: a RIP-relative displacement is masked
        // wherever its target lies; an absolute field only when the value is address-like.
        func add(_ v: UInt64) {
            guard v >= 0x1000 else { return }
            switch n {
            case 0: values.0 = v
            case 1: if values.0 == v { return }; values.1 = v
            case 2: if values.0 == v || values.1 == v { return }; values.2 = v
            case 3: if values.0 == v || values.1 == v || values.2 == v { return }; values.3 = v
            default: return
            }
            n += 1
        }
        if let t = insn.target { add(t) }
        for op in insn.pcode {
            for v in op.inputs where v.space != registerSpace && v.space != uniqueSpace { add(v.offset) }
            if let o = op.output, o.space != registerSpace, o.space != uniqueSpace { add(o.offset) }
        }
        guard n > 0 else { return false }
        let next = insn.address &+ UInt64(l)
        var hit = false
        for idx in 0..<n {
            let v: UInt64
            switch idx { case 0: v = values.0; case 1: v = values.1; case 2: v = values.2; default: v = values.3 }
            if maskValue(v, next: next, length: l, branch: insn.target == v) { hit = true }
        }
        return hit
    }

    private mutating func maskValue(_ v: UInt64, next: UInt64, length l: Int, branch: Bool) -> Bool {
        var hit = false
        let absolute = branch || isAddressLike(v)
        if l >= 5 {
            let rel = Int64(bitPattern: v &- next)
            if rel >= Int64(Int32.min), rel <= Int64(Int32.max) {
                let r = UInt32(truncatingIfNeeded: rel)
                var k = 1
                while k + 4 <= l {
                    if read32(k) == r { zero(k, 4); hit = true }
                    k += 1
                }
            }
            if absolute, v <= UInt64(UInt32.max) {
                var k = 1
                while k + 4 <= l {
                    if read32(k) == UInt32(v) { zero(k, 4); hit = true }
                    k += 1
                }
            }
        }
        if absolute, l >= 9 {
            var k = 1
            while k + 8 <= l {
                if UInt64(read32(k)) | UInt64(read32(k + 4)) << 32 == v { zero(k, 8); hit = true }
                k += 1
            }
        }
        if branch, l >= 2, l <= 3 {
            let rel = Int64(bitPattern: v &- next)
            if rel >= -128, rel <= 127, scratch[l - 1] == UInt8(bitPattern: Int8(rel)) { zero(l - 1, 1); hit = true }
        }
        return hit
    }

    @inline(__always) private func read32(_ k: Int) -> UInt32 {
        UInt32(scratch[k]) | UInt32(scratch[k + 1]) << 8 | UInt32(scratch[k + 2]) << 16 | UInt32(scratch[k + 3]) << 24
    }

    @inline(__always) private mutating func zero(_ k: Int, _ n: Int) {
        for i in k..<(k + n) { scratch[i] = 0 }
    }
}
