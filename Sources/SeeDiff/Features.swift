import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeSleigh
import Foundation

// MARK: - Hashing primitives

@inline(__always) func mix64(_ x: UInt64) -> UInt64 {
    // splitmix64 finaliser: cheap, well distributed, deterministic across runs (unlike Hasher).
    var z = x &+ 0x9E37_79B9_7F4A_7C15
    z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
    z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
    return z ^ (z >> 31)
}

@inline(__always) func combine(_ h: UInt64, _ v: UInt64) -> UInt64 { mix64(h ^ (v &* 0x100_0000_01B3)) }

func fnv1a(_ s: String) -> UInt64 {
    var h: UInt64 = 0xCBF2_9CE4_8422_2325
    for b in s.utf8 { h = (h ^ UInt64(b)) &* 0x100_0000_01B3 }
    return h
}

// MARK: - Operand masking

/// Masks the relocatable parts of instructions so code that moved (different link layout,
/// different data addresses) hashes the same. Handwritten per architecture; no decoding needed.
struct Masker {
    let arch: CPUArchitecture
    /// arm64: registers last written by ADRP (their ADD/LDR/STR page offsets are masked too).
    var adrpRegs: UInt32 = 0

    init(arch: CPUArchitecture) { self.arch = arch }

    mutating func reset() { adrpRegs = 0 }

    /// Hash of one masked instruction plus a small opcode class (a decode-free mnemonic proxy,
    /// replaced by the decoded mnemonic when SLEIGH decodes the instruction).
    /// `refs` are the values this instruction refers to: xref targets plus every p-code operand
    /// that lands in a mapped segment (used for x86 RIP-relative/absolute operands and the
    /// generic fallback). `thumb` selects the Thumb encodings on 32-bit ARM.
    @inline(__always)
    mutating func mask(_ insn: UnsafeRawBufferPointer, address: Address, refs: ArraySlice<Address>, thumb: Bool = false) -> (hash: UInt64, cls: UInt16) {
        switch arch {
        case .arm64, .arm64e:
            guard insn.count == 4 else { return generic(insn, address: address, refs: refs) }
            let w = maskARM64(insn.loadUnaligned(as: UInt32.self).littleEndian)
            return (mix64(UInt64(w) | 0x4_0000_0000), UInt16(truncatingIfNeeded: w >> 22))
        case .x86_64, .x86:
            return maskX86(insn, address: address, refs: refs)
        case .arm:
            if thumb || insn.count == 2 { return maskThumb(insn, address: address, refs: refs) }
            if insn.count == 4 {
                var w = insn.loadUnaligned(as: UInt32.self).littleEndian
                if w & 0x0E00_0000 == 0x0A00_0000 { w &= 0xFF00_0000 }                          // B/BL imm24
                else if w & 0x0E5F_0000 == 0x041F_0000 { w &= ~UInt32(0xFFF) }                  // LDR/STR [PC, #imm12]
                else if w & 0x0FEF_0000 == 0x028F_0000 || w & 0x0FEF_0000 == 0x024F_0000 { w &= ~UInt32(0xFFF) } // ADR (ADD/SUB Rd, PC)
                return (mix64(UInt64(w) | 0x4_0000_0000), UInt16(truncatingIfNeeded: w >> 20) & 0xFFF)
            }
            return generic(insn, address: address, refs: refs)
        default:
            return generic(insn, address: address, refs: refs)
        }
    }

    /// Thumb / Thumb-2: PC-relative fields (branches, CBZ, literal loads, ADR) are masked;
    /// MOVW/MOVT immediates are masked when the instruction refers to a mapped value.
    func maskThumb(_ insn: UnsafeRawBufferPointer, address: Address, refs: ArraySlice<Address>) -> (hash: UInt64, cls: UInt16) {
        guard insn.count >= 2 else { return generic(insn, address: address, refs: refs) }
        var h1 = UInt16(insn[0]) | UInt16(insn[1]) << 8
        if insn.count == 2 {
            let cls = h1 >> 8
            if h1 & 0xF000 == 0xD000, h1 & 0x0E00 != 0x0E00 { h1 &= 0xFF00 }   // B<c> imm8
            else if h1 & 0xF800 == 0xE000 { h1 &= 0xF800 }                    // B imm11
            else if h1 & 0xF500 == 0xB100 { h1 &= 0xFD07 }                    // CBZ / CBNZ
            else if h1 & 0xF800 == 0x4800 { h1 &= 0xFF00 }                    // LDR Rt, [PC, #imm8]
            else if h1 & 0xF800 == 0xA000 { h1 &= 0xFF00 }                    // ADR
            return (mix64(UInt64(h1) | 0x2_0000_0000), 0x800 | cls)
        }
        guard insn.count >= 4 else { return generic(insn, address: address, refs: refs) }
        var h2 = UInt16(insn[2]) | UInt16(insn[3]) << 8
        let cls = 0xC00 | (h1 >> 5) & 0x3FF
        if h1 & 0xF800 == 0xF000, h2 & 0x8000 != 0 {                          // B.W / B<c>.W / BL / BLX
            let conditional = h2 & 0x5000 == 0
            h1 &= conditional ? 0xFBC0 : 0xF800
            h2 &= 0xD000
        } else if h1 & 0xFF7F == 0xF85F || h1 & 0xFE7F == 0xF81F || h1 & 0xFF7F == 0xE95F {
            h2 &= 0xF000                                                      // LDR(B/H/D).W literal
        } else if h1 & 0xFBFF == 0xF20F || h1 & 0xFBFF == 0xF2AF {
            h1 &= 0xFBFF; h2 &= 0x0F00                                        // ADR.W
        } else if h1 & 0xFB70 == 0xF240 || h1 & 0xFB70 == 0xF2C0, !refs.isEmpty {
            h1 &= 0xFBF0; h2 &= 0x0F00                                        // MOVW / MOVT of an address
        }
        return (mix64(UInt64(h1) << 16 | UInt64(h2) | 0x4_0000_0000), cls)
    }

    @inline(__always)
    mutating func maskARM64(_ word: UInt32) -> UInt32 {
        var w = word
        if w & 0x7C00_0000 == 0x1400_0000 { return w & 0xFC00_0000 }              // B / BL imm26
        if w & 0xFF00_0010 == 0x5400_0000 { return w & 0xFF00_001F }              // B.cond imm19
        if w & 0x7E00_0000 == 0x3400_0000 { return w & 0xFF00_001F }              // CBZ / CBNZ imm19
        if w & 0x7E00_0000 == 0x3600_0000 { return w & 0xFFF8_001F }              // TBZ / TBNZ imm14
        if w & 0x3B00_0000 == 0x1800_0000 { return w & 0xFF00_001F }              // LDR (literal) imm19
        if w & 0x1F00_0000 == 0x1000_0000 {                                       // ADR / ADRP
            if w & 0x8000_0000 != 0 { adrpRegs |= 1 << (w & 31) }
            return w & 0x9F00_001F
        }
        let rn = (w >> 5) & 31, rd = w & 31
        if w & 0x7F80_0000 == 0x1100_0000, adrpRegs & (1 << rn) != 0 {            // ADD (imm) of an ADRP page
            w &= ~(UInt32(0xFFF) << 10)
            if rd != rn { adrpRegs &= ~(1 << rd) }
            return w
        }
        if w & 0x3B00_0000 == 0x3900_0000, adrpRegs & (1 << rn) != 0 {            // LDR/STR (unsigned imm) off an ADRP page
            return w & ~(UInt32(0xFFF) << 10)
        }
        return w
    }

    /// x86/x86-64: relative branch displacements by opcode, then any 4/8-byte field that encodes
    /// a known reference target (RIP-relative displacement or absolute address).
    func maskX86(_ insn: UnsafeRawBufferPointer, address: Address, refs: ArraySlice<Address>) -> (hash: UInt64, cls: UInt16) {
        let n = min(insn.count, 16)
        var buf: (UInt64, UInt64) = (0, 0)
        var cls: UInt16 = 0
        withUnsafeMutableBytes(of: &buf) { b in
            for i in 0..<n { b[i] = insn[i] }
            var p = 0
            prefixes: while p < n {
                switch b[p] {
                case 0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65: p += 1
                default: break prefixes
                }
            }
            var rexW = false
            if arch == .x86_64, p < n, b[p] & 0xF0 == 0x40 { rexW = b[p] & 8 != 0; p += 1 }
            guard p < n else { return }
            let op = b[p]
            func zero(_ from: Int, _ to: Int) { if from < to { for i in from..<min(to, n) { b[i] = 0 } } }
            if op == 0x0F, p + 1 < n {
                let op2 = b[p + 1]
                cls = 0x100 | UInt16(op2)
                if op2 & 0xF0 == 0x80 { zero(p + 2, n) }                          // Jcc rel32
            } else {
                cls = UInt16(op)
                switch op {
                case 0xE8, 0xE9: zero(p + 1, n)                                   // CALL/JMP rel32
                case 0xEB, 0x70...0x7F, 0xE0...0xE3: zero(p + 1, n)              // short branches
                default: break
                }
            }
            if rexW { cls |= 0x200 }
            // Reference-encoded fields.
            let end = address &+ UInt64(n)
            for t in refs {
                let rel = Int64(bitPattern: t &- end)
                if rel >= Int64(Int32.min), rel <= Int64(Int32.max) { maskValue(b, n, from: p + 1, UInt64(UInt32(bitPattern: Int32(rel))), width: 4) }
                if t <= UInt64(UInt32.max) { maskValue(b, n, from: p + 1, t, width: 4) }
                maskValue(b, n, from: p + 1, t, width: 8)
            }
        }
        return (mix64(buf.0 ^ mix64(buf.1 ^ UInt64(n))), cls)
    }

    private func maskValue(_ b: UnsafeMutableRawBufferPointer, _ n: Int, from: Int, _ v: UInt64, width: Int) {
        guard from + width <= n, from >= 0 else { return }
        for i in from...(n - width) {
            var x: UInt64 = 0
            for k in 0..<width { x |= UInt64(b[i + k]) << (8 * k) }
            if x == v, v != 0 {
                for k in 0..<width { b[i + k] = 0 }
                return
            }
        }
    }

    /// Fallback for other encodings: mask fields that encode a referenced value (absolute, or
    /// relative to the next instruction), little- or big-endian.
    func generic(_ insn: UnsafeRawBufferPointer, address: Address, refs: ArraySlice<Address>) -> (hash: UInt64, cls: UInt16) {
        let n = min(insn.count, 16)
        var buf: (UInt64, UInt64) = (0, 0)
        withUnsafeMutableBytes(of: &buf) { b in
            for i in 0..<n { b[i] = insn[i] }
            let end = address &+ UInt64(n)
            for t in refs {
                let rel = Int64(bitPattern: t &- end)
                for v in [t, UInt64(bitPattern: rel)] {
                    if v <= UInt64(UInt32.max) || Int64(bitPattern: v) >= Int64(Int32.min) {
                        let w = UInt64(UInt32(truncatingIfNeeded: v))
                        maskValue(b, n, from: 0, w, width: 4)
                        maskValue(b, n, from: 0, UInt64(UInt32(w).byteSwapped), width: 4)
                    }
                    maskValue(b, n, from: 0, v, width: 8)
                }
            }
        }
        return (mix64(buf.0 ^ mix64(buf.1 ^ UInt64(n) ^ 0x6E6E)), UInt16(insn.first ?? 0) | 0x400)
    }
}

// MARK: - SLEIGH decoding

/// Per-worker SLEIGH view of instructions: the decoded mnemonic, architecture-neutral p-code
/// opcode classes and the values the operands refer to.
struct InstructionDecoder {
    let engine: SleighEngine
    let image: LoadedImage
    let registerSpace: Int32
    let uniqueSpace: Int32
    /// Thumb context map (32-bit ARM only).
    let thumbContext: Bool

    init(engine: SleighEngine, image: LoadedImage) {
        self.engine = engine
        self.image = image
        registerSpace = engine.spaces.first { $0.name == "register" }?.index ?? -1
        uniqueSpace = engine.spaces.first { $0.name == "unique" }?.index ?? -1
        thumbContext = image.architecture == .arm
    }

    /// Mnemonic class: a 16-bit hash of the lower-cased mnemonic (never 0xFFF).
    static func mnemonicClass(_ m: String) -> UInt16 {
        let c = UInt16(truncatingIfNeeded: fnv1a(m.lowercased()) >> 40)
        return c == 0xFFF ? 0xFFE : c
    }

    func isThumb(_ a: Address) -> Bool {
        thumbContext && image.processorContext.value("TMode", at: a) == 1
    }

    /// Decode the instruction at `a`. Appends its p-code classes (flag updates and copies left
    /// out: they differ between instruction sets for the same computation), the mapped values it
    /// refers to, and its distinctive non-address constants. Returns the mnemonic class.
    func decode(_ a: Address, pcode: inout [UInt16], refs: inout [Address], consts: inout [UInt64]) -> UInt16? {
        guard let insn = engine.decode(at: a, text: true, pcode: true) else { return nil }
        if let t = insn.target { refs.append(t) }
        for op in insn.pcode {
            for v in op.inputs {
                if engine.isConstSpace(v.space) {
                    let c = v.offset
                    if c >= 0x1000, image.isMapped(c) { refs.append(c) }
                    else {
                        let neg = c > (UInt64(1) << 63) ? ~c &+ 1 : c
                        if neg >= 0x100, neg != 0xFFFF_FFFF, op.opcode != .load, op.opcode != .store { consts.append(c) }
                    }
                } else if v.space != registerSpace, v.space != uniqueSpace {
                    refs.append(v.offset)
                }
            }
            if let o = op.output, o.space != registerSpace, o.space != uniqueSpace, !engine.isConstSpace(o.space) { refs.append(o.offset) }
            if op.opcode == .copy { continue }
            if let o = op.output, o.space == registerSpace, o.size == 1 { continue }
            pcode.append(UInt16(truncatingIfNeeded: op.opcode.rawValue))
        }
        return Self.mnemonicClass(insn.mnemonic)
    }
}

// MARK: - Per-function features

struct HistEntry: Sendable, Hashable {
    var cls: UInt16
    var count: UInt32
}

struct FunctionFeatures: Sendable {
    var address: Address
    var name: String
    /// Non-automatic name usable for matching ("import:<name>" for stubs).
    var matchName: String?
    var kind: FunctionInfo.Kind
    var maskedHash: UInt64
    var structHash: UInt64
    var instructionCount: Int
    var blockCount: Int
    var edgeCount: Int
    var histogram: [HistEntry]
    var minhash: [UInt32]
    /// Sorted hashes of referenced strings and imported callees.
    var refSet: [UInt64]
    var stringSetHash: UInt64
    /// Architecture-neutral p-code opcode histogram and MinHash of p-code trigrams (empty when
    /// SLEIGH could not decode the function). Used for cross-architecture scores.
    var pcodeHistogram: [HistEntry] = []
    var pcodeMinhash: [UInt32] = []
    /// Sorted, unique distinctive constants (not addresses): masks, magic numbers, sizes.
    var constSet: [UInt64] = []
    var callees: [Int32] = []
    var callers: [Int32] = []

    var ref: FunctionRef { FunctionRef(address: address, name: name, instructions: instructionCount, blocks: blockCount) }

    func isIdentical(to o: FunctionFeatures) -> Bool {
        maskedHash == o.maskedHash && instructionCount == o.instructionCount && blockCount == o.blockCount
    }
}

struct ProgramFeatures: Sendable {
    var arch: CPUArchitecture
    var functions: [FunctionFeatures]
    var index: [Address: Int]
}

enum FeatureExtractor {
    static let minhashSlots = 16
    static let seeds: [UInt64] = (0..<minhashSlots).map { mix64(UInt64($0) &* 0x5851_F42D_4C95_7F2D &+ 0x1405_7B7E_F767_814F) }

    static func extract(_ p: Program) -> ProgramFeatures {
        let fns = p.functions()
        let n = fns.count
        var stringTable: [Address: UInt64] = [:]
        let strs = p.strings()
        stringTable.reserveCapacity(strs.count)
        for s in strs { stringTable[s.address] = fnv1a(s.value) | (1 << 63) }
        let stringHashes = stringTable
        var index: [Address: Int] = [:]
        index.reserveCapacity(n)
        for (i, f) in fns.enumerated() { index[f.address] = i }
        let importNames: [Address: String] = Dictionary(fns.compactMap { f in f.kind == .importStub ? f.importName.map { (f.address, $0) } : nil },
                                                        uniquingKeysWith: { a, _ in a })

        let out = UnsafeMutableBufferPointer<FunctionFeatures?>.allocate(capacity: n)
        out.initialize(repeating: nil)
        defer { out.deinitialize(); out.deallocate() }
        nonisolated(unsafe) let sink = out
        let chunk = 64
        let chunks = (n + chunk - 1) / chunk
        let arch = p.image.architecture
        let image = p.image
        DispatchQueue.concurrentPerform(iterations: chunks) { c in
            var masker = Masker(arch: arch)
            let range = (c * chunk)..<min(n, (c + 1) * chunk)
            let decoded: Void? = try? p.engines.withEngine { engine in
                let decoder = InstructionDecoder(engine: engine, image: image)
                for i in range {
                    sink[i] = features(of: fns[i], program: p, masker: &masker, decoder: decoder, strings: stringHashes, imports: importNames)
                }
            }
            if decoded == nil {
                for i in range {
                    sink[i] = features(of: fns[i], program: p, masker: &masker, decoder: nil, strings: stringHashes, imports: importNames)
                }
            }
        }
        var functions = out.map { $0! }
        // Call graph (indices).
        var callers = [[Int32]](repeating: [], count: n)
        for i in 0..<n {
            var cs: [Int32] = []
            for c in fns[i].callees { if let j = index[c], j != i { cs.append(Int32(j)) } }
            functions[i].callees = cs
            for j in cs { callers[Int(j)].append(Int32(i)) }
        }
        for i in 0..<n { functions[i].callers = callers[i] }
        return ProgramFeatures(arch: arch, functions: functions, index: index)
    }

    static func features(of f: FunctionInfo, program p: Program, masker: inout Masker, decoder: InstructionDecoder?,
                         strings: [Address: UInt64], imports: [Address: String]) -> FunctionFeatures {
        let image = p.image
        masker.reset()
        let sym = p.symbol(at: f.address)
        var matchName: String?
        if f.kind == .importStub, let n = f.importName { matchName = "import:" + n }
        else if let s = sym, s.source != .auto, !s.name.hasPrefix("sub_") { matchName = s.name }
        let display = sym?.displayName ?? "sub_\(String(f.address, radix: 16))"

        // References per instruction (sorted by source address) for operand masking and strings.
        let xrefs = p.xrefs(fromFunction: f).sorted { $0.from < $1.from }
        var refSet: [UInt64] = []
        for r in xrefs { if let h = strings[r.to] { refSet.append(h) } }
        let stringHashes = Array(Set(refSet)).sorted()
        var stringSetHash: UInt64 = 0
        if !stringHashes.isEmpty { stringSetHash = stringHashes.reduce(0x5757) { combine($0, $1) } }
        for c in f.callees { if let n = imports[c] { refSet.append(fnv1a(n) & ~(1 << 63)) } }
        refSet = Array(Set(refSet)).sorted()
        let refTargets = xrefs.map(\.to)

        let blocks = f.blocks.sorted { $0.start < $1.start }
        let starts = Set(blocks.map(\.start))
        var h: UInt64 = 0xD1FF
        var classes: [UInt16] = []
        classes.reserveCapacity(f.instructionCount)
        var edges = 0
        var xi = 0
        var pcode: [UInt16] = []
        var consts: [UInt64] = []
        var refs: [Address] = []
        for b in blocks {
            h = combine(h, 0xB10C &+ UInt64(b.lengths.count))
            edges += b.successors.reduce(0) { $0 + (starts.contains($1) ? 1 : 0) }
            guard let bytes = image.bytes(at: b.start, count: Int(b.size)) else {
                for l in b.lengths { h = combine(h, UInt64(l)); classes.append(0xFFF) }
                continue
            }
            var off = 0
            var a = b.start
            for l in b.lengths {
                let len = Int(l)
                while xi < xrefs.count, xrefs[xi].from < a { xi += 1 }
                var xe = xi
                while xe < xrefs.count, xrefs[xe].from == a { xe += 1 }
                refs.removeAll(keepingCapacity: true)
                refs.append(contentsOf: refTargets[xi..<xe])
                let mnemonic = decoder?.decode(a, pcode: &pcode, refs: &refs, consts: &consts)
                let insn = UnsafeRawBufferPointer(rebasing: bytes[off..<min(bytes.count, off + len)])
                let (ih, cls) = masker.mask(insn, address: a, refs: refs[...], thumb: decoder?.isThumb(a) ?? false)
                h = combine(h, ih)
                classes.append(mnemonic ?? cls)
                off += len
                a += UInt64(len)
            }
        }

        // Mnemonic histogram and MinHash of mnemonic trigrams; the same over p-code opcodes.
        let hist = histogram(classes)
        let mh = minhash(classes)
        let pcodeHist = pcode.isEmpty ? [] : histogram(pcode)
        let pcodeMH = pcode.isEmpty ? [] : minhash(pcode)
        let constSet = Array(Set(consts)).sorted()

        var sh: UInt64 = combine(combine(combine(0x57A7, UInt64(blocks.count)), UInt64(edges)), UInt64(classes.count))
        for e in hist { sh = combine(sh, UInt64(e.cls) << 32 | UInt64(e.count)) }
        sh = combine(sh, UInt64(f.callees.count))

        return FunctionFeatures(address: f.address, name: display, matchName: matchName, kind: f.kind,
                                maskedHash: h, structHash: sh, instructionCount: classes.count, blockCount: blocks.count,
                                edgeCount: edges, histogram: hist, minhash: mh, refSet: refSet, stringSetHash: stringSetHash,
                                pcodeHistogram: pcodeHist, pcodeMinhash: pcodeMH, constSet: constSet)
    }

    /// Sorted run-length histogram of classes.
    static func histogram(_ classes: [UInt16]) -> [HistEntry] {
        var hist: [HistEntry] = []
        for c in classes.sorted() {
            if let last = hist.last, last.cls == c { hist[hist.count - 1].count += 1 } else { hist.append(HistEntry(cls: c, count: 1)) }
        }
        return hist
    }

    /// MinHash over class trigrams (unigrams for sequences shorter than 3).
    static func minhash(_ classes: [UInt16]) -> [UInt32] {
        var mh = [UInt32](repeating: .max, count: minhashSlots)
        func addShingle(_ s: UInt64) {
            for k in 0..<minhashSlots {
                let v = UInt32(truncatingIfNeeded: mix64(s ^ seeds[k]) >> 16)
                if v < mh[k] { mh[k] = v }
            }
        }
        if classes.count >= 3 {
            for i in 0..<(classes.count - 2) {
                addShingle(UInt64(classes[i]) << 32 | UInt64(classes[i + 1]) << 16 | UInt64(classes[i + 2]))
            }
        } else {
            for c in classes { addShingle(UInt64(c) | 0xF000_0000_0000) }
        }
        return mh
    }
}

// MARK: - Similarity

enum Similarity {
    @inline(__always) static func ratio(_ a: Int, _ b: Int) -> Double {
        let hi = max(a, b)
        return hi == 0 ? 1 : Double(min(a, b)) / Double(hi)
    }

    static func histogram(_ x: [HistEntry], _ y: [HistEntry]) -> Double {
        var i = 0, j = 0
        var mn: UInt64 = 0, mx: UInt64 = 0
        while i < x.count || j < y.count {
            if j >= y.count || (i < x.count && x[i].cls < y[j].cls) { mx += UInt64(x[i].count); i += 1 }
            else if i >= x.count || y[j].cls < x[i].cls { mx += UInt64(y[j].count); j += 1 }
            else {
                mn += UInt64(min(x[i].count, y[j].count)); mx += UInt64(max(x[i].count, y[j].count))
                i += 1; j += 1
            }
        }
        return mx == 0 ? 1 : Double(mn) / Double(mx)
    }

    static func jaccard(_ x: [UInt64], _ y: [UInt64]) -> Double? {
        if x.isEmpty && y.isEmpty { return nil }
        var i = 0, j = 0, inter = 0
        while i < x.count, j < y.count {
            if x[i] == y[j] { inter += 1; i += 1; j += 1 } else if x[i] < y[j] { i += 1 } else { j += 1 }
        }
        return Double(inter) / Double(x.count + y.count - inter)
    }

    static func minhash(_ x: [UInt32], _ y: [UInt32]) -> Double {
        var eq = 0
        for k in 0..<min(x.count, y.count) where x[k] == y[k] { eq += 1 }
        return Double(eq) / Double(max(1, min(x.count, y.count)))
    }

    /// Feature similarity in 0…1 (1 for identical code).
    static func score(_ a: FunctionFeatures, _ b: FunctionFeatures, crossArch: Bool = false) -> Double {
        if crossArch {
            // Mnemonics are not comparable across instruction sets; p-code opcodes, CFG shape,
            // references and constants are. Instruction counts differ by ISA, so they weigh little.
            let shape = (0.5 * ratio(a.instructionCount, b.instructionCount) + ratio(a.blockCount, b.blockCount)
                         + ratio(a.edgeCount, b.edgeCount) + ratio(a.callees.count, b.callees.count)) / 3.5
            var s = 0.3 * shape, w = 0.3
            if !a.pcodeHistogram.isEmpty, !b.pcodeHistogram.isEmpty {
                s += 0.25 * histogram(a.pcodeHistogram, b.pcodeHistogram) + 0.1 * minhash(a.pcodeMinhash, b.pcodeMinhash)
                w += 0.35
            }
            if let j = jaccard(a.refSet, b.refSet) { s += 0.25 * j; w += 0.25 }
            if let j = jaccard(a.constSet, b.constSet) { s += 0.15 * j; w += 0.15 }
            // Without references or constants the score rests on shape alone: cap it.
            return min(w >= 0.8 ? 1 : 0.9, s / w)
        }
        if a.isIdentical(to: b) { return 1 }
        let hist = histogram(a.histogram, b.histogram)
        let mh = minhash(a.minhash, b.minhash)
        let shape = (ratio(a.instructionCount, b.instructionCount) + ratio(a.blockCount, b.blockCount) + ratio(a.edgeCount, b.edgeCount)) / 3
        var s = 0.35 * hist + 0.30 * mh + 0.20 * shape
        if let j = jaccard(a.refSet, b.refSet) { s += 0.15 * j } else { s /= 0.85 }
        return min(1, s)
    }
}
