public import SeeCore
import SeeLoaders
import SeeSleigh
import Foundation
import Synchronization

/// An assembler that needs no external toolchain: it searches for an encoding using SLEIGH's
/// own tables, in the spirit of Ghidra's assembler, with the SLEIGH decoder as the judge.
///
/// For one statement (`mnemonic operands`):
/// 1. **Candidates.** Every (pattern, constructor) pair of the root `instruction` table whose
///    literal mnemonic pieces fit the statement's mnemonic. A pattern's fixed bits are the
///    constructor's opcode; its other bits are operand fields.
/// 2. **Seed.** The pattern value is decoded. If the text does not have the statement's shape
///    (mnemonic, operand punctuation, kinds of operands), the free bits that change the shape
///    are enumerated (up to 2^14 combinations) until one does.
/// 3. **Fields.** Each remaining free bit is flipped once to see which operand atom it changes,
///    so bits group into fields. Small fields (≤ 12 bits) are enumerated; wide numeric
///    fields are solved as a linear sum of per-bit contributions (immediates, scaled and
///    PC-relative displacements, split fields such as RISC-V's), then checked.
/// 4. **Check.** The final bytes must decode to the same mnemonic and operands.
///
/// Works best on fixed-width RISC encodings (MIPS, PowerPC, RISC-V, SPARC, AVR, MSP430, …).
/// Operands are compared after normalisation: numbers by value (any base, sign-extended to the
/// address size), registers case-insensitively with ABI aliases (`$4` = `a0`, `x10` = `a0`,
/// `%o6` = `sp`, …). Mnemonics must be the ones the listing prints (SLEIGH's names).
final class SleighAssembler {
    let target: AssemblyTarget
    let base: Address
    private let box: ByteBuffer
    private let engine: SleighEngine
    private let patterns: [SleighPattern]
    func debugPatterns() -> [SleighPattern] { patterns }
    private let addressMask: UInt64
    /// Decoder calls made (statistics / tests).
    private(set) var decodes = 0

    final class ByteBuffer {
        let buffer: UnsafeMutableRawBufferPointer
        init(count: Int) {
            buffer = .allocate(byteCount: max(16, count), alignment: 16)
            buffer.initializeMemory(as: UInt8.self, repeating: 0)
        }
        deinit { buffer.deallocate() }
    }

    nonisolated(unsafe) static var trace = ProcessInfo.processInfo.environment["SEE_ASM_TRACE"] != nil
    private static let patternCache = Mutex<[String: [SleighPattern]]>([:])

    /// - Parameters:
    ///   - base: address of the first byte the statements will occupy.
    ///   - capacity: bytes reserved after `base` (all statements plus slack).
    init(target: AssemblyTarget, base: Address, capacity: Int) throws(SeeError) {
        self.target = target
        self.base = base
        let size = capacity + 64
        box = ByteBuffer(count: size)
        let region = MemoryRegion(vmaddr: base, vmsize: UInt64(size), data: UnsafeRawPointer(box.buffer.baseAddress!),
                                  dataSize: UInt64(size), writable: true)
        engine = try SleighEngine(languageID: target.languageID, regions: [region], owner: box)
        try engine.setContext(target.contextRegions(base..<(base + UInt64(size))))
        if let cached = Self.patternCache.withLock({ $0[target.languageID] }) {
            patterns = cached
        } else {
            let p = engine.rootPatterns()
            Self.patternCache.withLock { $0[target.languageID] = p }
            patterns = p
        }
        let bits = max(8, min(64, target.bits))
        addressMask = bits >= 64 ? .max : (1 << UInt64(bits)) - 1
    }

    // MARK: Normalised text

    enum Atom: Hashable {
        case num(UInt64)
        case reg(String)
    }

    struct Shape: Equatable {
        var mnemonic: String
        /// Punctuation with `N` / `R` placeholders for atoms.
        var skeleton: [String]
        var atoms: [Atom]
        var length: Int = 0

        func sameForm(_ o: Shape) -> Bool { mnemonic == o.mnemonic && skeleton == o.skeleton }
    }

    /// Canonical register spelling: lower case, no `$`/`%` prefix, ABI aliases resolved.
    func canonicalRegister(_ raw: String) -> String {
        var s = raw.lowercased()
        while s.hasPrefix("$") || s.hasPrefix("%") { s.removeFirst() }
        switch target.processor {
        case "MIPS":
            if let n = Int(s), n >= 0, n < 32 { return Self.mipsNames[n] }
            if s.hasPrefix("r"), let n = Int(s.dropFirst()), n >= 0, n < 32 { return Self.mipsNames[n] }
            if s == "fp" { return "s8" }
        case "RISCV":
            if s.hasPrefix("x"), let n = Int(s.dropFirst()), n >= 0, n < 32 { return Self.riscvNames[n] }
            if s.hasPrefix("f"), let n = Int(s.dropFirst()), n >= 0, n < 32 { return Self.riscvFloatNames[n] }
            if s == "fp" { return "s0" }
        case "sparc":
            if s.hasPrefix("r"), let n = Int(s.dropFirst()), n >= 0, n < 32 { s = Self.sparcNames[n] }
            if s == "o6" { return "sp" }
            if s == "i6" { return "fp" }
        case "PowerPC":
            if s == "sp" { return "r1" }
            if s == "rtoc" { return "r2" }
        case "TI_MSP430", "TI_MSP430X":
            if s == "r0" { return "pc" }
            if s == "r1" { return "sp" }
            if s == "r2" { return "sr" }
        default: break
        }
        return s
    }

    static let mipsNames = ["zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
                            "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "s8", "ra"]
    static let riscvNames = ["zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
                             "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6"]
    static let riscvFloatNames = ["ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2", "fa3", "fa4", "fa5",
                                  "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9", "fs10", "fs11", "ft8", "ft9", "ft10", "ft11"]
    static let sparcNames = ["g0", "g1", "g2", "g3", "g4", "g5", "g6", "g7", "o0", "o1", "o2", "o3", "o4", "o5", "o6", "o7",
                             "l0", "l1", "l2", "l3", "l4", "l5", "l6", "l7", "i0", "i1", "i2", "i3", "i4", "i5", "i6", "i7"]

    /// True when `name` (in any spelling) is a register of the language.
    func isRegister(_ name: String) -> Bool {
        if engine.registerVarnode(named: name) != nil { return true }
        var bare = name
        while bare.hasPrefix("$") || bare.hasPrefix("%") { bare.removeFirst() }
        let c = canonicalRegister(name)
        for n in [bare, bare.lowercased(), bare.uppercased(), c, c.uppercased()] where engine.registerVarnode(named: n) != nil { return true }
        return false
    }

    /// Normalise SLEIGH output (or already-evaluated user tokens) into a shape.
    func shape(mnemonic: String, tokens: [AsmExpr.Token]) -> Shape {
        var skeleton: [String] = []
        var atoms: [Atom] = []
        var i = 0
        while i < tokens.count {
            let t = tokens[i]
            switch t {
            case .number(let n):
                atoms.append(.num(n & addressMask)); skeleton.append("N")
            case .ident(let s):
                atoms.append(.reg(canonicalRegister(s))); skeleton.append("R")
            case .punct(let p):
                let prev = skeleton.last
                let afterValue = prev == "N" || prev == "R" || prev == ")" || prev == "]"
                if p == "-" || p == "+", i + 1 < tokens.count, case .number(let n) = tokens[i + 1], !afterValue {
                    atoms.append(.num((p == "-" ? 0 &- n : n) & addressMask)); skeleton.append("N")
                    i += 1
                } else if p == "-", afterValue, i + 1 < tokens.count, case .number(let n) = tokens[i + 1] {
                    // "reg-8" and "reg+-0x8" are the same operand: "+" and a negative number.
                    skeleton.append("+")
                    atoms.append(.num((0 &- n) & addressMask)); skeleton.append("N")
                    i += 1
                } else if p != "$" {
                    skeleton.append(p)
                }
            }
            i += 1
        }
        return Shape(mnemonic: mnemonic.lowercased().trimmingCharacters(in: .whitespaces), skeleton: skeleton, atoms: atoms)
    }

    /// Mnemonics SLEIGH spells differently from the usual assembler (`ld` is `lduw` in
    /// Ghidra's SPARC). Applied only when the spelling as written matches no constructor.
    static let mnemonicAliases: [String: [String: String]] = [
        "sparc": ["ld": "lduw", "st": "stw", "lduh": "lduh", "ldsh": "ldsh", "clr": "or", "nop": "nop"],
    ]

    /// Other spellings of the same instruction: RISC-V branch-against-zero pseudo-ops (`bnez a0,
    /// L` is `bne a0,zero,L`), `j L` (`jal zero,L`), and the forms the listing prints for an
    /// operation on the zero register (MIPS `addiu v0, zero, 1` is `li v0, 0x1`; `or v0, a0, zero`
    /// is `move v0, a0`; PowerPC `addi r3, 0, 1` is `li r3, 0x1`).
    func pseudoForms(_ s: Shape) -> [Shape] {
        let zero: Atom = .reg("zero")
        var out: [Shape] = []
        func form(_ m: String, _ skeleton: [String], _ atoms: [Atom]) { out.append(Shape(mnemonic: m, skeleton: skeleton, atoms: atoms)) }
        switch target.processor {
        case "RISCV":
            let pairs = ["beqz": "beq", "bnez": "bne", "bgez": "bge", "bltz": "blt"]
            if let real = pairs[s.mnemonic], s.skeleton == ["R", ",", "N"] {
                form(real, ["R", ",", "R", ",", "N"], [s.atoms[0], zero, s.atoms[1]])
            }
            let swapped = ["blez": "bge", "bgtz": "blt"]
            if let real = swapped[s.mnemonic], s.skeleton == ["R", ",", "N"] {
                form(real, ["R", ",", "R", ",", "N"], [zero, s.atoms[0], s.atoms[1]])
            }
            if s.mnemonic == "j", s.skeleton == ["N"] { form("jal", ["R", ",", "N"], [zero, s.atoms[0]]) }
            if s.mnemonic == "jal", s.skeleton == ["N"] { form("jal", ["R", ",", "N"], [.reg("ra"), s.atoms[0]]) }
            if s.mnemonic == "mv", s.skeleton == ["R", ",", "R"] { form("addi", ["R", ",", "R", ",", "N"], [s.atoms[0], s.atoms[1], .num(0)]) }
            if s.mnemonic == "addi", s.skeleton == ["R", ",", "R", ",", "N"], s.atoms[1] == zero { form("li", ["R", ",", "N"], [s.atoms[0], s.atoms[2]]) }
            if s.mnemonic == "addi", s.skeleton == ["R", ",", "R", ",", "N"], s.atoms[2] == .num(0) { form("mv", ["R", ",", "R"], [s.atoms[0], s.atoms[1]]) }
        case "MIPS":
            if ["addiu", "ori", "addi", "daddiu"].contains(s.mnemonic), s.skeleton == ["R", ",", "R", ",", "N"], s.atoms[1] == zero {
                form("li", ["R", ",", "N"], [s.atoms[0], s.atoms[2]])
            }
            if ["or", "addu", "daddu"].contains(s.mnemonic), s.skeleton == ["R", ",", "R", ",", "R"], s.atoms[2] == zero {
                form("move", ["R", ",", "R"], [s.atoms[0], s.atoms[1]])
            }
            if s.mnemonic == "beq", s.skeleton == ["R", ",", "R", ",", "N"], s.atoms[0] == zero, s.atoms[1] == zero { form("b", ["N"], [s.atoms[2]]) }
            if s.mnemonic == "beqz", s.skeleton == ["R", ",", "N"] { form("beq", ["R", ",", "R", ",", "N"], [s.atoms[0], zero, s.atoms[1]]) }
            if s.mnemonic == "bnez", s.skeleton == ["R", ",", "N"] { form("bne", ["R", ",", "R", ",", "N"], [s.atoms[0], zero, s.atoms[1]]) }
        case "PowerPC":
            if s.mnemonic == "addi", s.skeleton == ["R", ",", "N", ",", "N"], s.atoms[1] == .num(0) { form("li", ["R", ",", "N"], [s.atoms[0], s.atoms[2]]) }
            if s.mnemonic == "addis", s.skeleton == ["R", ",", "N", ",", "N"], s.atoms[1] == .num(0) { form("lis", ["R", ",", "N"], [s.atoms[0], s.atoms[2]]) }
        default: break
        }
        return out
    }

    /// Operand spellings rewritten towards what SLEIGH prints: SPARC `[%o1]` is `[%o1+%g0]`.
    func normaliseOperands(_ operands: String) -> String {
        guard target.processor == "sparc" else { return operands }
        var out = ""
        var i = operands.startIndex
        while i < operands.endIndex {
            if operands[i] == "[", let close = operands[i...].firstIndex(of: "]") {
                let inner = operands[operands.index(after: i)..<close].trimmingCharacters(in: .whitespaces)
                if !inner.contains("+"), !inner.contains("-"), isRegister(inner) {
                    out += "[" + inner + "+%g0]"
                    i = operands.index(after: close)
                    continue
                }
            }
            out.append(operands[i])
            i = operands.index(after: i)
        }
        return out
    }

    /// The user's statement as a shape: constant expressions folded to numbers, symbols resolved.
    func userShape(mnemonic: String, operands: String, symbol: (String) -> UInt64?) -> Shape {
        let toks = AsmExpr.tokens(normaliseOperands(operands))
        var out: [AsmExpr.Token] = []
        var i = 0
        func sym(_ s: String) -> UInt64? { isRegister(s) ? nil : symbol(s) }
        while i < toks.count {
            let t = toks[i]
            var canStart: Bool
            switch t {
            case .number: canStart = true
            case .ident(let s): canStart = sym(s) != nil
            case .punct(let p):
                let prevIsValue: Bool = {
                    guard let last = out.last else { return false }
                    switch last {
                    case .number, .ident: return true
                    case .punct(let q): return q == ")" || q == "]"
                    }
                }()
                canStart = (p == "-" || p == "~" || p == "+" || p == "(") && !prevIsValue
            }
            if canStart, let r = AsmExpr.parse(toks, from: i, symbol: sym), r.end > i {
                // A lone "(" that only wraps a number keeps its parentheses as punctuation when
                // the decoder prints such operands with them (e.g. "(0x10)"); a folded run with
                // parentheses is otherwise taken as an expression.
                out.append(.number(r.value))
                i = r.end
                continue
            }
            out.append(t)
            i += 1
        }
        return shape(mnemonic: mnemonic, tokens: out)
    }

    // MARK: Decoding

    /// Decode `bytes` at `address` (offset `address - base` in the buffer).
    func decode(_ bytes: [UInt8], at address: Address) -> Shape? {
        let off = Int(address - base)
        guard off >= 0, off + bytes.count <= box.buffer.count else { return nil }
        place(bytes, at: off)
        decodes += 1
        guard let d = engine.decodeText(at: address) else { return nil }
        var s = shape(mnemonic: d.mnemonic, tokens: AsmExpr.tokens(d.operands))
        s.length = d.length
        return s
    }

    /// Write `bytes` at buffer offset `off` and clear the 16 bytes after them, so a longer
    /// decode never sees bytes left by an earlier probe.
    private func place(_ bytes: [UInt8], at off: Int) {
        for (k, b) in bytes.enumerated() { box.buffer[off + k] = b }
        let end = min(box.buffer.count, off + bytes.count + 16)
        if off + bytes.count < end { for k in (off + bytes.count)..<end { box.buffer[k] = 0 } }
    }

    /// Keep `bytes` at `address` (an encoded statement that later statements follow).
    func commit(_ bytes: [UInt8], at address: Address) {
        let off = Int(address - base)
        guard off >= 0, off + bytes.count <= box.buffer.count else { return }
        for (k, b) in bytes.enumerated() { box.buffer[off + k] = b }
    }

    func text(_ bytes: [UInt8], at address: Address) -> String? {
        let off = Int(address - base)
        guard off >= 0, off + bytes.count <= box.buffer.count else { return nil }
        place(bytes, at: off)
        guard let d = engine.decodeText(at: address) else { return nil }
        return d.operands.isEmpty ? d.mnemonic : d.mnemonic + " " + d.operands
    }

    // MARK: Search

    /// Mnemonic template check: literal pieces in order, `\u{1}` matches anything.
    static func mnemonicFits(_ template: String, _ mnemonic: String) -> Bool {
        if template.isEmpty { return true }
        let t = template.lowercased().trimmingCharacters(in: .whitespaces)
        let pieces = t.split(separator: "\u{1}", omittingEmptySubsequences: false).map(String.init)
        let m = mnemonic.lowercased()
        if pieces.count == 1 { return m == pieces[0] }
        guard m.hasPrefix(pieces[0]) else { return false }
        var rest = Substring(m.dropFirst(pieces[0].count))
        for (k, p) in pieces.enumerated().dropFirst() {
            if p.isEmpty { continue }
            if k == pieces.count - 1 { return rest.hasSuffix(p) }
            guard let r = rest.range(of: p) else { return false }
            rest = rest[r.upperBound...]
        }
        return true
    }

    /// Literal character count of a template (more literal = more specific).
    static func literalCount(_ template: String) -> Int { template.filter { $0 != "\u{1}" }.count }

    struct Failure: Error { var message: String }

    /// Encode one statement at `address`.
    func encode(mnemonic: String, operands: String, at address: Address, symbol: (String) -> UInt64?) throws(SeeError) -> [UInt8] {
        var want = userShape(mnemonic: mnemonic, operands: operands, symbol: symbol)
        // MSP430 listings spell word operations with `.W` (`MOV.W`); accept the bare form.
        if target.processor.hasPrefix("TI_MSP430"), !want.mnemonic.contains("."),
           !patterns.contains(where: { Self.mnemonicFits($0.mnemonic, want.mnemonic) && Self.literalCount($0.mnemonic) >= want.mnemonic.count }),
           patterns.contains(where: { Self.mnemonicFits($0.mnemonic, want.mnemonic + ".w") }) {
            want.mnemonic += ".w"
        }
        // The spelling as written, then SLEIGH's spelling of the same instruction, if different.
        var forms = [want]
        if let alias = Self.mnemonicAliases[target.processor]?[want.mnemonic], alias != want.mnemonic {
            var a = want
            a.mnemonic = alias
            forms.append(a)
        }
        forms += pseudoForms(want)
        // Constructors whose context constraints hold here first (not microMIPS forms in
        // MIPS32 code); then exact literal mnemonics, fewer wildcards, shorter encodings.
        let ctx = engine.contextBytes(at: address)
        func contextFits(_ p: SleighPattern) -> Bool {
            for k in p.contextMask.indices where p.contextMask[k] != 0 {
                let have: UInt8 = k < ctx.count ? ctx[k] : 0
                if have & p.contextMask[k] != p.contextValue[k] { return false }
            }
            return true
        }
        var closest: String?
        var budget = 400_000
        var anyCandidate = false
        for form in forms {
            var candidates = patterns.filter { $0.length > 0 && $0.length <= 16 && Self.mnemonicFits($0.mnemonic, form.mnemonic) }
            candidates.sort {
                let ca = contextFits($0), cb = contextFits($1)
                if ca != cb { return ca }
                let a = Self.literalCount($0.mnemonic), b = Self.literalCount($1.mnemonic)
                if a != b { return a > b }
                return $0.length < $1.length
            }
            anyCandidate = anyCandidate || !candidates.isEmpty
            // After the first encoding, a few more candidates of the same rank are tried and the
            // most general constructor wins (PowerPC `b` rather than `bc 20,0`, which prints the
            // same but reaches less far).
            var best: (bytes: [UInt8], fixed: Int)?
            var rank: (Bool, Int)?
            var extra = 0
            for c in candidates {
                if budget <= 0 { break }
                let r = (contextFits(c), Self.literalCount(c.mnemonic))
                if let rank, rank != r || extra >= 6 { break }
                let before = decodes
                if let bytes = solve(c, want: form, at: address, closest: &closest) {
                    let fixed = c.mask.reduce(0) { $0 + $1.nonzeroBitCount }
                    if best == nil || fixed < best!.fixed || (fixed == best!.fixed && bytes.count < best!.bytes.count) { best = (bytes, fixed) }
                    rank = rank ?? r
                }
                if rank != nil { extra += 1 }
                budget -= decodes - before
            }
            if let best { return best.bytes }
        }
        guard anyCandidate else {
            throw .invalidArgument(field: "assembly", message: "`\(mnemonic)` is not a \(target.processor) mnemonic SLEIGH knows (use the names the listing prints)")
        }
        var msg = "no \(target.processor) encoding of `\(mnemonic) \(operands)` found by the SLEIGH assembler"
        if let closest { msg += " (closest: `\(closest)`)" }
        throw .invalidArgument(field: "assembly", message: msg)
    }

    private func bit(_ bytes: inout [UInt8], _ b: Int) { bytes[b >> 3] ^= UInt8(1 << (b & 7)) }

    /// Bits next to `b` in instruction-word order (bit `b` is bit `b & 7` of byte `b >> 3`).
    private func neighbours(_ b: Int) -> [Int] {
        var out: [Int] = []
        let byte = b >> 3, k = b & 7
        if k > 0 { out.append(b - 1) }
        if k < 7 { out.append(b + 1) }
        if target.bigEndian {
            if k == 0 { out.append((byte + 1) * 8 + 7) }
            if k == 7, byte > 0 { out.append((byte - 1) * 8) }
        } else {
            if k == 7 { out.append((byte + 1) * 8) }
            if k == 0, byte > 0 { out.append((byte - 1) * 8 + 7) }
        }
        return out
    }

    private func solve(_ p: SleighPattern, want: Shape, at address: Address, closest: inout String?) -> [UInt8]? {
        var word = p.value
        // A pattern covers only the bytes holding fixed bits; operand fields may lie beyond.
        guard let probe = decode(word, at: address) else { return nil }
        let width = max(p.length, min(16, probe.length))
        word += [UInt8](repeating: 0, count: width - p.length)
        let free = (0..<(width * 8)).filter { $0 >= p.length * 8 || p.mask[$0 >> 3] & UInt8(1 << ($0 & 7)) == 0 }

        // 1. Seed with the statement's form.
        guard let s0 = decode(word, at: address) else { return nil }
        if !s0.sameForm(want) {
            var shapeBits: [Int] = []
            for b in free {
                var w = word
                bit(&w, b)
                guard let s = decode(w, at: address) else { shapeBits.append(b); continue }
                if !s.sameForm(s0) || s.length != s0.length { shapeBits.append(b) }
            }
            var found = false
            // Fewest set bits first: all combinations of up to 14 bits, else up to 3 set bits.
            var combos: [[Int]] = []
            if shapeBits.count <= 14 {
                let limit: Int = 1 << shapeBits.count
                let masks: [Int] = Array(1..<limit).sorted { (a: Int, b: Int) -> Bool in
                    let ca = a.nonzeroBitCount, cb = b.nonzeroBitCount
                    return ca != cb ? ca < cb : a < b
                }
                combos = masks.map { m in shapeBits.indices.filter { m & (1 << $0) != 0 }.map { shapeBits[$0] } }
            } else {
                let n = shapeBits.count
                for i in 0..<n { combos.append([shapeBits[i]]) }
                for i in 0..<n { for j in (i + 1)..<n { combos.append([shapeBits[i], shapeBits[j]]) } }
                for i in 0..<n { for j in (i + 1)..<n { for k in (j + 1)..<n { combos.append([shapeBits[i], shapeBits[j], shapeBits[k]]) } } }
            }
            func trySeeds(_ combos: [[Int]]) -> Bool {
                for combo in combos {
                    var w = word
                    for b in combo { bit(&w, b) }
                    if let s = decode(w, at: address), s.sameForm(want) {
                        word = w
                        return true
                    }
                }
                return false
            }
            found = trySeeds(combos)
            // A form may need bits that do not change the form alone (SPARC `[%g1+0x4]` needs
            // i, rs1 and simm13 together): any up to three free bits.
            if !found, free.count <= 40 {
                let rest = free.filter { !shapeBits.contains($0) }
                var more: [[Int]] = []
                let all = shapeBits + rest
                let n = all.count
                for i in 0..<n { for j in (i + 1)..<n where !(shapeBits.contains(all[i]) && shapeBits.contains(all[j]) && shapeBits.count <= 14) {
                    more.append([all[i], all[j]])
                } }
                for i in 0..<n { for j in (i + 1)..<n { for k in (j + 1)..<n { more.append([all[i], all[j], all[k]]) } } }
                found = trySeeds(more)
            }
            guard found else { return nil }
        }
        guard var seed = decode(word, at: address), seed.sameForm(want), seed.atoms.count == want.atoms.count else { return nil }
        if seed.atoms == want.atoms { return Array(word.prefix(seed.length)) }

        // Bytes past the pattern belong to operands (extension words): make them searchable.
        var bits = free
        if seed.length > word.count {
            let extra = seed.length - word.count
            word += [UInt8](repeating: 0, count: extra)
            bits += (p.length * 8)..<(seed.length * 8)
            guard let s = decode(word, at: address) else { return nil }
            seed = s
        }

        // 2. Group bits by the atoms they change.
        var groups: [[Int]: [Int]] = [:]
        var ignored: Set<Int> = []
        for b in bits {
            var w = word
            bit(&w, b)
            guard let s = decode(w, at: address), s.sameForm(seed), s.atoms.count == seed.atoms.count, s.length == seed.length else { continue }
            let changed = s.atoms.indices.filter { s.atoms[$0] != seed.atoms[$0] }
            if !changed.isEmpty { groups[changed, default: []].append(b) } else { ignored.insert(b) }
        }
        // A field bit whose flip alone changes the form (MIPS `addiu` with rs = zero prints `li`)
        // is probed again on top of a flip of a bit of each field: it belongs to the field
        // whose atoms it then changes. Otherwise it joins the field of an adjacent bit.
        var placed = Set(groups.values.joined()).union(ignored)
        for b in bits where !placed.contains(b) {
            search: for (key, gbits) in groups {
                for g in gbits.prefix(4) {
                    var w1 = word
                    bit(&w1, g)
                    guard let s1 = decode(w1, at: address), s1.sameForm(seed), s1.atoms.count == seed.atoms.count else { continue }
                    var w2 = w1
                    bit(&w2, b)
                    guard let s2 = decode(w2, at: address), s2.sameForm(seed), s2.atoms.count == seed.atoms.count, s2.length == seed.length else { continue }
                    let changed = s2.atoms.indices.filter { s2.atoms[$0] != s1.atoms[$0] }
                    if changed == key {
                        groups[key]!.append(b)
                        placed.insert(b)
                        break search
                    }
                }
            }
        }
        var changedAny = true
        while changedAny {
            changedAny = false
            for b in bits where !placed.contains(b) {
                let near = neighbours(b)
                if let key = groups.first(where: { $0.value.contains(where: near.contains) })?.key {
                    groups[key]!.append(b)
                    placed.insert(b)
                    changedAny = true
                }
            }
        }

        if Self.trace { print("seed \(text(word, at: address) ?? "?") groups \(groups.map { "\($0.key):\($0.value.sorted())" })") }
        // 3. Solve each field, narrowest first.
        for (atomsKey, gbits) in groups.sorted(by: { $0.value.count < $1.value.count }) {
            guard let cur = decode(word, at: address), cur.sameForm(want) else { break }
            if atomsKey.allSatisfy({ cur.atoms[$0] == want.atoms[$0] }) { continue }
            if gbits.count <= 12 {
                var best: [UInt8]?
                for v in 0..<(1 << gbits.count) {
                    var w = word
                    for (k, b) in gbits.enumerated() {
                        let on = (w[b >> 3] >> UInt8(b & 7)) & 1 == 1
                        if on != (v & (1 << k) != 0) { bit(&w, b) }
                    }
                    if let s = decode(w, at: address), s.sameForm(want), s.atoms.count == want.atoms.count,
                       atomsKey.allSatisfy({ s.atoms[$0] == want.atoms[$0] }) {
                        best = w
                        break
                    }
                }
                if let best { word = best }
            } else if atomsKey.count == 1, let solved = linear(word, bits: gbits, atom: atomsKey[0], want: want, at: address) {
                word = solved
            }
        }

        guard let final = decode(word, at: address) else { return nil }
        if final.sameForm(want) && final.atoms == want.atoms {
            return Array(word.prefix(final.length))
        }
        if final.sameForm(want), closest == nil { closest = text(word, at: address) }
        return nil
    }

    /// Solve a wide numeric field: value(bits) = base + Σ weight(bit) over the set bits. The
    /// weights are measured by flipping each bit of the current word (the all-zero field may
    /// print differently, e.g. SPARC `[%sp]`), then the bits are chosen greedily.
    private func linear(_ word: [UInt8], bits gbits: [Int], atom: Int, want: Shape, at address: Address) -> [UInt8]? {
        guard case .num(let target) = want.atoms[atom] else { return nil }
        guard let s0 = decode(word, at: address), case .num(let v0raw) = s0.atoms[atom] else { return nil }
        let v0 = Int64(bitPattern: signExtend(v0raw))
        func isSet(_ b: Int) -> Bool { (word[b >> 3] >> UInt8(b & 7)) & 1 == 1 }
        var weights: [(bit: Int, w: Int64)] = []
        var base = v0
        func value(_ w: [UInt8]) -> Int64? {
            guard let s = decode(w, at: address), s.sameForm(s0), s.atoms.count == s0.atoms.count, case .num(let v) = s.atoms[atom] else { return nil }
            return Int64(bitPattern: signExtend(v))
        }
        for b in gbits {
            var w = word
            bit(&w, b)
            var delta: Int64?
            if let v = value(w) {
                delta = v &- v0
            } else {
                // The flip alone changes the form (the field would become 0): measure it on
                // top of a flip of another bit of the field.
                for g in gbits where g != b {
                    var wg = word
                    bit(&wg, g)
                    guard let vg = value(wg) else { continue }
                    bit(&wg, b)
                    if let vgb = value(wg) { delta = vgb &- vg; break }
                }
            }
            guard let delta, delta != 0 else { continue }
            let weight = isSet(b) ? 0 &- delta : delta
            if isSet(b) { base = base &- weight }
            weights.append((b, weight))
        }
        let goal = Int64(bitPattern: signExtend(target)) &- base
        let negatives = weights.filter { $0.w < 0 }
        let positives = weights.filter { $0.w > 0 }.sorted { $0.w > $1.w }
        let options = negatives.count <= 3 ? Array(0..<(1 << negatives.count)) : [0, (1 << negatives.count) - 1]
        for opt in options {
            var rem = goal
            var chosen: Set<Int> = []
            for (k, n) in negatives.enumerated() where opt & (1 << k) != 0 { rem = rem &- n.w; chosen.insert(n.bit) }
            for p in positives where p.w <= rem { rem -= p.w; chosen.insert(p.bit) }
            guard rem == 0 else { continue }
            var w = word
            for (b, _) in weights where isSet(b) != chosen.contains(b) { bit(&w, b) }
            if let s = decode(w, at: address), s.atoms.count == want.atoms.count, s.atoms[atom] == want.atoms[atom] { return w }
        }
        return nil
    }

    private func signExtend(_ v: UInt64) -> UInt64 {
        guard addressMask != .max else { return v }
        let sign = (addressMask >> 1) + 1
        return v & sign != 0 ? v | ~addressMask : v
    }
}
