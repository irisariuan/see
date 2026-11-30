import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler

/// Native AArch64 decoder/lifter vs SLEIGH: identical flow facts and identical semantics (both
/// p-code lists executed on the same random machine states) for every instruction the native
/// lifter covers in /bin/ls and /usr/lib/dyld; plus a speed/allocation comparison.
@Suite(.serialized) struct NativeAArch64Tests {
    static func image(_ path: String) throws -> LoadedImage {
        try Loader.load(url: URL(fileURLWithPath: path), options: .init(architecture: .arm64e))
    }

    static func codeRanges(_ img: LoadedImage) -> [Range<Address>] {
        img.sections.filter { $0.kind == .code || $0.kind == .symbolStubs || $0.name == "__text" || $0.name == "__auth_stubs" }
            .map(\.range)
    }

    static func engine(_ img: LoadedImage) throws -> SleighEngine {
        let regions = img.regions.map {
            MemoryRegion(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data, dataSize: $0.dataSize, writable: $0.writable)
        }
        return try SleighEngine(languageID: img.languageID, regions: regions, owner: img)
    }

    static func raw(_ e: SleighEngine, _ v: Varnode) -> String {
        if e.isConstSpace(v.space) { return "#\(String(v.offset, radix: 16)):\(v.size)" }
        let n = e.registerName(v) ?? e.spaceName(v.space)
        return "\(n)@\(String(v.offset, radix: 16)):\(v.size)"
    }
    static func raw(_ e: SleighEngine, _ op: PcodeOp) -> String {
        var s = ""
        if let o = op.output { s += raw(e, o) + " = " }
        return s + op.opcode.description + " " + op.inputs.map { raw(e, $0) }.joined(separator: ", ")
    }

    // MARK: Differential test

    struct Report {
        var total = 0, native = 0, mismatches = 0, unverified = 0, shapeDiffs = 0
        var shapeByMnemonic: [String: Int] = [:]
        var shapeExamples: [String: String] = [:]
        var nativeByMnemonic: [String: Int] = [:]
        var fallbackByMnemonic: [String: Int] = [:]
        var fallbackExamples: [String: String] = [:]
        var examples: [String] = []
    }

    static func differential(_ path: String, seeds: Int) throws -> Report {
        let img = try image(path)
        let e = try engine(img)
        let regs = try #require(AArch64Registers(engine: e))
        let src = AArch64InstructionSource(image: img, registers: regs)
        var rep = Report()
        var perMnemonicExamples: [String: Int] = [:]
        for r in codeRanges(img) {
            var a = r.lowerBound
            while a < r.upperBound {
                defer { a += 4 }
                guard let s = e.decode(at: a, text: true, pcode: true) else { continue }
                rep.total += 1
                guard let n = src.instruction(at: a) else {
                    rep.fallbackByMnemonic[s.mnemonic, default: 0] += 1
                    if rep.fallbackExamples[s.mnemonic] == nil {
                        rep.fallbackExamples[s.mnemonic] = String(format: "%08x ", img.readInteger(UInt32.self, at: a) ?? 0) + s.text
                    }
                    continue
                }
                rep.native += 1
                rep.nativeByMnemonic[s.mnemonic, default: 0] += 1
                if shape(s.pcode, regs) != shape(n.pcode, regs) {
                    rep.shapeDiffs += 1
                    rep.shapeByMnemonic[s.mnemonic, default: 0] += 1
                    if rep.shapeExamples[s.mnemonic] == nil {
                        var t = String(format: "%08x ", img.readInteger(UInt32.self, at: a) ?? 0) + s.text + "\n  sleigh:\n"
                        for op in s.pcode { t += "    " + raw(e, op) + "\n" }
                        t += "  native:\n"
                        for op in n.pcode { t += "    " + raw(e, op) + "\n" }
                        rep.shapeExamples[s.mnemonic] = t
                    }
                }
                var problem: String?
                if n.length != s.length || n.flow != s.flow || n.target != s.target || n.hasFallthrough != s.hasFallthrough {
                    problem = "flow native=\(n.flow)/\(n.target.map { String($0, radix: 16) } ?? "-")/\(n.hasFallthrough) sleigh=\(s.flow)/\(s.target.map { String($0, radix: 16) } ?? "-")/\(s.hasFallthrough)"
                } else {
                    for seed in 0..<seeds {
                        let ra = PcodeInterpreter.run(s.pcode, seed: UInt64(seed), regs: regs)
                        let rb = PcodeInterpreter.run(n.pcode, seed: UInt64(seed), regs: regs)
                        guard let ra, let rb else { rep.unverified += 1; problem = "unverifiable"; break }
                        if let d = ra.difference(rb, seed: UInt64(seed), regs: regs) { problem = d; break }
                    }
                }
                if let problem, problem != "unverifiable" || true {
                    if problem != "unverifiable" { rep.mismatches += 1 }
                    let c = perMnemonicExamples[s.mnemonic, default: 0]
                    perMnemonicExamples[s.mnemonic] = c + 1
                    if c < 2 && rep.examples.count < 200 {
                        let w = img.readInteger(UInt32.self, at: a) ?? 0
                        var t = String(format: "%08x ", w) + "\(String(a, radix: 16)) " + s.text + ": " + problem + "\n  sleigh:\n"
                        for op in s.pcode { t += "    " + raw(e, op) + "\n" }
                        t += "  native:\n"
                        for op in n.pcode { t += "    " + raw(e, op) + "\n" }
                        rep.examples.append(t)
                    }
                }
            }
        }
        return rep
    }

    /// P-code with temporaries numbered by first appearance and LOAD/STORE space ids dropped.
    static func shape(_ ops: [PcodeOp], _ t: AArch64Registers) -> [String] {
        var temps: [UInt64: Int] = [:]
        func v(_ x: Varnode) -> String {
            if x.space == t.uniqueSpace {
                let i = temps[x.offset] ?? temps.count
                temps[x.offset] = i
                return "u\(i):\(x.size)"
            }
            return "\(x.space):\(x.offset):\(x.size)"
        }
        return ops.map { op in
            let ins = (op.opcode == .load || op.opcode == .store) ? Array(op.inputs.dropFirst()) : op.inputs
            return (op.output.map(v) ?? "") + "=" + op.opcode.description + " " + ins.map(v).joined(separator: ",")
        }
    }

    static func print(_ rep: Report, _ name: String) {
        let pct = Double(rep.native) / Double(max(rep.total, 1)) * 100
        Swift.print("\(name): \(rep.total) instructions, \(rep.native) native (\(String(format: "%.2f", pct))%), \(rep.mismatches) mismatches, \(rep.unverified) unverified")
        let fb = rep.fallbackByMnemonic.sorted { $0.value > $1.value }.prefix(40).map { "\($0.key) \($0.value)" }.joined(separator: ", ")
        Swift.print("  top fallback: \(fb)")
        Swift.print("  op-shape differences (modulo temp offsets): \(rep.shapeDiffs)")
        if ProcessInfo.processInfo.environment["A64_SHAPES"] != nil {
            for (m, c) in rep.shapeByMnemonic.sorted(by: { $0.value > $1.value }).prefix(60) {
                Swift.print("  shape \(c) \(rep.shapeExamples[m] ?? m)")
            }
        }
        if ProcessInfo.processInfo.environment["A64_FALLBACK"] != nil {
            for (m, c) in rep.fallbackByMnemonic.sorted(by: { $0.value > $1.value }).prefix(80) {
                Swift.print("  fallback \(c) \(rep.fallbackExamples[m] ?? m)")
            }
        }
        for ex in rep.examples { Swift.print(ex) }
    }

    @Test func differentialLs() throws {
        let rep = try Self.differential("/bin/ls", seeds: 6)
        Self.print(rep, "/bin/ls")
        #expect(rep.mismatches == 0)
        #expect(rep.unverified == 0)
        #expect(rep.native * 10 > rep.total * 9)
    }

    @Test func differentialDyld() throws {
        let rep = try Self.differential("/usr/lib/dyld", seeds: 4)
        Self.print(rep, "/usr/lib/dyld")
        #expect(rep.mismatches == 0)
        #expect(rep.unverified == 0)
        #expect(rep.native * 10 > rep.total * 9)
    }

    /// More Apple binaries (A64_EXTRA=path:path…): same checks, for coverage beyond the gate.
    @Test func differentialExtra() throws {
        guard let list = ProcessInfo.processInfo.environment["A64_EXTRA"] else { return }
        for path in list.split(separator: ":").map(String.init) {
            let rep = try Self.differential(path, seeds: 3)
            Self.print(rep, path)
            #expect(rep.mismatches == 0)
            #expect(rep.unverified == 0)
        }
    }

    /// Random instruction words: whatever the native lifter accepts, SLEIGH must decode to the
    /// same flow and semantics (covers encodings absent from the sample binaries).
    @Test func randomWords() throws {
        let count = Int(ProcessInfo.processInfo.environment["A64_FUZZ"] ?? "") ?? 120_000
        var rng = A64SplitMix(seed: UInt64(ProcessInfo.processInfo.environment["A64_FUZZ_SEED"] ?? "") ?? 0x5EE_A64)
        var words = [UInt32](repeating: 0, count: count)
        for i in 0..<count {
            var w = UInt32(truncatingIfNeeded: rng.next())
            // Half the words keep a random top-level class but resample within the native classes.
            if i & 1 == 1 {
                let classes: [UInt32] = [0b1000, 0b1001, 0b1010, 0b1011, 0b0100, 0b0110, 0b1100, 0b1110, 0b0101, 0b1101, 0b0111, 0b1111]
                w = (w & ~(0xf << 25)) | (classes[Int(rng.next() % UInt64(classes.count))] << 25)
            }
            words[i] = w
        }
        let r = try Self.fuzz(words, seeds: [0, 3, 4, 5])
        Swift.print("random words: \(count), native accepted \(r.accepted), mismatches \(r.mismatches), SLEIGH rejects \(r.sleighRejects), unverified \(r.unverified)")
        Swift.print("  mismatching mnemonics: \(r.shown.sorted { $0.value > $1.value }.map { "\($0.key) \($0.value)" }.joined(separator: ", "))")
        #expect(r.mismatches == 0)
        #expect(r.sleighRejects == 0)
        #expect(r.unverified == 0)
    }

    /// Encoding groups of Advanced SIMD / crypto / SIMD structure loads and stores: (mask, value).
    /// Words keep the group's fixed bits and randomise the rest.
    static let simdGroups: [(String, UInt32, UInt32)] = [
        ("three same", 0x9f20_0400, 0x0e20_0400),
        ("two-reg misc", 0x9f3e_0c00, 0x0e20_0800),
        ("across lanes", 0x9f3e_0c00, 0x0e30_0800),
        ("copy", 0x9fe0_8400, 0x0e00_0400),
        ("ins element", 0xffe0_8400, 0x6e00_0400),
        ("permute", 0xbf20_8c00, 0x0e00_0800),
        ("extract", 0xbfe0_8400, 0x2e00_0000),
        ("shift/modified imm", 0x9f80_0400, 0x0f00_0400),
        ("modified imm", 0x9ff8_0400, 0x0f00_0400),
        ("scalar three same", 0xdf20_0400, 0x5e20_0400),
        ("scalar two-reg misc", 0xdf3e_0c00, 0x5e20_0800),
        ("scalar copy", 0xdfe0_8400, 0x5e00_0400),
        ("scalar shift imm", 0xdf80_0400, 0x5f00_0400),
        ("aes", 0xffff_cc00, 0x4e28_4800),
        ("sha two-reg", 0xffff_cc00, 0x5e28_0800),
        ("sha three-reg", 0xffe0_8c00, 0x5e00_0000),
        ("ld/st multiple", 0xbf20_0000, 0x0c00_0000),
        ("ld/st single", 0xbf20_0000, 0x0d00_0000),
    ]

    /// Targeted fuzzing of the SIMD encoding groups: every accepted word is executed against
    /// SLEIGH's p-code on random vector register states (6 seeds).
    @Test func randomSIMDWords() throws {
        let perGroup = Int(ProcessInfo.processInfo.environment["A64_SIMD_FUZZ"] ?? "") ?? 6000
        var rng = A64SplitMix(seed: UInt64(ProcessInfo.processInfo.environment["A64_FUZZ_SEED"] ?? "") ?? 0x51_3D)
        var words: [UInt32] = []
        words.reserveCapacity(perGroup * Self.simdGroups.count)
        for (_, mask, value) in Self.simdGroups {
            for _ in 0..<perGroup { words.append((UInt32(truncatingIfNeeded: rng.next()) & ~mask) | value) }
        }
        let r = try Self.fuzz(words, seeds: [0, 1, 2, 3, 4, 5])
        Swift.print("random SIMD words: \(words.count), native accepted \(r.accepted), mismatches \(r.mismatches), SLEIGH rejects \(r.sleighRejects), unverified \(r.unverified)")
        Swift.print("  accepted by mnemonic: \(r.acceptedByMnemonic.sorted { $0.value > $1.value }.map { "\($0.key) \($0.value)" }.joined(separator: ", "))")
        Swift.print("  mismatching mnemonics: \(r.shown.sorted { $0.value > $1.value }.map { "\($0.key) \($0.value)" }.joined(separator: ", "))")
        Swift.print("  op-shape differences by mnemonic: \(r.shapeByMnemonic.sorted { $0.value > $1.value }.map { "\($0.key) \($0.value)" }.joined(separator: ", "))")
        if ProcessInfo.processInfo.environment["A64_SHAPES"] != nil {
            for (_, ex) in r.shapeExamples.sorted(by: { $0.key < $1.key }) { Swift.print(ex) }
        }
        #expect(r.mismatches == 0)
        #expect(r.sleighRejects == 0)
        #expect(r.unverified == 0)
    }

    struct FuzzResult {
        var shapeByMnemonic: [String: Int] = [:]
        var shapeExamples: [String: String] = [:]
        var accepted = 0, mismatches = 0, sleighRejects = 0, unverified = 0
        var shown: [String: Int] = [:]
        var acceptedByMnemonic: [String: Int] = [:]
    }

    /// Lift each word with both lifters at consecutive addresses and compare flow and semantics.
    static func fuzz(_ words: [UInt32], seeds: [UInt64]) throws -> FuzzResult {
        let base: Address = 0x1_0000_0000
        let e: SleighEngine = try words.withUnsafeBytes { buf in
            try SleighEngine(languageID: CPUArchitecture.arm64e.languageID,
                             regions: [MemoryRegion(vmaddr: base, vmsize: UInt64(buf.count), data: buf.baseAddress, dataSize: UInt64(buf.count), writable: false)],
                             owner: nil)
        }
        let regs = try #require(AArch64Registers(engine: e))
        var r = FuzzResult()
        try words.withUnsafeBytes { _ in
            for (i, w) in words.enumerated() {
                let a = base + UInt64(i * 4)
                guard let n = AArch64InstructionSource.decode(w, at: a, registers: regs) else { continue }
                r.accepted += 1
                guard let s = e.decode(at: a, text: true, pcode: true), !s.unimplemented else {
                    r.sleighRejects += 1
                    if r.sleighRejects <= 20 { Swift.print(String(format: "sleigh rejects %08x", w)) }
                    continue
                }
                r.acceptedByMnemonic[s.mnemonic, default: 0] += 1
                if shape(s.pcode, regs) != shape(n.pcode, regs) {
                    r.shapeByMnemonic[s.mnemonic, default: 0] += 1
                    if r.shapeExamples[s.mnemonic] == nil {
                        var t = String(format: "%08x ", w) + s.text + "\n  sleigh:\n"
                        for op in s.pcode { t += "    " + Self.raw(e, op) + "\n" }
                        t += "  native:\n"
                        for op in n.pcode { t += "    " + Self.raw(e, op) + "\n" }
                        r.shapeExamples[s.mnemonic] = t
                    }
                }
                var problem: String?
                if n.flow != s.flow || n.target != s.target || n.hasFallthrough != s.hasFallthrough || s.length != 4 {
                    problem = "flow native=\(n.flow) sleigh=\(s.flow)"
                } else {
                    for seed in seeds {
                        guard let ra = PcodeInterpreter.run(s.pcode, seed: seed, regs: regs),
                              let rb = PcodeInterpreter.run(n.pcode, seed: seed, regs: regs) else { r.unverified += 1; problem = "unverifiable"; break }
                        if let d = ra.difference(rb, seed: seed, regs: regs) { problem = d; break }
                    }
                }
                guard let problem else { continue }
                if problem != "unverifiable" { r.mismatches += 1 }
                let key = s.mnemonic
                r.shown[key, default: 0] += 1
                if r.shown[key]! <= 2 {
                    var t = String(format: "%08x ", w) + s.text + ": " + problem + "\n  sleigh:\n"
                    for op in s.pcode { t += "    " + Self.raw(e, op) + "\n" }
                    t += "  native:\n"
                    for op in n.pcode { t += "    " + Self.raw(e, op) + "\n" }
                    Swift.print(t)
                }
            }
        }
        return r
    }

    // MARK: Performance

    @Test func fasterThanSleigh() throws {
        let img = try Self.image("/usr/lib/dyld")
        let e = try Self.engine(img)
        let regs = try #require(AArch64Registers(engine: e))
        let src = AArch64InstructionSource(image: img, registers: regs)
        var addrs: [Address] = []
        for r in Self.codeRanges(img) { var a = r.lowerBound; while a < r.upperBound { addrs.append(a); a += 4 } }
        // Warm both (SLEIGH caches nothing across distinct addresses; this just faults pages in).
        for a in addrs.prefix(2000) { _ = e.decode(at: a, text: false, pcode: true); _ = src.instruction(at: a) }

        // Best of several passes each (the machine may be busy); mallocs from the first pass.
        let clock = ContinuousClock()
        let passes = Int(ProcessInfo.processInfo.environment["A64_BENCH_PASSES"] ?? "") ?? 7
        var sOps = 0, nOps = 0, sAllocs = 0, nAllocs = 0
        var sleigh = Duration.seconds(1000), native = Duration.seconds(1000)
        for pass in 0..<passes {
            sOps = 0; nOps = 0
            let m0 = AllocationCounter.count
            let t0 = clock.now
            for a in addrs { sOps &+= e.decode(at: a, text: false, pcode: true)?.pcode.count ?? 0 }
            sleigh = min(sleigh, clock.now - t0)
            let m1 = AllocationCounter.count
            let t1 = clock.now
            for a in addrs { nOps &+= src.instruction(at: a)?.pcode.count ?? 0 }
            native = min(native, clock.now - t1)
            let m2 = AllocationCounter.count
            if pass == 0 { sAllocs = m1 - m0; nAllocs = m2 - m1 }
        }
        let ratio = sleigh / native
        Swift.print("decode+lift \(addrs.count) dyld words (best of \(passes)): SLEIGH \(sleigh) (\(sOps) ops, \(sAllocs) mallocs), native \(native) (\(nOps) ops, \(nAllocs) mallocs) — \(String(format: "%.1f", ratio))x faster")
        #expect(native < sleigh)
        if AllocationCounter.installed { #expect(nAllocs < sAllocs) }
    }

    // MARK: Exploration (A64_EXPLORE=<file>)

    @Test func explore() throws {
        guard let out = ProcessInfo.processInfo.environment["A64_EXPLORE"] else { return }
        let img = try Self.image(ProcessInfo.processInfo.environment["A64_BINARY"] ?? "/usr/lib/dyld")
        let e = try Self.engine(img)
        var hist: [String: Int] = [:]
        var examples: [String: [String]] = [:]
        for r in Self.codeRanges(img) {
            var a = r.lowerBound
            while a < r.upperBound {
                defer { a += 4 }
                guard let i = e.decode(at: a, text: true, pcode: true) else { continue }
                hist[i.mnemonic, default: 0] += 1
                if examples[i.mnemonic, default: []].count < 3 {
                    let w = img.readInteger(UInt32.self, at: a) ?? 0
                    var s = String(format: "%08x ", w) + i.text + "  flow=\(i.flow) tgt=\(i.target.map { String($0, radix: 16) } ?? "-") ft=\(i.hasFallthrough)\n"
                    for op in i.pcode { s += "    " + Self.raw(e, op) + "\n" }
                    examples[i.mnemonic, default: []].append(s)
                }
            }
        }
        var text = ""
        for i in 0..<0x140 { if let n = e.userOpName(UInt64(i)) { text += "userop \(String(i, radix: 16)) \(n)\n" } }
        for (m, c) in hist.sorted(by: { $0.value > $1.value }) { text += "== \(m) \(c)\n" + examples[m]!.joined() }
        try text.write(toFile: out, atomically: true, encoding: .utf8)
    }
}

// MARK: - Tiny p-code interpreter (test oracle)

/// Executes one instruction's p-code on a lazily initialised machine state. Registers and memory
/// start from a deterministic function of (seed, offset), so two p-code lists for the same
/// instruction see the same inputs; their writes, memory stores, CALLOTHERs and exits are compared.
struct PcodeInterpreter {
    var regs: [UInt64: UInt8] = [:]
    var mem: [UInt64: UInt8] = [:]
    var uniq: [UInt64: UInt8] = [:]
    var events: [String] = []
    let seed: UInt64
    let t: AArch64Registers

    static func hash(_ a: UInt64, _ b: UInt64) -> UInt64 {
        var x = a &* 0x9E37_79B9_7F4A_7C15 ^ (b &+ 0x632B_E59B_D9B4_E019)
        x = (x ^ (x >> 30)) &* 0xBF58_476D_1CE4_E5B9
        x = (x ^ (x >> 27)) &* 0x94D0_49BB_1331_11EB
        return x ^ (x >> 31)
    }

    static func initialRegister(_ off: UInt64, seed: UInt64, regs t: AArch64Registers) -> UInt8 {
        let flag = off >= t.ng.offset && off <= t.tmpZR.offset
        switch seed % 6 {
        case 3: return 0
        case 4: return flag ? 1 : 0xff
        case 5:
            if flag { return UInt8(hash(seed, off) & 1) }
            return off % 8 == 0 ? UInt8(hash(seed, off) & 3) : 0
        default:
            let h = UInt8(truncatingIfNeeded: hash(seed &+ 77, off))
            return flag ? h & 1 : h
        }
    }

    func initialMemory(_ a: UInt64) -> UInt8 { UInt8(truncatingIfNeeded: Self.hash(seed &+ 991, a)) }

    struct Result {
        var regs: [UInt64: UInt8]
        var mem: [UInt64: UInt8]
        var events: [String]

        func difference(_ o: Result, seed: UInt64, regs t: AArch64Registers) -> String? {
            if events != o.events { return "events sleigh=\(events) native=\(o.events)" }
            for off in Set(regs.keys).union(o.regs.keys).sorted() {
                let a = regs[off] ?? PcodeInterpreter.initialRegister(off, seed: seed, regs: t)
                let b = o.regs[off] ?? PcodeInterpreter.initialRegister(off, seed: seed, regs: t)
                if a != b {
                    let name = t.names.first { $0.key.offset <= off && off < $0.key.offset + UInt64($0.key.size) }?.value ?? "?"
                    return "register byte \(String(off, radix: 16)) (\(name)) seed \(seed): sleigh=\(a) native=\(b)"
                }
            }
            for addr in Set(mem.keys).union(o.mem.keys) where mem[addr] != o.mem[addr] {
                return "memory \(String(addr, radix: 16)) seed \(seed): sleigh=\(mem[addr].map(String.init) ?? "-") native=\(o.mem[addr].map(String.init) ?? "-")"
            }
            return nil
        }
    }

    static func run(_ ops: [PcodeOp], seed: UInt64, regs t: AArch64Registers) -> Result? {
        var m = PcodeInterpreter(seed: seed, t: t)
        return m.execute(ops) ? Result(regs: m.regs, mem: m.mem, events: m.events) : nil
    }

    // Values are little-endian byte arrays.
    func read(_ v: Varnode) -> [UInt8]? {
        let n = Int(v.size)
        if v.space == t.constSpace {
            return (0..<n).map { i in i < 8 ? UInt8(truncatingIfNeeded: v.offset >> (8 * UInt64(i))) : 0 }
        }
        if v.space == t.registerSpace {
            return (0..<n).map { i in regs[v.offset + UInt64(i)] ?? Self.initialRegister(v.offset + UInt64(i), seed: seed, regs: t) }
        }
        if v.space == t.uniqueSpace { return (0..<n).map { uniq[v.offset + UInt64($0)] ?? 0 } }
        if v.space == t.ramSpace { return (0..<n).map { mem[v.offset + UInt64($0)] ?? initialMemory(v.offset + UInt64($0)) } }
        return nil
    }

    mutating func write(_ v: Varnode, _ b: [UInt8]) -> Bool {
        for i in 0..<Int(v.size) {
            let byte = i < b.count ? b[i] : 0
            if v.space == t.registerSpace { regs[v.offset + UInt64(i)] = byte }
            else if v.space == t.uniqueSpace { uniq[v.offset + UInt64(i)] = byte }
            else if v.space == t.ramSpace { mem[v.offset + UInt64(i)] = byte }
            else { return false }
        }
        return true
    }

    static func int(_ b: [UInt8]) -> UInt128? {
        guard b.count <= 16 else { return nil }
        var x: UInt128 = 0
        for (i, byte) in b.enumerated() { x |= UInt128(byte) << (8 * UInt128(i)) }
        return x
    }
    static func bytes(_ x: UInt128, _ n: Int) -> [UInt8] { (0..<n).map { UInt8(truncatingIfNeeded: x >> (8 * UInt128($0))) } }
    static func mask(_ n: Int) -> UInt128 { n >= 16 ? .max : (UInt128(1) << UInt128(8 * n)) - 1 }
    static func sx(_ x: UInt128, _ n: Int) -> Int128 {
        let sh = UInt128(128 - 8 * n)
        return Int128(bitPattern: x << sh) >> Int128(sh)
    }

    static func toDouble(_ x: UInt128, _ n: Int) -> Double? {
        switch n {
        case 2: return Double(Float16(bitPattern: UInt16(truncatingIfNeeded: x)))
        case 4: return Double(Float(bitPattern: UInt32(truncatingIfNeeded: x)))
        case 8: return Double(bitPattern: UInt64(truncatingIfNeeded: x))
        default: return nil
        }
    }
    static func fromDouble(_ d: Double, _ n: Int) -> UInt128? {
        switch n {
        case 2: return UInt128(Float16(d).bitPattern)
        case 4: return UInt128(Float(d).bitPattern)
        case 8: return UInt128(d.bitPattern)
        default: return nil
        }
    }

    mutating func execute(_ ops: [PcodeOp]) -> Bool {
        var pc = 0, steps = 0
        while pc < ops.count {
            steps += 1
            if steps > 10_000 { return false }
            let op = ops[pc]
            var next = pc + 1
            func input(_ i: Int) -> [UInt8]? { read(op.inputs[i]) }
            switch op.opcode {
            case .copy:
                guard let a = input(0), let o = op.output, write(o, a) else { return false }
            case .select:
                guard let c = input(0), let a = input(1), let b = input(2), let o = op.output,
                      write(o, c.contains { $0 != 0 } ? a : b) else { return false }
            case .load:
                guard let ab = input(1), let a = Self.int(ab), let o = op.output else { return false }
                let base = UInt64(truncatingIfNeeded: a)
                let v = (0..<Int(o.size)).map { mem[base &+ UInt64($0)] ?? initialMemory(base &+ UInt64($0)) }
                guard write(o, v) else { return false }
            case .store:
                guard let ab = input(1), let a = Self.int(ab), let v = input(2) else { return false }
                let base = UInt64(truncatingIfNeeded: a)
                for (i, byte) in v.enumerated() { mem[base &+ UInt64(i)] = byte }
            case .branch, .cbranch:
                if op.opcode == .cbranch {
                    guard let c = input(1) else { return false }
                    if c.allSatisfy({ $0 == 0 }) { break }
                }
                let d = op.inputs[0]
                if d.space == t.constSpace {
                    next = pc + Int(Int64(bitPattern: d.offset))
                } else {
                    events.append("branch \(String(d.offset, radix: 16))")
                    return true
                }
            case .branchind, .return:
                guard let d = input(0), let x = Self.int(d) else { return false }
                events.append("\(op.opcode) \(String(UInt64(truncatingIfNeeded: x), radix: 16))")
                return true
            case .call:
                events.append("call \(String(op.inputs[0].offset, radix: 16))")
            case .callind:
                guard let d = input(0), let x = Self.int(d) else { return false }
                events.append("callind \(String(UInt64(truncatingIfNeeded: x), radix: 16))")
            case .callother:
                var h: UInt64 = 0
                var desc = "callother"
                for i in 0..<op.inputs.count {
                    guard let b = input(i), let x = Self.int(b) else { return false }
                    h = Self.hash(h, UInt64(truncatingIfNeeded: x))
                    desc += " \(String(UInt64(truncatingIfNeeded: x), radix: 16))"
                }
                events.append(desc)
                if let o = op.output {
                    let v = (0..<Int(o.size)).map { UInt8(truncatingIfNeeded: Self.hash(h, UInt64($0))) }
                    guard write(o, v) else { return false }
                }
            case .piece:
                guard let hi = input(0), let lo = input(1), let o = op.output, write(o, lo + hi) else { return false }
            case .subpiece:
                guard let a = input(0), let o = op.output else { return false }
                let off = Int(op.inputs[1].offset)
                let v = (0..<Int(o.size)).map { off + $0 < a.count ? a[off + $0] : 0 }
                guard write(o, v) else { return false }
            case .intZext:
                guard let a = input(0), let o = op.output, write(o, a) else { return false }
            case .intSext:
                guard let a = input(0), let o = op.output else { return false }
                let fill: UInt8 = (a.last ?? 0) & 0x80 != 0 ? 0xff : 0
                guard write(o, a + Array(repeating: fill, count: max(0, Int(o.size) - a.count))) else { return false }
            default:
                guard arith(op) else { return false }
            }
            pc = next
        }
        return true
    }

    mutating func arith(_ op: PcodeOp) -> Bool {
        guard let o = op.output else { return false }
        var vals: [UInt128] = []
        for v in op.inputs {
            guard let b = read(v), let x = Self.int(b) else { return false }
            vals.append(x)
        }
        let n = Int(op.inputs[0].size), on = Int(o.size)
        let a = vals[0], b = vals.count > 1 ? vals[1] : 0
        let m = Self.mask(n)
        func bool(_ c: Bool) -> UInt128 { c ? 1 : 0 }
        var r: UInt128
        switch op.opcode {
        case .intEqual: r = bool(a == b)
        case .intNotEqual: r = bool(a != b)
        case .intLess: r = bool(a < b)
        case .intLessEqual: r = bool(a <= b)
        case .intSLess: r = bool(Self.sx(a, n) < Self.sx(b, Int(op.inputs[1].size)))
        case .intSLessEqual: r = bool(Self.sx(a, n) <= Self.sx(b, Int(op.inputs[1].size)))
        case .intAdd: r = a &+ b
        case .intSub: r = a &- b
        case .intCarry: r = bool((a &+ b) & m < a)
        case .intSCarry:
            let s = (a &+ b) & m, sb = UInt128(1) << UInt128(8 * n - 1)
            r = bool((a & sb) == (b & sb) && (s & sb) != (a & sb))
        case .intSBorrow:
            let s = (a &- b) & m, sb = UInt128(1) << UInt128(8 * n - 1)
            r = bool((a & sb) != (b & sb) && (s & sb) != (a & sb))
        case .int2Comp: r = 0 &- a
        case .intNegate: r = ~a
        case .intXor: r = a ^ b
        case .intAnd: r = a & b
        case .intOr: r = a | b
        case .intLeft: r = b >= UInt128(8 * n) ? 0 : a << b
        case .intRight: r = b >= UInt128(8 * n) ? 0 : a >> b
        case .intSRight:
            let s = Self.sx(a, n)
            r = UInt128(bitPattern: b >= UInt128(8 * n) ? (s < 0 ? -1 : 0) : s >> Int128(b))
        case .intMult: r = a &* b
        case .intDiv: r = b == 0 ? 0 : a / b
        case .intRem: r = b == 0 ? 0 : a % b
        case .intSDiv, .intSRem:
            let sa = Self.sx(a, n), sb = Self.sx(b, n)
            if sb == 0 { r = 0 } else if sb == -1 { r = op.opcode == .intSDiv ? UInt128(bitPattern: 0 &- sa) : 0 }
            else { r = UInt128(bitPattern: op.opcode == .intSDiv ? sa / sb : sa % sb) }
        case .boolNegate: r = a ^ 1
        case .boolXor: r = a ^ b
        case .boolAnd: r = a & b
        case .boolOr: r = a | b
        case .lzcount:
            var c: UInt128 = 0
            var bit = 8 * n - 1
            while bit >= 0 && (a >> UInt128(bit)) & 1 == 0 { c += 1; bit -= 1 }
            r = c
        case .popcount: r = UInt128(a.nonzeroBitCount)
        case .floatNan:
            guard let d = Self.toDouble(a, n) else { return false }
            r = bool(d.isNaN)
        case .floatEqual, .floatNotEqual, .floatLess, .floatLessEqual:
            guard let x = Self.toDouble(a, n), let y = Self.toDouble(b, n) else { return false }
            switch op.opcode {
            case .floatEqual: r = bool(x == y)
            case .floatNotEqual: r = bool(x != y)
            case .floatLess: r = bool(x < y)
            default: r = bool(x <= y)
            }
        case .floatAdd, .floatSub, .floatMult, .floatDiv:
            guard let x = Self.toDouble(a, n), let y = Self.toDouble(b, n) else { return false }
            let d: Double
            switch op.opcode {
            case .floatAdd: d = x + y
            case .floatSub: d = x - y
            case .floatMult: d = x * y
            default: d = x / y
            }
            // Round in the operand precision, like the hardware.
            guard let v = n == 4 ? UInt128(Float(x).op(op.opcode, Float(y)).bitPattern) : Self.fromDouble(d, on) else { return false }
            r = v
        case .floatNeg, .floatAbs, .floatSqrt, .floatCeil, .floatFloor, .floatRound, .floatFloat2Float:
            guard let x = Self.toDouble(a, n) else { return false }
            let d: Double
            switch op.opcode {
            case .floatNeg: d = -x
            case .floatAbs: d = abs(x)
            case .floatSqrt: d = n == 4 ? Double(Float(x).squareRoot()) : x.squareRoot()
            case .floatCeil: d = x.rounded(.up)
            case .floatFloor: d = x.rounded(.down)
            case .floatRound: d = x.rounded(.toNearestOrAwayFromZero)
            default: d = x
            }
            guard let v = Self.fromDouble(d, on) else { return false }
            r = v
        case .floatInt2Float:
            guard let v = Self.fromDouble(Double(Int64(truncatingIfNeeded: Self.sx(a, n))), on) else { return false }
            r = v
        case .floatTrunc:
            guard let x = Self.toDouble(a, n) else { return false }
            let lim = Double(sign: .plus, exponent: 8 * on - 1, significand: 1)
            r = x.isNaN || x >= lim || x < -lim ? UInt128(bitPattern: Int128(on == 8 ? Int64.min : Int64(Int32.min))) : UInt128(bitPattern: Int128(Int64(x)))
        default:
            return false
        }
        return write(o, Self.bytes(r & Self.mask(on), on))
    }
}

private extension Float {
    func op(_ code: PcodeOpcode, _ y: Float) -> Float {
        switch code {
        case .floatAdd: self + y
        case .floatSub: self - y
        case .floatMult: self * y
        default: self / y
        }
    }
}

struct A64SplitMix {
    var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

// MARK: - malloc counting

/// Counts malloc/calloc/realloc calls (plain and typed) by wrapping every registered malloc
/// zone. Test-only, best effort: `installed` is false when the zones cannot be patched. The hooks
/// touch only raw memory (no Swift collections), so they are safe to re-enter.
enum AllocationCounter {
    typealias Malloc = @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, Int) -> UnsafeMutableRawPointer?
    typealias Calloc = @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, Int, Int) -> UnsafeMutableRawPointer?
    typealias Realloc = @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, UnsafeMutableRawPointer?, Int) -> UnsafeMutableRawPointer?
    typealias TMalloc = @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, Int, malloc_type_id_t) -> UnsafeMutableRawPointer?
    typealias TCalloc = @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, Int, Int, malloc_type_id_t) -> UnsafeMutableRawPointer?
    typealias TRealloc = @convention(c) (UnsafeMutablePointer<malloc_zone_t>?, UnsafeMutableRawPointer?, Int, malloc_type_id_t) -> UnsafeMutableRawPointer?

    struct Originals {
        var zone: UnsafeMutableRawPointer?
        var malloc: Malloc?, calloc: Calloc?, realloc: Realloc?
        var tmalloc: TMalloc?, tcalloc: TCalloc?, trealloc: TRealloc?
    }
    static let maxZones = 32
    nonisolated(unsafe) static let counter: UnsafeMutablePointer<Int> = {
        let p = UnsafeMutablePointer<Int>.allocate(capacity: 1); p.initialize(to: 0); return p
    }()
    nonisolated(unsafe) static let table: UnsafeMutablePointer<Originals> = {
        let p = UnsafeMutablePointer<Originals>.allocate(capacity: maxZones)
        p.initialize(repeating: Originals(), count: maxZones)
        return p
    }()

    @inline(__always) static func entry(_ z: UnsafeMutablePointer<malloc_zone_t>?) -> UnsafeMutablePointer<Originals> {
        let key = UnsafeMutableRawPointer(z)
        var i = 0
        while i < maxZones - 1 && table[i].zone != key { i += 1 }
        return table + i
    }

    static let installed: Bool = {
        var addresses: UnsafeMutablePointer<vm_address_t>?
        var count: UInt32 = 0
        guard malloc_get_all_zones(mach_task_self_, nil, &addresses, &count) == KERN_SUCCESS, let addresses else { return false }
        _ = counter; _ = table
        let page = UInt(getpagesize())
        var n = 0
        for i in 0..<Int(count) where n < maxZones - 1 {
            guard let zone = UnsafeMutablePointer<malloc_zone_t>(bitPattern: UInt(addresses[i])) else { continue }
            let start = UInt(bitPattern: zone) & ~(page - 1)
            guard mprotect(UnsafeMutableRawPointer(bitPattern: start), Int(page) * 2, PROT_READ | PROT_WRITE) == 0 else { continue }
            var o = Originals(zone: UnsafeMutableRawPointer(zone), malloc: zone.pointee.malloc, calloc: zone.pointee.calloc,
                              realloc: zone.pointee.realloc)
            if zone.pointee.version >= 16 {
                o.tmalloc = zone.pointee.malloc_type_malloc
                o.tcalloc = zone.pointee.malloc_type_calloc
                o.trealloc = zone.pointee.malloc_type_realloc
            }
            table[n] = o
            n += 1
            if o.malloc != nil { zone.pointee.malloc = { z, s in AllocationCounter.counter.pointee &+= 1; return AllocationCounter.entry(z).pointee.malloc!(z, s) } }
            if o.calloc != nil { zone.pointee.calloc = { z, c, s in AllocationCounter.counter.pointee &+= 1; return AllocationCounter.entry(z).pointee.calloc!(z, c, s) } }
            if o.realloc != nil { zone.pointee.realloc = { z, p, s in AllocationCounter.counter.pointee &+= 1; return AllocationCounter.entry(z).pointee.realloc!(z, p, s) } }
            if o.tmalloc != nil { zone.pointee.malloc_type_malloc = { z, s, t in AllocationCounter.counter.pointee &+= 1; return AllocationCounter.entry(z).pointee.tmalloc!(z, s, t) } }
            if o.tcalloc != nil { zone.pointee.malloc_type_calloc = { z, c, s, t in AllocationCounter.counter.pointee &+= 1; return AllocationCounter.entry(z).pointee.tcalloc!(z, c, s, t) } }
            if o.trealloc != nil { zone.pointee.malloc_type_realloc = { z, p, s, t in AllocationCounter.counter.pointee &+= 1; return AllocationCounter.entry(z).pointee.trealloc!(z, p, s, t) } }
        }
        return n > 0
    }()
    static var count: Int { _ = installed; return counter.pointee }
}

extension NativeAArch64Tests {
    @Test func allocationProbe() throws {
        guard ProcessInfo.processInfo.environment["A64_PROBE"] != nil else { return }
        let img = try Self.image("/bin/ls")
        let e = try Self.engine(img)
        let regs = try #require(AArch64Registers(engine: e))
        for w: UInt32 in [0xaa0003f3, 0x910243fd, 0xb9400014, 0x94000084, 0xa9046ffc, 0x7100053f, 0xd503237f] {
            _ = AArch64InstructionSource.decode(w, at: 0x1000, registers: regs)
            let c0 = AllocationCounter.count
            for _ in 0..<1000 { _ = AArch64InstructionSource.decode(w, at: 0x1000, registers: regs) }
            let c1 = AllocationCounter.count
            let ops = AArch64InstructionSource.decode(w, at: 0x1000, registers: regs)?.pcode.count ?? -1
            Swift.print(String(format: "%08x", w), "ops", ops, "allocs/insn", Double(c1 - c0) / 1000)
        }
    }
}

extension NativeAArch64Tests {
    /// Pseudocode with every p-code temporary renamed to `tmp`: their names are unique-space
    /// offsets, which SLEIGH assigns per constructor and the native lifter per instruction bank.
    static func normalizedTemps(_ text: String) -> String {
        text.replacing(/\bt[0-9a-f]+\b/) { _ in "tmp" }
    }

    /// Additionally drops variable numbers and C casts. SLEIGH reuses a constructor's temps across
    /// instructions, so the dataflow passes sometimes re-read a value through a wider register
    /// (`(uint32_t)(uint64_t)x`) where the native temps still hold it; numbering follows from that.
    static func normalizedEquivalent(_ text: String) -> String {
        normalizedTemps(text)
            .replacing(/\b([a-z]+Var)[0-9]+\b/) { $0.output.1 + "N" }
            .replacing(/\((?:u?int[0-9]+_t|float|double|bool|char)\s*\**\)/) { _ in "" }
    }

    /// The native decompiler's output with native AArch64 lifting matches its output with the
    /// SLEIGH-only source for every function of /bin/ls (exactly modulo temporaries for most;
    /// modulo redundant casts and variable numbering for all).
    @Test func decompilerOutputUnchanged() throws {
        let p = try EngineTests.analysed()
        let native = NativeBackend(program: p)
        let sleigh = NativeBackend(program: p)
        sleigh.nativeAArch64 = false
        var differing: [String] = [], inexact: [String] = []
        let fns = p.functions().filter { $0.kind == .normal }
        var shown = 0
        for f in fns {
            let x = try native.decompile(function: f.address, options: .init())
            let y = try sleigh.decompile(function: f.address, options: .init())
            if Self.normalizedTemps(x.text) != Self.normalizedTemps(y.text) { inexact.append(x.name) }
            let a = Self.normalizedEquivalent(x.text), b = Self.normalizedEquivalent(y.text)
            if a != b || x.warnings != y.warnings {
                differing.append(x.name)
                if shown < 6 {
                    shown += 1
                    let la = a.split(separator: "\n", omittingEmptySubsequences: false), lb = b.split(separator: "\n", omittingEmptySubsequences: false)
                    for i in 0..<max(la.count, lb.count) where i >= la.count || i >= lb.count || la[i] != lb[i] {
                        Swift.print("\(x.name):\(i)\n  native: \(i < la.count ? la[i] : "-")\n  sleigh: \(i < lb.count ? lb[i] : "-")")
                        break
                    }
                }
            }
        }
        Swift.print("decompiler output: \(fns.count) functions, \(fns.count - inexact.count) identical modulo temps (others: \(inexact.prefix(10))), \(differing.count) differ beyond casts/numbering: \(differing.prefix(20))")
        #expect(differing.isEmpty)
    }
}

extension NativeAArch64Tests {
    @Test func dumpFunction() throws {
        guard let name = ProcessInfo.processInfo.environment["A64_DUMP"], let dir = ProcessInfo.processInfo.environment["A64_DUMP_DIR"] else { return }
        let p = try EngineTests.analysed()
        let native = NativeBackend(program: p)
        let sleigh = NativeBackend(program: p)
        sleigh.nativeAArch64 = false
        let a = try #require(p.resolve(name))
        let x = try native.decompile(function: a, options: .init(includeIR: true))
        let y = try sleigh.decompile(function: a, options: .init(includeIR: true))
        try (x.text + "\n----\n" + (x.ir ?? "")).write(toFile: dir + "/native.txt", atomically: true, encoding: .utf8)
        try (y.text + "\n----\n" + (y.ir ?? "")).write(toFile: dir + "/sleigh.txt", atomically: true, encoding: .utf8)
    }
}
