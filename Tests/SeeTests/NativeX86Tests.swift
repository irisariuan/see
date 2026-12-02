import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeSleigh
@testable import SeeLoaders

/// Native x86-64: SLEIGH p-code with x86 rewrites (rep string ops, cmpxchg, bsf/bsr), SysV
/// calls, flags reused across blocks, conditional tail calls, `div` on rdx:rax, late spills
/// and jump tables, checked on the x86_64 slices of /bin/ls and dyld against Ghidra.
@Suite(.serialized) struct NativeX86Tests {
    static let ls: Program? = NativeDataflowTests.x86
    static let dyld: Program? = try? EngineTests.analysed("/usr/lib/dyld", arch: .x86_64)

    // MARK: p-code rewrites (shapes as SLEIGH x86-64 emits them)

    static var arch: NArch {
        var a = NArch(languageID: "x86:LE:64:default:gcc", pointerSize: 8, constSpace: 0, registerSpace: 4, tempSpace: 2, ramSpace: 3)
        a.stackPointer = Varnode(space: 4, offset: 0x20, size: 8)
        return a
    }
    static func reg(_ off: UInt64, _ size: Int32 = 8) -> Varnode { Varnode(space: 4, offset: off, size: size) }
    static func t(_ off: UInt64, _ size: Int32 = 8) -> Varnode { Varnode(space: 2, offset: off, size: size) }
    static func k(_ v: UInt64, _ size: Int32 = 8) -> Varnode { Varnode(space: 0, offset: v, size: size) }
    static func op(_ o: PcodeOpcode, _ out: Varnode?, _ ins: [Varnode]) -> PcodeOp { PcodeOp(opcode: o, output: out, inputs: ins) }
    static let ramID = k(0x7700, 8)
    static let rcx = reg(0x8), rsi = reg(0x30), rdi = reg(0x38), df = reg(0x20a, 1)

    /// One rep iteration's pointer update: `t = r; r = r + 1 - 2 * DF`.
    static func step(_ r: Varnode, _ base: UInt64) -> [PcodeOp] {
        [op(.copy, t(base), [r]), op(.intAdd, t(base + 0x100), [r, k(1)]), op(.intZext, t(base + 0x200), [df]),
         op(.intMult, t(base + 0x300), [k(2), t(base + 0x200)]), op(.intSub, r, [t(base + 0x100), t(base + 0x300)])]
    }

    static func repPcode(movs: Bool, at a: Address) -> [PcodeOp] {
        var p = [op(.intEqual, t(0x26800, 1), [rcx, k(0)]),
                 op(.cbranch, nil, [Varnode(space: 3, offset: a + 2, size: 8), t(0x26800, 1)]),
                 op(.intSub, rcx, [rcx, k(1)])]
        p += step(rdi, 0x22200)
        if movs {
            p += step(rsi, 0x20a00)
            p += [op(.load, t(0x20f00, 1), [ramID, t(0x20a00)]), op(.copy, t(0x22700, 1), [t(0x20f00, 1)])]
        } else {
            p += [op(.copy, t(0x22700, 1), [reg(0, 1)])]
        }
        p += [op(.store, nil, [ramID, t(0x22200), t(0x22700, 1)]), op(.branch, nil, [Varnode(space: 3, offset: a, size: 8)])]
        return p
    }

    @Test func repMovsAndStosBecomeMemcpyAndMemset() throws {
        let a: Address = 0x1000
        for movs in [true, false] {
            let p = Self.repPcode(movs: movs, at: a)
            #expect(NPredication.hasInternalBranch(p, fallthrough: a + 2, constSpace: 0))
            let r = try #require(NX86Pcode.rewrite(p, address: a, fallthrough: a + 2, arch: Self.arch))
            #expect(!r.contains { $0.opcode == .branch || $0.opcode == .cbranch || $0.opcode == .store })
            let call = try #require(r.first { $0.opcode == .callother })
            #expect(call.inputs[0].offset == (movs ? NX86Pcode.memcpyOp : NX86Pcode.memsetOp))
            #expect(call.inputs[1] == Self.rdi)
            #expect(call.inputs[2] == (movs ? Self.rsi : Self.reg(0, 1)))
            #expect(call.inputs[3] == Self.rcx)
            #expect(r.last == Self.op(.copy, Self.rcx, [Self.k(0)]))   // rcx = 0 afterwards
            #expect(r.contains { $0.opcode == .intAdd && $0.output == Self.rdi })
        }
        // A rep that is not a string move (no store) is left alone.
        let notRep = Self.repPcode(movs: true, at: a).filter { $0.opcode != .store }
        #expect(NX86Pcode.rewrite(notRep, address: a, fallthrough: a + 2, arch: Self.arch) == nil)
        // Only for x86.
        var arm = Self.arch
        arm.languageID = "AARCH64:LE:64:v8A"
        #expect(NX86Pcode.rewrite(Self.repPcode(movs: true, at: a), address: a, fallthrough: a + 2, arch: arm) == nil)
    }

    @Test func wideRepStoresUseStosIntrinsicsAndScaleTheCount() throws {
        let a: Address = 0x2000
        var p = Self.repPcode(movs: false, at: a)
        p = p.map { o in
            var o = o
            if o.output == Self.t(0x22700, 1) { o.output = Self.t(0x22700, 8); o.inputs = [Self.reg(0)] }
            if o.opcode == .store { o.inputs[2] = Self.t(0x22700, 8) }
            return o
        }
        let r = try #require(NX86Pcode.rewrite(p, address: a, fallthrough: a + 2, arch: Self.arch))
        let call = try #require(r.first { $0.opcode == .callother })
        #expect(call.inputs[0].offset == NX86Pcode.stosqOp)
        #expect(call.inputs[2] == Self.reg(0))
        #expect(r.contains { $0.opcode == .intMult && $0.inputs == [Self.rcx, Self.k(8)] })
    }

    @Test func lockCmpxchgBecomesCompareAndSwap() throws {
        // lock cmpxchg dword ptr [rcx], edx
        let eax = Self.reg(0, 4), edx = Self.reg(0x10, 4)
        let p: [PcodeOp] = [
            Self.op(.callother, nil, [Self.k(0x11, 4)]),
            Self.op(.load, Self.t(0xd300, 4), [Self.ramID, Self.rcx]),
            Self.op(.copy, Self.t(0x19ab00, 4), [Self.t(0xd300, 4)]),
            Self.op(.intLess, Self.reg(0x200, 1), [eax, Self.t(0x19ab00, 4)]),
            Self.op(.intSBorrow, Self.reg(0x20b, 1), [eax, Self.t(0x19ab00, 4)]),
            Self.op(.intSub, Self.t(0x19ad00, 4), [eax, Self.t(0x19ab00, 4)]),
            Self.op(.intSLess, Self.reg(0x207, 1), [Self.t(0x19ad00, 4), Self.k(0, 4)]),
            Self.op(.intEqual, Self.reg(0x206, 1), [Self.t(0x19ad00, 4), Self.k(0, 4)]),
            Self.op(.cbranch, nil, [Self.k(4, 4), Self.reg(0x206, 1)]),
            Self.op(.copy, eax, [Self.t(0x19ab00, 4)]),
            Self.op(.intZext, Self.reg(0), [eax]),
            Self.op(.branch, nil, [Self.k(3, 4)]),
            Self.op(.copy, Self.t(0xd300, 4), [edx]),
            Self.op(.store, nil, [Self.ramID, Self.rcx, Self.t(0xd300, 4)]),
            Self.op(.callother, nil, [Self.k(0x12, 4)]),
        ]
        #expect(NPredication.flatten(p, fallthrough: 0x1004, constSpace: 0, tempSpace: 2) == nil)
        let r = try #require(NX86Pcode.rewrite(p, address: 0x1000, fallthrough: 0x1004, arch: Self.arch))
        #expect(!r.contains { $0.opcode == .branch || $0.opcode == .cbranch || $0.opcode == .store || $0.opcode == .load })
        let cas = try #require(r.firstIndex { $0.opcode == .callother })
        #expect(r[cas].inputs[0].offset == NX86Pcode.casOp)
        #expect(r[cas].output == Self.t(0xd300, 4))
        #expect(Array(r[cas].inputs[1...2]) == [Self.rcx, eax])
        // The new value is computed from edx before the exchange; flags and eax = old after it.
        #expect(r[..<cas].contains { $0.opcode == .copy && $0.inputs == [edx] })
        #expect(r[(cas + 1)...].contains { $0.opcode == .intEqual && $0.output == Self.reg(0x206, 1) })
        #expect(r[(cas + 1)...].contains { $0.opcode == .copy && $0.output == eax })
        #expect(!r.contains { $0.opcode == .callother && $0.inputs[0].offset == 0x11 })
    }

    @Test func bitScanBecomesCountTrailingZeros() throws {
        // bsf eax, esi
        let esi = Self.reg(0x30, 4), eax = Self.reg(0, 4)
        let p: [PcodeOp] = [
            Self.op(.copy, Self.t(0x63c00, 4), [Self.k(0, 4)]),
            Self.op(.intEqual, Self.reg(0x206, 1), [esi, Self.k(0, 4)]),
            Self.op(.intEqual, Self.t(0x63e00, 1), [Self.reg(0x206, 1), Self.k(1, 1)]),
            Self.op(.cbranch, nil, [Self.k(7, 4), Self.t(0x63e00, 1)]),
            Self.op(.intRight, Self.t(0x63f00, 4), [esi, Self.t(0x63c00, 4)]),
            Self.op(.intAnd, Self.t(0x64000, 4), [Self.t(0x63f00, 4), Self.k(1, 4)]),
            Self.op(.intNotEqual, Self.t(0x64100, 1), [Self.t(0x64000, 4), Self.k(0, 4)]),
            Self.op(.cbranch, nil, [Self.k(3, 4), Self.t(0x64100, 1)]),
            Self.op(.intAdd, Self.t(0x63c00, 4), [Self.t(0x63c00, 4), Self.k(1, 4)]),
            Self.op(.branch, nil, [Self.k(0xfffffffb, 4)]),
            Self.op(.copy, eax, [Self.t(0x63c00, 4)]),
            Self.op(.intZext, Self.reg(0), [eax]),
        ]
        let r = try #require(NX86Pcode.rewrite(p, address: 0x1000, fallthrough: 0x1003, arch: Self.arch))
        #expect(r.count == 4)
        #expect(r[0] == Self.op(.intEqual, Self.reg(0x206, 1), [esi, Self.k(0, 4)]))
        #expect(r[1].opcode == .callother && r[1].inputs == [Self.k(NX86Pcode.ctzOp, 4), esi] && r[1].output == Self.t(0x63c00, 4))
        #expect(Array(r[2...]) == Array(p[10...]))

        // bsr: counts down from 31 → 31 - clz.
        var q = p
        q[0] = Self.op(.copy, Self.t(0x63c00, 4), [Self.k(31, 4)])
        q[8] = Self.op(.intSub, Self.t(0x63c00, 4), [Self.t(0x63c00, 4), Self.k(1, 4)])
        let s = try #require(NX86Pcode.rewrite(q, address: 0x1000, fallthrough: 0x1003, arch: Self.arch))
        #expect(s.contains { $0.opcode == .callother && $0.inputs.first == Self.k(NX86Pcode.clzOp, 4) })
        #expect(s.contains { $0.opcode == .intSub && $0.inputs.first == Self.k(31, 4) })
    }

    // MARK: /bin/ls x86_64

    static func native(_ p: Program, _ a: Address) throws -> String {
        try Decompiler(program: p).decompile(a, backend: "native").text
    }

    /// Function by (demangled) name, for binaries whose addresses move between OS builds.
    static func named(_ p: Program, _ s: String) -> Address? {
        p.functions().first { p.name(at: $0.address)?.contains(s) == true }?.address
    }

    @Test func lsCompareFunctionReadsLikeGhidra() throws {
        let p = try #require(Self.ls)
        // ls's sort comparator: cmp/jg/jge on loaded fields, then a cmov-selected strcoll tail call.
        let f = try #require(p.functions().first { f in
            guard let t = try? Self.native(p, f.address) else { return false }
            return t.contains("strcoll(") && t.contains("if (") && f.instructionCount < 40
        })
        let text = try Self.native(p, f.address)
        print(text)
        #expect(!text.contains("SBORROW"))                 // jge after jg reads the compared values
        #expect(text.contains("(int64_t)") && text.contains(" < "))
        let call = try #require(text.split(separator: "\n").first { $0.contains("strcoll(") })
        #expect(call.filter { $0 == "," }.count == 1, "\(call)")   // strcoll(a, b): no scratch rdx/rcx/r8
    }

    @Test func lsDivisionOnRdxRaxIsSixtyFourBit() throws {
        let p = try #require(Self.ls)
        var found = false
        for f in p.functions() where f.kind == .normal {
            let text = try Self.native(p, f.address)
            guard text.contains("printf(") && text.contains(" % ") else { continue }
            found = true
            for l in text.split(separator: "\n") where l.contains(" % ") || l.contains(" / ") {
                #expect(!l.contains("uint128_t") && !l.contains("auVar"), "\(l)")
            }
        }
        #expect(found)
    }

    @Test func xorZeroIdiomIsOneZeroWrite() throws {
        let lanes = (0..<4).map { Self.reg(0x1200 + UInt64($0) * 4, 4) }
        let p = lanes.map { Self.op(.intXor, $0, [$0, $0]) }
        #expect(NX86Pcode.zeroIdiom(p, arch: Self.arch) == [Self.op(.copy, Self.reg(0x1200, 16), [Self.k(0, 16)])])
        // xor of two different registers is not a zeroing.
        var q = p
        q[1].inputs[1] = lanes[2]
        #expect(NX86Pcode.zeroIdiom(q, arch: Self.arch) == nil)
        // ls: `xorps xmm0, xmm0; movaps [rbp-x], xmm0` stores a zero, not an unassigned register.
        let ls = try #require(Self.ls)
        for f in ls.functions() where f.kind == .normal {
            let text = try Self.native(ls, f.address)
            let lines = text.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            for l in lines where l.hasPrefix("auVar") && l.contains(" = auVar") && !l.contains(" ", after: " = ") {
                let src = String(l.split(separator: " = ")[1].dropLast())
                #expect(lines.contains { $0.hasPrefix(src + " = ") }, "\(l) in \(f.address.hex)")
            }
        }
    }

    @Test func lsHasNoUndefinedRegisterSpills() throws {
        let p = try #require(Self.ls)
        for f in p.functions() where f.kind == .normal {
            let text = try Self.native(p, f.address)
            // `push rax` for alignment / shrink-wrapped `push rbp` would print as `local_N = uVarM;`
            // with uVarM never assigned.
            let lines = text.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            for l in lines where l.hasPrefix("local_") {
                let parts = l.dropLast().components(separatedBy: " = ")
                guard parts.count == 2, parts[1].hasPrefix("uVar"), !parts[1].contains(" ") else { continue }
                let v = parts[1]
                #expect(lines.contains { $0.hasPrefix(v + " = ") } || text.contains(" " + v + ")") || text.contains("(" + v),
                        "\(l) reads an unassigned register in \(f.address.hex)")
            }
        }
    }

    /// Native coverage: every normal function of /bin/ls and dyld (x86_64) decompiles natively
    /// without a fallback reason, apart from a few jump tables in dyld.
    @Test func nativeCoverage() throws {
        for (label, p) in [("/bin/ls", Self.ls), ("dyld", Self.dyld)] {
            let p = try #require(p)
            let native = NativeBackend(program: p)
            var counts: [String: Int] = [:]
            var total = 0
            for f in p.functions() where f.kind == .normal {
                total += 1
                let (out, reason) = try native.decompileAssessed(function: f.address, options: .init())
                counts[reason?.rawValue ?? "native", default: 0] += 1
                if reason == nil {
                    #expect(!out.text.contains("unresolved conditional branch"), "\(f.address.hex)")
                    #expect(!out.text.contains("p-code relative branch"), "\(f.address.hex)")
                }
            }
            let share = Double(counts["native"] ?? 0) / Double(max(total, 1))
            print("x86_64 native coverage \(label): \(String(format: "%.2f", share * 100))% of \(total): \(counts.sorted { $0.key < $1.key })")
            #expect(counts["internal_branch"] == nil)
            #expect(counts["undecodable"] == nil)
            #expect(counts["architecture"] == nil)
            #expect(share >= (label == "/bin/ls" ? 1.0 : 0.99))
        }
    }

    // MARK: dyld x86_64

    @Test func dyldAtomicsAndConditionalTailCalls() throws {
        let p = try #require(Self.dyld)
        let cas = try #require(Self.named(p, "OSAtomicCompareAndSwapPtrBarrier"))
        let text = try Self.native(p, cas)
        print(text)
        #expect(text.contains("__sync_val_compare_and_swap(param_3, "))
        #expect(!text.contains("LOCK()"))

        // `sub; jnc other_function`: a conditional tail call, not an unresolved branch.
        let end = try #require(Self.named(p, "CString::endsubstr"))
        let e = try Self.native(p, end)
        print(e)
        #expect(!e.contains("unresolved"))
        #expect(e.contains("CString::substr"))
        #expect(!e.contains("local_8 = "))   // shrink-wrapped `push rbp` before the cold call
    }

    @Test func dyldBitScanAndAutoFallsBackOnlyWithAReason() throws {
        let p = try #require(Self.dyld)
        let d = Decompiler(program: p)
        var ctz = 0
        for f in p.functions() where f.kind == .normal {
            let out = try d.decompile(f.address, backend: "auto")
            if out.backend == "native" {
                if out.text.contains("__builtin_ctz") { ctz += 1 }
            } else {
                #expect(out.warnings.first?.hasPrefix("Decompiled with Ghidra: the native decompiler ") == true)
            }
        }
        #expect(ctz > 0)
    }

    /// Lists the instructions whose p-code still cannot be flattened (development aid).
    @Test(.enabled(if: ProcessInfo.processInfo.environment["SEE_X86_SURVEY"] != nil))
    func survey() throws {
        for path in ["/usr/lib/dyld", "/bin/ksh", "/usr/bin/vim"] {
            let p = try EngineTests.analysed(path, arch: .x86_64)
            var hist: [String: Int] = [:]
            try p.engines.withEngine { e in
                let c = e.spaces.first { $0.kind == .constant }?.index ?? 0
                let t = e.spaces.first { $0.name == "unique" }?.index ?? 0
                var arch = Self.arch
                arch.constSpace = c
                arch.tempSpace = t
                arch.registerSpace = e.spaces.first { $0.name == "register" }?.index ?? 4
                arch.ramSpace = e.codeSpace
                for f in p.functions() where f.kind == .normal {
                    for b in f.blocks {
                        for a in b.instructionAddresses {
                            guard let i = e.decode(at: a, text: true, pcode: true) else { hist["<undecodable>", default: 0] += 1; continue }
                            let ft = a &+ UInt64(i.length)
                            if NPredication.hasInternalBranch(i.pcode, fallthrough: ft, constSpace: c),
                               NX86Pcode.rewrite(i.pcode, address: a, fallthrough: ft, arch: arch) == nil,
                               NPredication.flatten(i.pcode, fallthrough: ft, constSpace: c, tempSpace: t) == nil {
                                hist[i.mnemonic, default: 0] += 1
                            }
                        }
                    }
                }
            }
            print("survey \(path): \(hist.sorted { $0.value > $1.value })")
        }
    }
}

private extension String {
    /// Whether `c` occurs after the first `marker`.
    func contains(_ c: Character, after marker: String) -> Bool {
        guard let r = range(of: marker) else { return false }
        return self[r.upperBound...].contains(c)
    }
}
