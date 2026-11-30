import Testing
import Foundation
import Synchronization
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler

/// Instructions with internal p-code branches (AArch64 csel/csinc/cset/ccmp/fcsel, x86 cmov):
/// the lifter flattens them into straight-line p-code with SELECT, so they stay native and read
/// as `c ? a : b` / `&&`.
@Suite(.serialized) struct NativeInternalBranchTests {
    static let source = """
    extern int ext(int);
    __attribute__((noinline)) long pick(long a, long b, long c) { return a < b ? c : b; }
    __attribute__((noinline)) int eq5(int a) { return a == 5; }
    __attribute__((noinline)) int both(int a, int b) { return a == 3 && b == 7; }
    __attribute__((noinline)) long bump(long a, long b) { return a > b ? a + 1 : a; }
    __attribute__((noinline)) int either(unsigned a, unsigned b) { if (a > 10 || b < 3) return ext(a); return 2; }
    int ext(int x) { return x * 3; }
    int main(int argc, char **argv) {
        return (int)pick(argc, 2, 3) + eq5(argc) + both(argc, 1) + (int)bump(argc, 4) + either(argc, 2);
    }
    """

    static let cache = Mutex<Program?>(nil)

    /// The fixture, built (clang -O2, arm64) on first use.
    static func program() throws -> Program {
        if let p = cache.withLock({ $0 }) { return p }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-ib-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let c = dir.appendingPathComponent("t.c"), bin = dir.appendingPathComponent("t")
        try source.write(to: c, atomically: true, encoding: .utf8)
        try DiffTests.run("/usr/bin/xcrun", ["clang", "-O2", "-arch", "arm64", "-o", bin.path, c.path])
        let p = try DiffTests.analysed(bin.path)
        cache.withLock { $0 = p }
        return p
    }

    static func native(_ name: String) throws -> (text: String, reason: NativeFallbackReason?) {
        let p = try Self.program()
        let a = try #require(p.resolve(name) ?? p.resolve("_" + name))
        let (out, reason) = try NativeBackend(program: p).decompileAssessed(function: a, options: .init())
        print("--- \(name) (\(reason?.rawValue ?? "native"))\n\(out.text)")
        return (out.text, reason)
    }

    static func clean(_ text: String) {
        for noise in ["SELECT", "unresolved conditional branch", "p-code relative branch", "tmpZR", "tmpCY", "goto"] {
            #expect(!text.contains(noise), "prints \(noise)")
        }
    }

    @Test func cselIsTernary() throws {
        let (t, r) = try Self.native("pick")
        #expect(r == nil)
        Self.clean(t)
        #expect(t.contains(" ? "))
    }

    @Test func csetIsComparison() throws {
        let (t, r) = try Self.native("eq5")
        #expect(r == nil)
        Self.clean(t)
        #expect(t.contains("== 5"))
    }

    @Test func ccmpIsConjunction() throws {
        let (t, r) = try Self.native("both")
        #expect(r == nil)
        Self.clean(t)
        #expect(t.contains("== 3"))
        #expect(t.contains("== 7"))
        #expect(t.contains("&&") || t.contains("||"))
    }

    @Test func cincAndBranchOnCcmp() throws {
        for name in ["bump", "either"] {
            let (t, r) = try Self.native(name)
            #expect(r == nil, "\(name)")
            Self.clean(t)
        }
    }

    /// Every instruction of /bin/ls whose p-code (SLEIGH's and the native lifter's) branches
    /// inside itself flattens, and the flat p-code computes the same registers, memory and
    /// events on random machine states.
    @Test func flatteningIsExact() throws {
        let img = try NativeAArch64Tests.image("/bin/ls")
        let e = try NativeAArch64Tests.engine(img)
        let regs = try #require(AArch64Registers(engine: e))
        let src = AArch64InstructionSource(image: img, registers: regs)
        var checked = 0, failed: [String] = [], mismatches: [String] = []
        func strip(_ r: PcodeInterpreter.Result, _ ft: UInt64) -> PcodeInterpreter.Result {
            var r = r
            if r.events.last == "branch \(String(ft, radix: 16))" { r.events.removeLast() }
            return r
        }
        for range in NativeAArch64Tests.codeRanges(img) {
            var a = range.lowerBound
            while a < range.upperBound {
                defer { a += 4 }
                let ft = a + 4
                for insn in [e.decode(at: a, text: true, pcode: true), src.instruction(at: a)].compactMap({ $0 }) {
                    guard NPredication.hasInternalBranch(insn.pcode, fallthrough: ft, constSpace: regs.constSpace) else { continue }
                    guard let flat = NPredication.flatten(insn.pcode, fallthrough: ft, constSpace: regs.constSpace,
                                                         tempSpace: regs.uniqueSpace) else {
                        failed.append(String(a, radix: 16)); continue
                    }
                    #expect(!flat.contains { ($0.opcode == .branch || $0.opcode == .cbranch) && $0.inputs[0].space == regs.constSpace })
                    checked += 1
                    for seed in 0..<12 {
                        guard let x = PcodeInterpreter.run(insn.pcode, seed: UInt64(seed), regs: regs),
                              let y = PcodeInterpreter.run(flat, seed: UInt64(seed), regs: regs) else { continue }
                        if let d = strip(x, ft).difference(strip(y, ft), seed: UInt64(seed), regs: regs) {
                            mismatches.append("\(String(a, radix: 16)) \(insn.mnemonic): \(d)"); break
                        }
                    }
                }
            }
        }
        print("flattened \(checked) internal-branch instructions, \(failed.count) not flattenable, \(mismatches.count) mismatches")
        #expect(checked > 100)
        #expect(failed.isEmpty, "\(failed.prefix(5))")
        #expect(mismatches.isEmpty, "\(mismatches.prefix(5))")
    }

    /// /bin/ls (arm64e, x86_64): no function needs Ghidra for internal branches (arm64e: 18 did).
    @Test func lsHasNoInternalBranchFallbacks() throws {
        for (label, p) in [("arm64e", NativeAutoTests.arm), ("x86_64", NativeDataflowTests.x86)] {
            let p = try #require(p)
            let native = NativeBackend(program: p)
            var byReason: [String: Int] = [:]
            for f in p.functions() where f.kind == .normal {
                let (out, reason) = try native.decompileAssessed(function: f.address, options: .init())
                byReason[reason?.rawValue ?? "native", default: 0] += 1
                if reason == nil { #expect(!out.text.contains("SELECT(")) }
            }
            print("native /bin/ls \(label): \(byReason.sorted { $0.key < $1.key })")
            #expect(byReason[NativeFallbackReason.internalBranch.rawValue] == nil)
        }
    }
}
