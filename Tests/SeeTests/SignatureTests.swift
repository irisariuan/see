import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeSignatures
@testable import SeeTools

/// Function signatures: masking, database, create/apply round trips and the tool layer.
/// Fixtures are two tiny C programs that statically link the same "library" object; one is
/// stripped. They are compiled with `xcrun clang` at test time for arm64 and x86_64.
@Suite(.serialized) struct SignatureTests {
    static let libSource = """
    #include <stdio.h>
    #include <string.h>
    #include <stdlib.h>
    static int table[64];
    const char *greeting = "hello %d\\n";
    int lib_checksum(const unsigned char *p, int n) { int s = 0; for (int i = 0; i < n; i++) s = (s * 31) ^ p[i]; return s; }
    int lib_fill(int seed) { for (int i = 0; i < 64; i++) table[i] = seed * i + 7; return table[seed & 63]; }
    void lib_greet(int x) { printf(greeting, lib_fill(x)); }
    char *lib_dup_upper(const char *s) { size_t n = strlen(s); char *o = malloc(n + 1); for (size_t i = 0; i <= n; i++) o[i] = (s[i] >= 'a' && s[i] <= 'z') ? s[i] - 32 : s[i]; return o; }
    int lib_sum3(int a, int b, int c) { int r = a + b * 2 + c * 3; if (r > 1000) r = lib_checksum((const unsigned char*)&r, 4); return r; }
    long lib_fib(int n) { long a = 0, b = 1; while (n-- > 0) { long t = a + b; a = b; b = t; } return a; }
    int lib_compare(const void *a, const void *b) { return *(const int*)a - *(const int*)b; }
    void lib_sort(int *v, int n) { qsort(v, n, sizeof(int), lib_compare); }
    int lib_max(int *v, int n) { int m = v[0]; for (int i = 1; i < n; i++) if (v[i] > m) m = v[i]; return m; }
    int lib_min(int *v, int n) { int m = v[0]; for (int i = 1; i < n; i++) if (v[i] < m) m = v[i]; return m; }
    unsigned lib_hash_str(const char *s) { unsigned h = 5381; while (*s) h = h * 33 + (unsigned char)*s++; return h; }
    int lib_count_char(const char *s, char c) { int n = 0; for (; *s; s++) if (*s == c) n++; return n; }
    void lib_log(const char *tag, int v) { fprintf(stderr, "[%s] %d (%u)\\n", tag, v, lib_hash_str(tag)); }
    int lib_driver(int x) { int v[8]; for (int i = 0; i < 8; i++) v[i] = lib_sum3(x, i, x ^ i); lib_sort(v, 8); lib_log("drv", x); return lib_max(v, 8) - lib_min(v, 8) + (int)lib_fib(x & 15); }
    """
    static let mainA = """
    #include <stdio.h>
    int lib_driver(int); void lib_greet(int); char *lib_dup_upper(const char *); int lib_count_char(const char *, char);
    int main(int argc, char **argv) { lib_greet(argc); printf("%s %d %d\\n", lib_dup_upper(argv[0]), lib_driver(argc), lib_count_char(argv[0], '/')); return 0; }
    """
    static let mainB = """
    #include <stdio.h>
    #include <stdlib.h>
    int lib_driver(int); void lib_greet(int); int lib_checksum(const unsigned char *, int); int lib_count_char(const char *, char);
    static int helper_b(int z) { int k = 0; for (int i = 0; i < z; i++) k += i * i; return k; }
    int other_stuff(int q) { return helper_b(q) * 3 + q + lib_count_char("a/b/c", '/'); }
    int main(int argc, char **argv) { puts("program b"); lib_greet(argc + 1); return lib_driver(other_stuff(argc)) + lib_checksum((const unsigned char*)argv[0], 3); }
    """
    /// Library functions big enough to get a signature (lib_compare is below the threshold).
    static let libFunctions: Set<String> = ["lib_checksum", "lib_fill", "lib_greet", "lib_dup_upper", "lib_sum3", "lib_fib",
                                            "lib_sort", "lib_max", "lib_min", "lib_hash_str", "lib_count_char", "lib_log", "lib_driver"]

    struct Fixture { let a: URL; let b: URL; let bStripped: URL; let dir: URL }

    static let fixtureDir: URL = {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("see-sigs-\(ProcessInfo.processInfo.processIdentifier)")
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }()

    @discardableResult
    static func run(_ args: [String]) throws -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = args
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        return p.terminationStatus
    }

    static func fixture(_ arch: String) throws -> Fixture {
        let d = fixtureDir
        let a = d.appendingPathComponent("a_\(arch)"), b = d.appendingPathComponent("b_\(arch)")
        let bs = d.appendingPathComponent("b_\(arch)_stripped")
        if FileManager.default.fileExists(atPath: bs.path) { return Fixture(a: a, b: b, bStripped: bs, dir: d) }
        for (n, src) in [("lib.c", libSource), ("a.c", mainA), ("b.c", mainB)] {
            try src.write(to: d.appendingPathComponent(n), atomically: true, encoding: .utf8)
        }
        let lib = d.appendingPathComponent("lib_\(arch).o").path
        try #require(try run(["clang", "-arch", arch, "-O2", "-c", d.appendingPathComponent("lib.c").path, "-o", lib]) == 0)
        try #require(try run(["clang", "-arch", arch, "-O2", d.appendingPathComponent("a.c").path, lib, "-o", a.path]) == 0)
        try #require(try run(["clang", "-arch", arch, "-O2", d.appendingPathComponent("b.c").path, lib, "-o", b.path]) == 0)
        try FileManager.default.copyItem(at: b, to: bs)
        try run(["strip", bs.path])
        return Fixture(a: a, b: b, bStripped: bs, dir: d)
    }

    static func analysed(_ url: URL, arch: CPUArchitecture? = nil) throws -> Program {
        let img = try Loader.load(url: url, options: .init(architecture: arch))
        let p = Program(id: "t", image: img, url: url)
        Analyzer(program: p).run()
        return p
    }

    static func freshDB(_ name: String) throws -> SignatureDatabase {
        let url = fixtureDir.appendingPathComponent("\(name)-\(UUID().uuidString.prefix(8)).seesig")
        return try SignatureDatabase(url: url, create: true)
    }

    // MARK: Masking

    @Test func arm64MasksBranchCallAndPageFields() {
        var regs: UInt32 = 0
        func masked(_ w: UInt32) -> UInt32 { w & ~HashContext.arm64RelocationMask(w, adrpRegs: &regs) }
        // BL with different targets
        #expect(masked(0x9400_0010) == masked(0x9400_0200))
        // B.NE, CBZ, TBZ
        #expect(masked(0x5400_0081) == masked(0x54FF_FFE1))
        #expect(masked(0xB400_0040) == masked(0xB400_1000))
        #expect(masked(0x3600_0100) == masked(0x3607_FF00))
        // ADRP x8 then ADD x8, x8, #imm: both page and page offset masked
        regs = 0
        let adrp1 = masked(0x9000_0008), add1 = masked(0x9100_4108)   // add x8, x8, #0x10
        regs = 0
        let adrp2 = masked(0xB000_0028), add2 = masked(0x913F_C108)   // different page, add x8, x8, #0xff0
        #expect(adrp1 == adrp2)
        #expect(add1 == add2)
        // ADD on a register not loaded by ADRP keeps its immediate (not relocatable)
        regs = 0
        #expect(masked(0x9100_4020) != masked(0x9100_8020))            // add x0, x1, #0x10 vs #0x20
        // LDR (unsigned offset) from an ADRP page
        regs = 0
        _ = masked(0x9000_0009)                                       // adrp x9
        let l1 = masked(0xF940_0920)                                  // ldr x0, [x9, #0x10]
        _ = masked(0x9000_0009)
        let l2 = masked(0xF940_8520)                                  // ldr x0, [x9, #0x108]
        #expect(l1 == l2)
        // Plain arithmetic is untouched
        #expect(HashContext.arm64RelocationMask(0x8B02_0020, adrpRegs: &regs) == 0) // add x0, x1, x2
    }

    @Test(arguments: ["arm64", "x86_64"])
    func identicalCodeHashesIdenticallyAcrossBinaries(_ arch: String) throws {
        let fx = try Self.fixture(arch)
        let pa = try Self.analysed(fx.a), pb = try Self.analysed(fx.b)
        var matched = 0, compared = 0
        for name in Self.libFunctions {
            guard let fa = pa.resolve(name).flatMap(pa.function(at:)), let fb = pb.resolve(name).flatMap(pb.function(at:)) else { continue }
            #expect(fa.address != fb.address || arch == "none", "fixture should relocate \(name)")
            let ha = try #require(FunctionHasher.hash(pa, function: fa)), hb = try #require(FunctionHasher.hash(pb, function: fb))
            compared += 1
            if ha.fullHash == hb.fullHash && ha.specificHash == hb.specificHash { matched += 1 }
            else { Issue.record("\(arch) \(name): hashes differ (full \(ha.fullHashHex)/\(hb.fullHashHex), specific \(ha.specificHashHex)/\(hb.specificHashHex))") }
        }
        #expect(compared >= 10)
        #expect(matched == compared)
    }

    @Test func architecturesAreKeptApart() throws {
        let arm = try Self.fixture("arm64"), x86 = try Self.fixture("x86_64")
        let pa = try Self.analysed(arm.a), px = try Self.analysed(x86.a)
        #expect(SignatureArchitecture.family(.arm64e) == SignatureArchitecture.family(.arm64))
        let fa = try #require(pa.resolve("lib_driver").flatMap(pa.function(at:)))
        let fx = try #require(px.resolve("lib_driver").flatMap(px.function(at:)))
        let ha = try #require(FunctionHasher.hash(pa, function: fa)), hx = try #require(FunctionHasher.hash(px, function: fx))
        #expect(ha.fullHash != hx.fullHash)
        #expect(ha.calleeNames == hx.calleeNames, "callee names are architecture-neutral")
        // An x86-64 database does not match arm64 code.
        let db = try Self.freshDB("x86")
        SignatureCreator.create(programs: [px], database: db, options: .init(library: "fixture"))
        let pb = try Self.analysed(arm.bStripped)
        let r = SignatureMatcher.apply(program: pb, database: db, options: .init(dryRun: true))
        #expect(r.architecture == "arm64")
        #expect(r.matches.isEmpty)
    }

    // MARK: Create / apply round trip

    @Test(arguments: ["arm64", "x86_64"])
    func recoversNamesInStrippedBinary(_ arch: String) throws {
        let fx = try Self.fixture(arch)
        let pa = try Self.analysed(fx.a)
        let db = try Self.freshDB("lib-\(arch)")
        let created = SignatureCreator.create(programs: [pa], database: db, options: .init(library: "fixture", version: "1"))
        #expect(created.added >= 10)
        #expect(created.skippedSmall >= 1, "lib_compare is below the size threshold")

        // Ground truth: same addresses in the unstripped twin.
        let truthProgram = try Self.analysed(fx.b)
        var truth: [Address: String] = [:]
        for n in Self.libFunctions { if let a = truthProgram.resolve(n) { truth[a] = n } }

        let pb = try Self.analysed(fx.bStripped)
        #expect(pb.resolve("lib_driver") == nil, "stripped")
        let dry = SignatureMatcher.apply(program: pb, database: db, options: .init(dryRun: true))
        #expect(pb.signatureNames().isEmpty && pb.userNames().isEmpty, "dry run does not rename")
        let report = SignatureMatcher.apply(program: pb, database: db)
        #expect(report.applied == dry.applied)
        var correct = 0, wrong: [String] = []
        for m in report.matches where m.status == .applied {
            if truth[m.address] == m.name { correct += 1 } else { wrong.append("\(m.address.hex)=\(m.name) (truth \(truth[m.address] ?? "-"))") }
        }
        let present = truth.count
        print("[sigs] \(arch): recovered \(correct)/\(present) library functions, \(wrong.count) wrong, \(report.considered) unnamed considered")
        #expect(wrong.isEmpty, "\(wrong)")
        #expect(correct >= present - 1, "recovered \(correct) of \(present)")
        #expect(pb.resolve("lib_driver") != nil)
        // Program-specific code must not be named from the library.
        if let other = truthProgram.resolve("other_stuff") { #expect(pb.signatureNames()[other] == nil) }
        // Names land under their own symbol source, not as user renames.
        #expect(pb.userNames().isEmpty)
        if let a = pb.resolve("lib_driver") { #expect(pb.symbol(at: a)?.source == .signature) }

        // Undoable, one edit per rename.
        let before = pb.signatureNames().count
        #expect(pb.undo() != nil)
        #expect(pb.signatureNames().count == before - 1)
    }

    @Test func verificationModeMatchesNamedBinaryAgainstItself() throws {
        let fx = try Self.fixture("arm64")
        let pa = try Self.analysed(fx.a)
        let db = try Self.freshDB("self")
        let created = SignatureCreator.create(programs: [pa], database: db, options: .init(library: "self"))
        let r = SignatureMatcher.apply(program: pa, database: db, options: .init(onlyUnnamed: false, dryRun: true))
        let unchanged = r.matches.filter { $0.status == .unchanged }.count
        print("[sigs] self-match: \(unchanged)/\(created.signatures) named functions re-identified")
        #expect(unchanged == created.signatures)
        #expect(r.matches.allSatisfy { $0.status == .unchanged || $0.status == .nameInUse })
    }

    // MARK: Database

    @Test func ambiguityAndMerge() throws {
        let one = try Self.freshDB("one"), two = try Self.freshDB("two")
        func sig(_ n: String, _ fh: UInt64, _ sh: UInt64, lib: String = "L") -> FunctionSignature {
            FunctionSignature(name: n, fullHash: fh, specificHash: sh, size: 40, instructionCount: 10, calleeCount: 1,
                              calleeNames: ["printf"], library: lib, version: "1", architecture: "arm64")
        }
        #expect(one.add([sig("alpha", 1, 10), sig("beta", 2, 20), sig("alpha", 1, 10)]) == 2)
        #expect(one.info().ambiguous == 0)
        #expect(two.add([sig("gamma", 1, 10, lib: "M"), sig("delta", 3, 30, lib: "M")]) == 2)
        #expect(try one.merge(from: two.url) == 2)
        let info = one.info()
        #expect(info.functions == 4)
        #expect(info.ambiguous == 2, "alpha and gamma share hashes")
        #expect(info.libraries.map(\.name) == ["L", "M"])
        #expect(Set(one.lookup(fullHash: 1, architecture: "arm64").map(\.name)) == ["alpha", "gamma"])
        #expect(one.lookup(fullHash: 1, architecture: "x86_64").isEmpty)
        // Same body but different callees can be told apart at match time: not ambiguous.
        var eps = sig("epsilon", 1, 10)
        eps.calleeNames = ["puts"]
        eps.calleeHashes = [0xabc]
        #expect(one.add([eps]) == 1)
        #expect(one.info().ambiguous == 2)
        #expect(one.lookup(name: "epsilon").first?.calleeHashes == [0xabc])
        let index = SignatureIndex(architecture: "arm64", signatures: one.signatures())
        let target = FunctionHash(address: 0x1000, fullHash: 1, specificHash: 10, size: 40, instructionCount: 10, calleeCount: 1,
                                  callees: [0x2000], calleeNames: [], maskedInstructions: 1)
        let picked = SignatureMatcher.candidates(for: target, index: index, names: [:], hashes: [0x2000: 0xabc])
        #expect(picked.first?.name == "epsilon")
        #expect(picked.first?.ambiguous == false)
        #expect(one.lookup(specificHash: 30).first?.name == "delta")
        #expect(one.lookup(name: "beta").first?.calleeNames == ["printf"])
        // Reopen from disk.
        let again = try SignatureDatabase(url: one.url)
        #expect(again.count == 5)
        #expect(throws: SeeError.self) { _ = try SignatureDatabase(url: Self.fixtureDir.appendingPathComponent("missing.seesig")) }
    }

    @Test func ambiguousMatchesAreNotApplied() throws {
        let fx = try Self.fixture("arm64")
        let pa = try Self.analysed(fx.a)
        let fa = try #require(pa.resolve("lib_max").flatMap(pa.function(at:)))
        let h = try #require(FunctionHasher.hash(pa, function: fa))
        let db = try Self.freshDB("amb")
        db.add(["first_name", "second_name"].map {
            FunctionSignature(name: $0, fullHash: h.fullHash, specificHash: h.specificHash, size: h.size, instructionCount: h.instructionCount,
                              calleeCount: h.calleeCount, calleeNames: h.calleeNames, library: "x", version: "", architecture: "arm64")
        })
        let pb = try Self.analysed(fx.bStripped)
        let r = SignatureMatcher.apply(program: pb, database: db)
        #expect(r.applied == 0)
        let m = try #require(r.matches.first)
        #expect(m.status == .ambiguous)
        #expect(m.confidence <= 0.3)
    }

    // MARK: Tools

    @Test func toolsCreateInfoMatchApply() async throws {
        let fx = try Self.fixture("arm64")
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let a = try await reg.call("open_binary", arguments: ["path": .string(fx.a.path)])
        let b = try await reg.call("open_binary", arguments: ["path": .string(fx.bStripped.path)])
        let aid = try #require(a.structured["binary_id"]?.stringValue), bid = try #require(b.structured["binary_id"]?.stringValue)
        let path = Self.fixtureDir.appendingPathComponent("tools-\(UUID().uuidString.prefix(6))").path
        let c = try await reg.call("signatures_create", arguments: ["binary_ids": [.string(aid)], "output": .string(path), "library": "fixture"])
        let dbPath = try #require(c.structured["path"]?.stringValue)
        #expect(dbPath.hasSuffix(".seesig"))
        #expect((c.structured["added"]?.intValue ?? 0) >= 10)

        let info = try await reg.call("signatures_info", arguments: ["path": .string(dbPath)])
        #expect(info.structured["functions"]?.intValue == c.structured["added"]?.intValue)

        let dry = try await reg.call("signatures_apply", arguments: ["binary_id": .string(bid), "path": .string(dbPath), "dry_run": true])
        #expect((dry.structured["applied"]?.intValue ?? 0) >= 10)
        #expect(dry.untrustedContent)
        let first = try #require(dry.structured["matches"]?.arrayValue?.first)
        #expect(first["status"]?.stringValue == "would_apply")
        let addr = try #require(first["address"]?.stringValue)

        let m = try await reg.call("signatures_match", arguments: ["binary_id": .string(bid), "address": .string(addr), "path": .string(dbPath)])
        #expect(m.structured["candidates"]?.arrayValue?.first?["name"]?.stringValue == first["symbol"]?.stringValue)

        let applied = try await reg.call("signatures_apply", arguments: ["binary_id": .string(bid), "path": .string(dbPath), "min_confidence": .double(0.9)])
        #expect((applied.structured["applied"]?.intValue ?? 0) >= 1)
        let session = try #require(reg.workspace.session(bid))
        #expect(session.program.resolve("lib_driver") != nil)

        await #expect(throws: SeeError.self) {
            _ = try await reg.call("signatures_apply", arguments: ["binary_id": .string(bid), "path": .string(dbPath), "min_confidence": 2])
        }
    }
}
