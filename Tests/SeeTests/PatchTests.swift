import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeePatch
@testable import SeeTools

/// Assembler, patch overlay, re-analysis, persistence and export.
@Suite(.serialized) struct PatchTests {
    static let source = """
    #include <stdio.h>
    #include <stdlib.h>
    __attribute__((noinline)) int check(int x) { return x == 12345; }
    __attribute__((noinline)) void granted(void) { puts("granted"); exit(0); }
    int main(int argc, char **argv) {
        if (check(argc)) granted();
        puts("denied");
        return 1;
    }
    """

    /// Compile the fixture into a fresh temp dir and return the binary path.
    static func fixture(arch: String = "arm64") throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-patch-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let c = dir.appendingPathComponent("t.c"), out = dir.appendingPathComponent("t-\(arch)")
        try source.write(to: c, atomically: true, encoding: .utf8)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang", "-O1", "-arch", arch, "-o", out.path, c.path]
        p.standardError = FileHandle.nullDevice
        try p.run(); p.waitUntilExit()
        #expect(p.terminationStatus == 0)
        return out
    }

    static func program(_ url: URL) throws -> Program {
        let img = try Loader.load(url: url)
        let p = Program(id: "t", image: img, url: url)
        Analyzer(program: p).run()
        return p
    }

    static func run(_ url: URL) throws -> (status: Int32, output: String) {
        let p = Process()
        p.executableURL = url
        let pipe = Pipe()
        p.standardOutput = pipe
        try p.run()
        let d = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: d, as: UTF8.self))
    }

    // MARK: Assembler

    @Test func assemblesARM64WithAbsoluteTargets() throws {
        let at: Address = 0x1_0000_3f20
        let r = try Assembler.assemble("mov w0, #42\nb 0x100003f00; bl 0x100004000\nadrp x0, 0x100008000\ncbz w1, 0x100003f20\nret",
                                       at: at, architecture: .arm64)
        #expect(r.bytes.count == 24)
        #expect(r.instructions.count == 6)
        // b at 0x100003f24 → 0x100003f00 is -9 words.
        #expect(Array(r.bytes[4..<8]) == [0xf7, 0xff, 0xff, 0x17])
        #expect(r.instructions[1].target == 0x1_0000_3f00)
        #expect(r.instructions[2].target == 0x1_0000_4000)
        #expect(r.instructions[3].text.contains("0x100008000"))
        #expect(r.instructions[4].target == at)
        #expect(r.instructions[5].text == "ret")
        // Same text at another address yields different (relative) encodings.
        let moved = try Assembler.assemble("b 0x100003f00", at: 0x1_0000_5000, architecture: .arm64e)
        #expect(moved.instructions[0].target == 0x1_0000_3f00)
        #expect(moved.bytes != Array(r.bytes[4..<8]))
    }

    @Test func assemblesX86_64WithAbsoluteTargets() throws {
        let at: Address = 0x1_0000_1f00
        let r = try Assembler.assemble("push rbp; mov eax, 1; jmp 0x100001000; call 0x100002000; lea rax, [0x100003000]; ret",
                                       at: at, architecture: .x86_64)
        let texts = r.instructions.map { $0.text.lowercased() }
        #expect(texts.first == "push rbp")
        #expect(r.instructions.contains { $0.target == 0x1_0000_1000 })
        #expect(r.instructions.contains { $0.target == 0x1_0000_2000 })
        #expect(texts.contains { $0.hasPrefix("lea") && $0.contains("0x100003000") })
        #expect(texts.last == "ret")
        let att = try Assembler.assemble("movl $1, %eax; jmp 0x100001000", at: at, architecture: .x86_64, syntax: .att)
        #expect(att.instructions.last?.target == 0x1_0000_1000)
        let x86 = try Assembler.assemble("jmp 0x1000", at: 0x2000, architecture: .x86)
        #expect(x86.instructions.first?.target == 0x1000)
    }

    @Test func assemblerReportsErrorsPerStatement() {
        #expect {
            try Assembler.assemble("mov w0, #1\nfrobnicate x0", at: 0x1000, architecture: .arm64)
        } throws: { e in
            guard let e = e as? SeeError, case .invalidArgument(_, let m) = e else { return false }
            return m.contains("statement 2") && m.contains("frobnicate")
        }
    }

    // MARK: Patch overlay

    @Test func patchShowsInListingAndDecompilerThenReverts() throws {
        let bin = try Self.fixture()
        defer { try? FileManager.default.removeItem(at: bin.deletingLastPathComponent()) }
        let p = try Self.program(bin)
        let d = Decompiler(program: p)
        let check = try #require(p.resolve("check"))
        let original = try d.decompile(check).text
        #expect(original.contains("0x3039") || original.contains("12345"))
        let fn = try #require(p.function(at: check))
        let oldCount = fn.instructionCount

        let (plan, _) = try Patcher.plan(assembly: "mov w0, #1\nret", at: check, in: p)
        try Patcher.apply(plan, to: p)
        #expect(p.image.isPatched)
        // Raw reads, SLEIGH (pooled engines) and analysis all see the patch.
        #expect(Array(p.image.bytes(at: check, count: 4)!) == Array(plan.bytes.prefix(4)))
        #expect(p.instruction(at: check)?.text == "mov w0, #0x1")
        #expect(p.function(at: check)?.instructionCount == 2 || oldCount == 2)
        let patched = try d.decompile(check).text
        #expect(patched.contains("return 1"))
        #expect(!patched.contains("0x3039"))
        #expect(p.image.patches.count == 1)

        // Undo restores; redo re-applies; revert restores again.
        p.undo()
        #expect(!p.image.isPatched)
        #expect(try d.decompile(check).text == original)
        p.redo()
        #expect(p.image.isPatched)
        let reverted = try Patcher.revert(p, containing: check)
        #expect(reverted.count == 1)
        #expect(!p.image.isPatched)
        #expect(try d.decompile(check).text == original)
        #expect(p.function(at: check)?.instructionCount == oldCount)
    }

    @Test func nopAndBranchHelpers() throws {
        let bin = try Self.fixture()
        defer { try? FileManager.default.removeItem(at: bin.deletingLastPathComponent()) }
        let p = try Self.program(bin)
        let main = try #require(p.resolve("main"))
        let insns = p.disassemble(function: try #require(p.function(at: main)))
        let cond = try #require(insns.first { $0.flow == .conditionalJump })
        let plan = try Patcher.planBranch(.invert, at: cond.address, in: p)
        try Patcher.apply(plan, to: p)
        let now = try #require(p.instruction(at: cond.address))
        #expect(now.mnemonic != cond.mnemonic)
        #expect(now.target == cond.target)
        try Patcher.revert(p)
        try Patcher.apply(try Patcher.planBranch(.unconditional, at: cond.address, in: p), to: p)
        #expect(p.instruction(at: cond.address)?.flow == .jump)
        try Patcher.revert(p)
        try Patcher.apply(try Patcher.planNop(at: main, instructions: 2, in: p), to: p)
        #expect(p.instruction(at: main)?.mnemonic == "nop")
        #expect(p.instruction(at: main + 4)?.mnemonic == "nop")
        #expect(try Patcher.nopFill(count: 3, architecture: .x86_64) == [0x90, 0x90, 0x90])
        #expect(throws: SeeError.self) { try Patcher.nopFill(count: 3, architecture: .arm64) }
    }

    @Test func patchesPersistInProjectStore() throws {
        let bin = try Self.fixture()
        let db = bin.deletingLastPathComponent().appendingPathComponent("p.sqlite")
        defer { try? FileManager.default.removeItem(at: bin.deletingLastPathComponent()) }
        let p = try Self.program(bin)
        let check = try #require(p.resolve("check"))
        do {
            let store = try ProjectStore(url: db)
            store.attach(to: p)
            try Patcher.apply(try Patcher.plan(assembly: "mov w0, #1; ret", at: check, in: p).0, to: p)
            store.flush()
        }
        let q = try Self.program(bin)
        #expect(!q.image.isPatched)
        try ProjectStore(url: db).load(into: q)
        #expect(q.image.patches == p.image.patches)
        #expect(q.instruction(at: check)?.text == "mov w0, #0x1")
    }

    // MARK: Export

    @Test func exportedBinaryRunsWithNewBehaviour() throws {
        let bin = try Self.fixture()
        defer { try? FileManager.default.removeItem(at: bin.deletingLastPathComponent()) }
        let before = try Self.run(bin)
        #expect(before.status == 1 && before.output.contains("denied"))

        let p = try Self.program(bin)
        let check = try #require(p.resolve("check"))
        try Patcher.apply(try Patcher.plan(assembly: "mov w0, #1; ret", at: check, in: p).0, to: p)
        let out = bin.deletingLastPathComponent().appendingPathComponent("t-patched")
        let r = try PatchExporter.export(image: p.image, to: out)
        #expect(r.wasSigned && r.resigned)
        #expect(r.signature == "valid")
        #expect(r.patchCount == 1)
        let after = try Self.run(out)
        #expect(after.status == 0 && after.output.contains("granted"))
        // The original file is untouched.
        #expect(try Self.run(bin).output.contains("denied"))
        #expect(throws: SeeError.self) { try PatchExporter.export(image: p.image, to: bin, overwrite: true) }
    }

    @Test func exportsPatchedSliceOfUniversalBinary() throws {
        let arm = try Self.fixture(arch: "arm64")
        let x86 = try Self.fixture(arch: "x86_64")
        let dir = arm.deletingLastPathComponent()
        defer { try? FileManager.default.removeItem(at: dir); try? FileManager.default.removeItem(at: x86.deletingLastPathComponent()) }
        let fat = dir.appendingPathComponent("t-fat")
        let lipo = Process()
        lipo.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        lipo.arguments = ["lipo", "-create", arm.path, x86.path, "-output", fat.path]
        try lipo.run(); lipo.waitUntilExit()
        try #require(lipo.terminationStatus == 0)

        let img = try Loader.load(url: fat, options: .init(architecture: .x86_64))
        #expect(img.sliceOffset > 0)
        let p = Program(id: "t", image: img, url: fat)
        Analyzer(program: p).run()
        let main = try #require(p.resolve("main"))
        let mainFn = try #require(p.function(at: main))
        let cond = try #require(p.disassemble(function: mainFn).first { $0.flow == .conditionalJump })
        try Patcher.apply(try Patcher.planBranch(.invert, at: cond.address, in: p), to: p)
        let out = dir.appendingPathComponent("t-fat-patched")
        let r = try PatchExporter.export(image: p.image, to: out)
        #expect(r.universal && r.sliceOffset == img.sliceOffset)
        #expect(r.signature == "valid")
        // The arm64 slice is unchanged; the x86_64 slice carries the inverted branch.
        let reloaded = try Loader.load(url: out, options: .init(architecture: .x86_64))
        let q = Program(id: "q", image: reloaded, url: out)
        #expect(q.instruction(at: cond.address)?.mnemonic != cond.mnemonic)
        #expect(try Self.run(out).output.contains("denied")) // arm64 slice runs natively, unpatched
    }

    // MARK: Tools

    @Test func toolsPatchListUndoAndExport() async throws {
        let bin = try Self.fixture()
        defer { try? FileManager.default.removeItem(at: bin.deletingLastPathComponent()) }
        let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await r.call("open_binary", arguments: ["path": .string(bin.path), "wait_seconds": 60])
        let id = JSONValue.string(try #require(open.structured["binary_id"]?.stringValue))
        let preview = try await r.call("assemble", arguments: ["binary_id": id, "address": "check", "assembly": "mov w0, #1; ret"])
        #expect(preview.structured["size"]?.intValue == 8)
        #expect(preview.structured["would_overwrite"]?.arrayValue?.isEmpty == false)
        let applied = try await r.call("patch_instruction", arguments: ["binary_id": id, "address": "check", "assembly": "mov w0, #1; ret"])
        #expect(applied.structured["after"]?.arrayValue?.first?["text"]?.stringValue == "mov w0, #0x1")
        let list = try await r.call("list_patches", arguments: ["binary_id": id])
        #expect(list.structured["total"]?.intValue == 1)
        let dec = try await r.call("decompile", arguments: ["binary_id": id, "address": "check"])
        #expect(dec.structured.jsonString().contains("return 1"))
        _ = try await r.call("undo", arguments: ["binary_id": id])
        #expect(try await r.call("list_patches", arguments: ["binary_id": id]).structured["total"]?.intValue == 0)
        _ = try await r.call("redo", arguments: ["binary_id": id])
        let out = bin.deletingLastPathComponent().appendingPathComponent("tool-out")
        let e = try await r.call("export_patched_binary", arguments: ["binary_id": id, "output": .string(out.path)])
        #expect(e.structured["signature"]?.stringValue == "valid")
        #expect(try Self.run(out).output.contains("granted"))
        _ = try await r.call("revert_patch", arguments: ["binary_id": id, "all": true])
        #expect(try await r.call("list_patches", arguments: ["binary_id": id]).structured["total"]?.intValue == 0)
    }

    // MARK: Engines, strings, project key, analysis in flight

    @Test func patchKeepsEnginesRescansStringsAndKeepsHash() throws {
        let bin = try Self.fixture()
        defer { try? FileManager.default.removeItem(at: bin.deletingLastPathComponent()) }
        let p = try Self.program(bin)
        let sha = p.image.file.sha256()
        let retired = p.engines.retiredCount
        let check = try #require(p.resolve("check"))
        _ = p.instruction(at: check) // parse cached in an engine
        let (plan, _) = try Patcher.plan(assembly: "mov w0, #1\nret", at: check, in: p)
        try Patcher.apply(plan, to: p)
        // Engines are reused (their parses of the patched bytes dropped), not retired.
        #expect(p.engines.retiredCount == retired)
        #expect(p.instruction(at: check)?.text == "mov w0, #0x1")
        // The file hash (project key) is that of the unpatched file.
        #expect(p.image.file.sha256() == sha)

        let s = try #require(p.strings().first { $0.value == "granted" })
        _ = try p.patch(Array("GRANTED".utf8), at: s.address)
        #expect(p.string(at: s.address)?.value == "GRANTED")
        _ = try p.patch([0], at: s.address + 3)
        #expect(p.string(at: s.address)?.value == "GRA")
        #expect(p.string(at: s.address + 4)?.value == "TED")
        p.undo()
        p.undo()
        #expect(p.string(at: s.address)?.value == "granted")
        #expect(p.string(at: s.address + 4) == nil)
        #expect(p.image.file.sha256() == sha)
    }

    @Test func patchDuringAnalysisIsRedoneWhenAnalysisEnds() throws {
        let bin = try Self.fixture()
        defer { try? FileManager.default.removeItem(at: bin.deletingLastPathComponent()) }
        let p = try Self.program(bin)
        let check = try #require(p.resolve("check"))
        p.beginAnalysis()
        #expect(p.isAnalyzing)
        _ = try p.patch([0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6], at: check) // mov w0, #1; ret
        let rev = p.revision
        p.endAnalysis()
        #expect(!p.isAnalyzing)
        // The patched range is re-analysed once the run ends.
        #expect(p.revision > rev)
        #expect(p.function(at: check)?.instructionCount == 2)
    }
}
