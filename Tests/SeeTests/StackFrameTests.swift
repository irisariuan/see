import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTypes
@testable import SeeTools

/// Stack frames: the analyzer on clang fixtures (arm64 and x86_64, -O0 and -O2), listing
/// operands, frame edits through the tools, both decompilers, pseudocode sync, undo and
/// persistence.
@Suite(.serialized) struct StackFrameTests {
    static let source = """
    #include <stdio.h>
    #include <string.h>

    __attribute__((noinline)) int helper(int *p, char *buf) { return *p + (int)strlen(buf); }

    __attribute__((noinline)) int compute(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j) {
        int local = a * b;
        char buf[32];
        long big = (long)c << 20;
        snprintf(buf, sizeof buf, "%d", local);
        local += helper(&local, buf);
        return local + (int)big + d + e + f + g + h + i + j;
    }

    int main(int argc, char **argv) { return compute(argc, 2, 3, 4, 5, 6, 7, 8, 9, 10); }
    """

    struct Fixture: Hashable, CustomStringConvertible {
        var arch: String
        var opt: String
        var description: String { "\(arch) -\(opt)" }
    }
    static let fixtures = [Fixture(arch: "arm64", opt: "O0"), Fixture(arch: "arm64", opt: "O2"),
                           Fixture(arch: "x86_64", opt: "O0"), Fixture(arch: "x86_64", opt: "O2")]

    static let built: Result<[Fixture: URL], any Error> = Result {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-frames-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let c = dir.appendingPathComponent("frame.c")
        try source.write(to: c, atomically: true, encoding: .utf8)
        var out: [Fixture: URL] = [:]
        for f in fixtures {
            let bin = dir.appendingPathComponent("frame_\(f.arch)_\(f.opt)")
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
            p.arguments = ["clang", "-\(f.opt)", "-arch", f.arch, "-fno-inline", "-o", bin.path, c.path]
            p.standardError = FileHandle.nullDevice
            try p.run(); p.waitUntilExit()
            guard p.terminationStatus == 0 else { throw SeeError.engine("clang failed for \(f)") }
            out[f] = bin
        }
        return out
    }

    static func fixture(_ f: Fixture) throws -> URL {
        switch built {
        case .success(let m): return try #require(m[f])
        case .failure(let e): try Test.cancel("xcrun clang is unavailable: \(e)")
        }
    }

    static func open(_ url: URL) async throws -> (ToolRegistry, JSONValue, Session) {
        let ws = Workspace(projectsDirectory: nil)
        let r = ToolRegistry(workspace: ws)
        let open = try await r.call("open_binary", arguments: ["path": .string(url.path), "wait_seconds": 120])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        return (r, .string(id), try #require(ws.sessions().first { $0.id == id }))
    }

    static func frame(_ r: ToolRegistry, _ id: JSONValue, _ f: String = "_compute") async throws -> JSONValue {
        try await r.call("get_stack_frame", arguments: ["binary_id": id, "function": .string(f)]).structured
    }

    static func members(_ v: JSONValue) -> [JSONValue] { v["members"]?.arrayValue ?? [] }

    static func code(_ r: ToolRegistry, _ id: JSONValue, backend: String) async throws -> String {
        try await r.call("decompile", arguments: ["binary_id": id, "address": "_compute", "backend": .string(backend)]).structured["code"]?.stringValue ?? ""
    }

    // MARK: Analysis

    @Test(arguments: fixtures) func analyzerFindsFrame(_ fx: Fixture) async throws {
        let (r, id, _) = try await Self.open(try Self.fixture(fx))
        let v = try await Self.frame(r, id)
        let ms = Self.members(v)
        #expect((v["frame_size"]?.intValue ?? 0) >= 32, "\(fx): frame size")
        // The return address: on the stack at entry (x86) or the spilled link register (arm64).
        let ra = ms.first { $0["role"]?.stringValue == "return_address" }
        #expect(ra != nil, "\(fx): return address")
        if fx.arch == "x86_64" { #expect(ra?["offset"]?.stringValue == "0x0") }
        // The frame pointer is saved and set up.
        let savedFP = ms.contains { $0["role"]?.stringValue == "saved_register" && ["x29", "rbp"].contains($0["register"]?.stringValue ?? "") }
        #expect(savedFP, "\(fx): saved frame pointer")
        #expect(["x29", "rbp"].contains(v["frame_register"]?.stringValue ?? ""), "\(fx): frame register")
        // buf: a 32-byte (or larger, up to the next slot) address-taken local.
        let buf = ms.first { $0["address_taken"]?.boolValue == true && ($0["size"]?.intValue ?? 0) >= 32 && $0["role"]?.stringValue == "local" }
        #expect(buf != nil, "\(fx): char buf[32]")
        // Incoming stack arguments (i and j go on the stack on both ABIs).
        let args = ms.filter { $0["role"]?.stringValue == "argument" }
        #expect(args.count >= 2, "\(fx): stack arguments")
        let base = fx.arch == "x86_64" ? "0x8" : "0x0"
        #expect(v["argument_base"]?.stringValue == base)
        #expect(args.first?["offset"]?.stringValue == base, "\(fx): first stack argument")
        #expect(args.first?["name"]?.stringValue == "arg_0")
        // Members never overlap.
        var end = Int64.min
        for m in ms {
            let o = StackFrameTools.parseOffset(m["offset"]) ?? 0
            #expect(o >= end, "\(fx): overlapping member at \(o)")
            end = o + Int64(m["size"]?.intValue ?? 1)
        }
    }

    @Test func analyzerIsRegistered() async throws {
        let d = try #require(AnalyzerRegistry.analyzer(BuiltinAnalyzers.stackFrames))
        #expect(d.stage == .late && !d.defaultEnabled && d.supportsScope)
        let (r, id, s) = try await Self.open(try Self.fixture(.init(arch: "arm64", opt: "O0")))
        _ = try await r.call("reanalyze", arguments: ["binary_id": id, "analyzers": ["stack-frames"]])
        #expect(StackFrameCache.forProgram(s.program).count >= 3)
    }

    @Test func decompilerNames() {
        #expect(StackFrames.offset(ofDecompilerName: "local_18") == -0x18)
        #expect(StackFrames.offset(ofDecompilerName: "uStack_2c") == -0x2c)
        #expect(StackFrames.offset(ofDecompilerName: "auStack_48") == -0x48)
        #expect(StackFrames.offset(ofDecompilerName: "stack0x8") == 8)
        #expect(StackFrames.offset(ofDecompilerName: "in_stack_00000010") == 0x10)
        #expect(StackFrames.offset(ofDecompilerName: "uVar3") == nil)
        #expect(StackFrames.offset(ofDecompilerName: "param_1") == nil)
    }

    @Test func operandRewriting() {
        #expect(StackFrames.replaceDisplacement(in: "x8, [sp, #0x28]", displacement: 0x28, with: "var_28") == "x8, [sp, #var_28]")
        #expect(StackFrames.replaceDisplacement(in: "w0, [x29, #-0x14]", displacement: -0x14, with: "count") == "w0, [x29, #count]")
        #expect(StackFrames.replaceDisplacement(in: "dword ptr [RBP + -0x14], EDI", displacement: -0x14, with: "count") == "dword ptr [RBP + count], EDI")
        #expect(StackFrames.replaceDisplacement(in: "EAX, dword ptr [RBP - 0x14]", displacement: -0x14, with: "n") == "EAX, dword ptr [RBP + n]")
        #expect(StackFrames.replaceDisplacement(in: "x0, #0x28", displacement: 0x28, with: "v") == nil)  // not a memory operand
        #expect(StackFrames.replaceDisplacement(in: "[sp, #0x28]", displacement: -0x28, with: "v") == nil)  // wrong sign
        #expect(StackFrames.replaceDisplacement(in: "x0, sp, #0x28", displacement: 0x28, with: "buf", anywhere: true) == "x0, sp, #buf")
    }

    @Test(arguments: [Fixture(arch: "arm64", opt: "O0"), Fixture(arch: "x86_64", opt: "O0")])
    func listingShowsMemberNames(_ fx: Fixture) async throws {
        let (r, id, _) = try await Self.open(try Self.fixture(fx))
        let d = try await r.call("disassemble", arguments: ["binary_id": id, "address": "_compute"]).structured
        let ops = (d["instructions"]?.arrayValue ?? []).compactMap { $0["operands"]?.stringValue }
        #expect(ops.contains { $0.contains("var_") }, "\(fx): \(ops.prefix(12))")
        if fx.arch == "arm64" { #expect(ops.contains { $0.contains("#var_") }) }
        // Arguments read through the frame pointer.
        #expect(ops.contains { $0.contains("arg_0") }, "\(fx): \(ops.prefix(12))")
    }

    // MARK: Edits

    @Test(arguments: [Fixture(arch: "arm64", opt: "O0"), Fixture(arch: "x86_64", opt: "O0")])
    func renameRetypeAndDecompile(_ fx: Fixture) async throws {
        let (r, id, s) = try await Self.open(try Self.fixture(fx))
        let before = try await Self.frame(r, id)
        let buf = try #require(Self.members(before).first { $0["address_taken"]?.boolValue == true && ($0["size"]?.intValue ?? 0) >= 32 })
        let bufOffset = try #require(buf["offset"]?.stringValue)
        let bufDecomp = try #require(buf["decompiler_name"]?.stringValue)

        // The native output names the slot local_<hex>; renaming flows into it.
        let native0 = try await Self.code(r, id, backend: "native")
        // Rename only: native keeps decompiling the function.
        _ = try await r.call("set_stack_variable", arguments: ["binary_id": id, "function": "_compute", "offset": .string(bufOffset), "name": "buf"])
        var v = try await Self.frame(r, id)
        #expect(Self.members(v).contains { $0["name"]?.stringValue == "buf" && $0["offset"]?.stringValue == bufOffset })
        let native1 = try await Self.code(r, id, backend: "native")
        if native0.contains(bufDecomp) {
            #expect(native1.contains("buf") && !native1.contains(bufDecomp + " "), "native:\n\(native1)")
        }
        let ghidra1 = try await Self.code(r, id, backend: "ghidra")
        #expect(ghidra1.contains("buf"), "ghidra:\n\(ghidra1)")

        // Listing follows.
        let d = try await r.call("disassemble", arguments: ["binary_id": id, "address": "_compute"]).structured
        let ops = (d["instructions"]?.arrayValue ?? []).compactMap { $0["operands"]?.stringValue }
        #expect(ops.contains { $0.contains("buf") }, "\(ops.prefix(20))")

        // Retype as an array: Ghidra shows the declaration; native hands the function to Ghidra.
        _ = try await r.call("set_stack_variable", arguments: ["binary_id": id, "function": "_compute", "variable": "buf", "type": "char", "count": 32])
        v = try await Self.frame(r, id)
        let typed = try #require(Self.members(v).first { $0["name"]?.stringValue == "buf" })
        #expect(typed["type"]?.stringValue?.replacingOccurrences(of: " ", with: "") == "char[32]")
        #expect(typed["size"]?.intValue == 32)
        let ghidra2 = try await Self.code(r, id, backend: "ghidra")
        #expect(ghidra2.contains("buf[32]") || ghidra2.contains("char buf"), "ghidra:\n\(ghidra2)")
        #expect(StackFrames.forProgram(s.program).requiresGhidra(try #require(s.program.resolve("_compute"))))
        let auto2 = try await r.call("decompile", arguments: ["binary_id": id, "address": "_compute", "backend": "native"]).structured
        #expect(auto2["backend"]?.stringValue == "ghidra")

        // Undo twice: back to the analysed member.
        _ = try await r.call("undo", arguments: ["binary_id": id])
        _ = try await r.call("undo", arguments: ["binary_id": id])
        v = try await Self.frame(r, id)
        #expect(!Self.members(v).contains { $0["name"]?.stringValue == "buf" })
        #expect(StackFrames.forProgram(s.program).snapshot.isEmpty)
        let ghidra3 = try await Self.code(r, id, backend: "ghidra")
        #expect(!ghidra3.contains("buf"))
    }

    @Test func pseudocodeRenameSyncsToFrame() async throws {
        let (r, id, s) = try await Self.open(try Self.fixture(.init(arch: "arm64", opt: "O0")))
        let f = try #require(s.program.resolve("_compute"))
        let native = try await Self.code(r, id, backend: "native")
        // Pick a stack slot the native output names local_<hex>.
        let fr = try #require(StackFrames.forProgram(s.program).frame(function: f))
        let m = try #require(fr.members.first { $0.role == .local && native.contains($0.decompilerName) })
        _ = try await r.call("rename_variable", arguments: ["binary_id": id, "address": "_compute", "variable": .string(m.decompilerName), "new_name": "fromCode"])
        let after = try #require(StackFrames.forProgram(s.program).frame(function: f))
        #expect(after.members.first { $0.offset == m.offset }?.name == "fromCode")
        // Then a frame rename wins and replaces the pseudocode rename (one undo step).
        _ = try await r.call("set_stack_variable", arguments: ["binary_id": id, "function": "_compute", "variable": "fromCode", "name": "fromFrame"])
        let again = try #require(StackFrames.forProgram(s.program).frame(function: f))
        #expect(again.members.first { $0.offset == m.offset }?.name == "fromFrame")
        #expect(s.program.localNames(function: f)[m.decompilerName] == nil)
        let code = try await Self.code(r, id, backend: "native")
        #expect(code.contains("fromFrame") && !code.contains("fromCode"), "\(code)")
        // A pseudocode rename of the frame name (as Ghidra prints it) is picked up too.
        _ = try await r.call("rename_variable", arguments: ["binary_id": id, "address": "_compute", "variable": "fromFrame", "new_name": "again"])
        #expect(StackFrames.forProgram(s.program).frame(function: f)?.members.first { $0.offset == m.offset }?.name == "again")
        let g = try await Self.code(r, id, backend: "ghidra")
        #expect(g.contains("again"), "\(g)")
        // Undo restores the frame name.
        _ = try await r.call("undo", arguments: ["binary_id": id])
        #expect(StackFrames.forProgram(s.program).frame(function: f)?.members.first { $0.offset == m.offset }?.name == "fromFrame")
    }

    @Test func createDeleteResetAndValidation() async throws {
        let (r, id, s) = try await Self.open(try Self.fixture(.init(arch: "x86_64", opt: "O0")))
        let f = try #require(s.program.resolve("_compute"))
        let store = StackFrames.forProgram(s.program)
        let fr = try #require(store.frame(function: f))
        let local = try #require(fr.members.first { $0.role == .local && $0.isAuto && $0.size == 4 })
        // Delete hides an analysed member; reset brings it back.
        _ = try await r.call("delete_stack_variable", arguments: ["binary_id": id, "function": "_compute", "variable": .string(local.name)])
        #expect(store.frame(function: f)?.members.contains { $0.offset == local.offset } == false)
        #expect(store.frame(function: f)?.gaps.contains { $0.contains(local.offset) } == true)
        _ = try await r.call("delete_stack_variable", arguments: ["binary_id": id, "function": "_compute", "offset": .string(StackFrameTools.hex(local.offset)), "reset": true])
        #expect(store.frame(function: f)?.members.contains { $0.offset == local.offset } == true)

        // A struct defined in the frame, in a gap below everything else.
        _ = try await r.call("define_types", arguments: ["binary_id": id, "c_source": "struct pair { int a; int b; };"])
        let low = fr.members.first!.offset - 0x40
        _ = try await r.call("set_stack_variable", arguments: ["binary_id": id, "function": "_compute", "offset": .string(StackFrameTools.hex(low)),
                                                             "name": "p", "type": "struct pair", "argument": false])
        let p = try #require(store.frame(function: f)?.members.first { $0.name == "p" })
        #expect(p.size == 8 && p.typeName.contains("pair") && p.isUser && !p.isAuto)

        // Untyped resize, then an overlapping user member is refused.
        _ = try await r.call("set_stack_variable", arguments: ["binary_id": id, "function": "_compute", "variable": "p", "size": 16])
        #expect(store.frame(function: f)?.members.first { $0.name == "p" }?.size == 16)
        await #expect(throws: SeeError.self) {
            _ = try await r.call("set_stack_variable", arguments: ["binary_id": id, "function": "_compute",
                                                                 "offset": .string(StackFrameTools.hex(low + 8)), "name": "q", "type": "int"])
        }
        // Names must be C identifiers and unique.
        await #expect(throws: SeeError.self) {
            _ = try await r.call("set_stack_variable", arguments: ["binary_id": id, "function": "_compute", "variable": "p", "name": "not valid"])
        }
        await #expect(throws: SeeError.self) {
            _ = try await r.call("set_stack_variable", arguments: ["binary_id": id, "function": "_compute", "variable": .string(local.name), "name": "p"])
        }
        // Mark an analysed local as an argument.
        _ = try await r.call("set_stack_variable", arguments: ["binary_id": id, "function": "_compute", "variable": .string(local.name), "argument": true])
        #expect(store.frame(function: f)?.members.first { $0.offset == local.offset }?.role == .argument)

        // Persistence round trip.
        let json = try #require(store.json())
        let copy = StackFrames(program: s.program)
        copy.restore(json: json)
        #expect(copy.snapshot == store.snapshot)
        #expect(copy.snapshot.members[f]?[low]?.name == "p")
    }

    @Test func useDecompilerMergesGhidraVariables() async throws {
        let (r, id, _) = try await Self.open(try Self.fixture(.init(arch: "arm64", opt: "O2")))
        let v = try await r.call("get_stack_frame", arguments: ["binary_id": id, "function": "_compute", "use_decompiler": true]).structured
        #expect(Self.members(v).contains { $0["source"]?.stringValue == "decompiler" || $0["type"]?.stringValue?.hasPrefix("undefined") == false })
    }
}
