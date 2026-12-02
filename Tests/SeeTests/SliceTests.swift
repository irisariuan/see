import Testing
import Foundation
import AppKit
import SwiftUI
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools
@testable import SeeUI

/// Data-flow slicing and taint on Ghidra's high SSA (docs/slicing.md).
@Suite(.serialized) struct SliceTests {
    static let source = """
    #include <string.h>
    #include <unistd.h>
    #include <stdlib.h>

    __attribute__((noinline)) void use(int v) { asm volatile("" :: "r"(v)); }
    __attribute__((noinline)) int scale(int v) { return v * 3 + 1; }

    __attribute__((noinline)) int compute(int a, int b) {
        int x = a * 5;
        int y = b + 7;
        int z = scale(x);
        use(y);
        return z - 2;
    }

    __attribute__((noinline)) void handle(int fd) {
        char buf[64];
        long n = read(fd, buf, sizeof buf);
        int len = (int)n * 2;
        char *p = malloc(len);
        memcpy(p, buf, n);
        system(p);
    }

    int main(int argc, char **argv) {
        handle(argc);
        return compute(argc, (int)strlen(argv[0]));
    }
    """

    static let fixtureResult: Result<URL, any Error> = Result {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-slice-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let c = dir.appendingPathComponent("s.c"), bin = dir.appendingPathComponent("s")
        try source.write(to: c, atomically: true, encoding: .utf8)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang", "-O1", "-arch", "arm64", "-o", bin.path, c.path]
        p.standardError = FileHandle.nullDevice
        try p.run(); p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw SeeError.engine("clang failed") }
        return bin
    }

    static func open() async throws -> (ToolRegistry, JSONValue) {
        let bin: URL
        switch fixtureResult {
        case .success(let u): bin = u
        case .failure(let e): try Test.cancel("xcrun clang is unavailable: \(e)")
        }
        let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await r.call("open_binary", arguments: ["path": .string(bin.path), "wait_seconds": 120])
        return (r, .string(try #require(open.structured["binary_id"]?.stringValue)))
    }

    /// Function name → its slice line texts.
    static func slice(_ r: ToolRegistry, _ id: JSONValue, _ args: [String: JSONValue]) async throws -> [String: [String]] {
        var a = args
        a["binary_id"] = id
        let out = try await r.call("slice", arguments: a)
        var result: [String: [String]] = [:]
        for f in out.structured["functions"]?.arrayValue ?? [] {
            result[f["name"]?.stringValue ?? ""] = (f["lines"]?.arrayValue ?? []).compactMap { $0["text"]?.stringValue?.trimmingCharacters(in: .whitespaces) }
        }
        return result
    }

    static func lines(_ s: [String: [String]], _ fn: String) -> [String] {
        s.first { Decompiler.sameFunctionName($0.key, fn) }?.value ?? []
    }

    @Test func backwardSliceFollowsOnlyTheReturnValue() async throws {
        let (r, id) = try await Self.open()
        let s = try await Self.slice(r, id, ["address": "_compute", "variable": "iVar1", "direction": "backward"])
        let l = Self.lines(s, "compute")
        #expect(l.contains { $0.hasPrefix("iVar1 = scale(param_1 * 5)") }, "\(l)")
        #expect(l.contains { $0.hasPrefix("return iVar1") }, "\(l)")
        #expect(!l.contains { $0.contains("use(") }, "use(y) does not feed the return value: \(l)")
        #expect(s.count == 1)
    }

    @Test func forwardSliceOfSecondParameterReachesOnlyUse() async throws {
        let (r, id) = try await Self.open()
        let s = try await Self.slice(r, id, ["address": "_compute", "variable": "param_2", "direction": "forward"])
        #expect(Self.lines(s, "compute") == ["use(param_2 + 7);"])
    }

    @Test func defUseMarksTheDefinition() async throws {
        let (r, id) = try await Self.open()
        let out = try await r.call("slice", arguments: ["binary_id": id, "address": "_compute", "variable": "iVar1", "direction": "def-use"])
        let lines = try #require(out.structured["functions"]?.arrayValue?.first?["lines"]?.arrayValue)
        let defs = lines.filter { $0["definition"]?.boolValue == true }.compactMap { $0["text"]?.stringValue }
        let uses = lines.filter { $0["definition"]?.boolValue == false }.compactMap { $0["text"]?.stringValue }
        #expect(defs.count == 1 && defs[0].contains("iVar1 = scale("), "\(defs)")
        #expect(uses.count == 1 && uses[0].contains("return iVar1"), "\(uses)")
        let fn = try #require(out.structured["functions"]?.arrayValue?.first)
        let addresses = try #require(fn["addresses"]?.arrayValue)
        #expect(addresses.count == 2, "\(addresses)")
    }

    @Test func lineAndInstructionSeeds() async throws {
        let (r, id) = try await Self.open()
        // Line 7 of compute is `use(param_2 + 7);`: the first variable on it is param_2.
        let byLine = try await Self.slice(r, id, ["address": "_compute", "line": 7, "token": "param_2", "direction": "backward"])
        #expect(Self.lines(byLine, "compute") == ["use(param_2 + 7);"])
        let bad = await #expect(throws: SeeError.self) {
            _ = try await r.call("slice", arguments: ["binary_id": id, "address": "_compute", "variable": "nope"])
        }
        #expect(bad != nil)
    }

    @Test func forwardSliceEntersCalleesAndCallers() async throws {
        let (r, id) = try await Self.open()
        let s0 = try await Self.slice(r, id, ["address": "_compute", "variable": "param_1", "direction": "forward"])
        #expect(s0.count == 1)
        let s1 = try await Self.slice(r, id, ["address": "_compute", "variable": "param_1", "direction": "forward", "depth": 1])
        #expect(Self.lines(s1, "scale").contains { $0.contains("param_1 * 3") }, "\(s1)")
        // Backward from scale's parameter goes up through compute (call) into main (tail call).
        let up = try await Self.slice(r, id, ["address": "_scale", "variable": "param_1", "direction": "backward", "depth": 2])
        #expect(Self.lines(up, "compute").contains { $0.contains("scale(param_1 * 5)") }, "\(up)")
        #expect(Self.lines(up, "main").contains { $0.contains("compute(") }, "\(up)")
    }

    @Test func taintFromReadReachesSinks() async throws {
        let (r, id) = try await Self.open()
        func sinks(_ args: [String: JSONValue]) async throws -> [String: [Int]] {
            var a = args
            a["binary_id"] = id
            let out = try await r.call("taint", arguments: a)
            var m: [String: [Int]] = [:]
            for k in out.structured["sinks"]?.arrayValue ?? [] {
                let name = k["callee"]?.stringValue ?? ""
                m[name.hasPrefix("_") ? String(name.dropFirst()) : name] = (k["arguments"]?.arrayValue ?? []).compactMap(\.intValue)
            }
            return m
        }
        // The byte count read returns sizes the allocation and the copy.
        let ret = try await sinks(["source_call": "read", "sinks": ["malloc", "memcpy"]])
        #expect(ret["malloc"] == [0], "\(ret)")
        #expect(ret["memcpy"]?.contains(2) == true, "\(ret)")
        #expect(ret["system"] == nil, "filtered out: \(ret)")
        // The buffer read fills is memcpy's source; read itself is not reported.
        let buf = try await sinks(["source_call": "read", "argument": 1])
        #expect(buf["memcpy"]?.contains(1) == true, "\(buf)")
        #expect(buf["read"] == nil, "\(buf)")
        // main's argv flows into strlen, then through compute into use().
        let argv = try await sinks(["source_function": "_main", "argument": 1, "depth": 2])
        #expect(argv["strlen"] == [0], "\(argv)")
        #expect(argv["use"] == [0], "\(argv)")
        #expect(argv["scale"] == nil, "argv does not reach scale: \(argv)")
    }

    /// The pseudocode highlight maps the slice onto what is on screen, including when another
    /// backend's output is shown (through instruction addresses).
    @MainActor @Test func highlightMapsToDisplayedPseudocode() async throws {
        let (r, id) = try await Self.open()
        let s = try #require(r.workspace.session(id.stringValue ?? ""))
        let a = try #require(s.program.resolve("_compute"))
        let flow = try s.decompiler.decompileWithDataFlow(a)
        let line = try #require(flow.lines.firstIndex { $0.text.contains("use(param_2") })
        let token = try #require(flow.lines[line].tokens.firstIndex { $0.text == "param_2" })
        let h = try DocumentModel.slice(.forward, shown: flow, flow: flow, line: line, token: token, seedText: "param_2")
        #expect(h.lines == [line])
        #expect(h.tokens.contains(TokenRef(line: line, token: token)))
        #expect(!h.addresses.isEmpty)
        let native = try s.decompiler.decompile(a, backend: "native")
        if let nl = native.lines.firstIndex(where: { $0.text.contains("param_2") && $0.text.contains("use") }),
           let nt = native.lines[nl].tokens.firstIndex(where: { $0.text == "param_2" }) {
            let hn = try DocumentModel.slice(.forward, shown: native, flow: flow, line: nl, token: nt, seedText: "param_2")
            #expect(hn.lines.contains(nl), "native line \(native.lines[nl].text)")
        }
    }

    /// The real window: the context menu's slice items highlight pseudocode lines and tokens
    /// and the matching listing rows; Escape clears the highlight in either view.
    @MainActor @Test func sliceHighlightsInTheWindow() async throws {
        let bin: URL
        switch Self.fixtureResult {
        case .success(let u): bin = u
        case .failure(let e): try Test.cancel("xcrun clang is unavailable: \(e)")
        }
        _ = NSApplication.shared
        let model = try await UIResponsivenessTests.document(bin.path)
        model.layout.root = .split(id: UUID(), axis: .horizontal, fraction: 0.5,
                                   first: .leaf(PaneLeaf(kind: .listing)), second: .leaf(PaneLeaf(kind: .pseudocode)))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1400, height: 700), styleMask: [.titled, .resizable],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: DocumentRootView(model: model).environment(AppModel.shared))
        let f = try #require(model.program.resolve("_compute"))
        model.go(to: f)
        try await UIResponsivenessTests.until(timeout: .seconds(60)) {
            SelectionFollowTests.settle(window, turns: 1)
            return SelectionFollowTests.find(PseudoTextView.self, in: window.contentView!)?.controller?.shown?.address == f
                && SelectionFollowTests.find(ListingNSView.self, in: window.contentView!) != nil
        }
        let text = try #require(SelectionFollowTests.find(PseudoTextView.self, in: window.contentView!))
        let listing = try #require(SelectionFollowTests.find(ListingNSView.self, in: window.contentView!))
        let c = try #require(text.controller)
        let d = try #require(c.shown)
        // The window shows whichever backend is selected (native here); the slice is computed on
        // Ghidra's graph and mapped through instruction addresses when the text differs.
        let line = try #require(d.lines.firstIndex { $0.text.contains("scale(") }, "\(d.text)")
        let span = try #require(c.allSpans.first { $0.line == line && $0.token.text == "param_1" })

        let items = c.sliceMenuItems(at: span.range.location + 1)
        #expect(items.map(\.title).filter { !$0.isEmpty } == ["Highlight Backward Slice", "Highlight Forward Slice", "Highlight Def-Use"])
        let forward = try #require(items.first { $0.title == "Highlight Forward Slice" })
        _ = forward.target?.perform(forward.action, with: forward)
        try await UIResponsivenessTests.until(timeout: .seconds(30)) { model.sliceHighlight != nil }
        SelectionFollowTests.settle(window)
        let h = try #require(model.sliceHighlight)
        let returnLine = try #require(d.lines.firstIndex { $0.text.contains("return") })
        let useLine = try #require(d.lines.firstIndex { $0.text.contains("use(") })
        #expect(h.lines.contains(line) && h.lines.contains(returnLine) && !h.lines.contains(useLine), "\(h.lines)")
        let rects = c.sliceRects(in: text)
        #expect(rects.lines.count == h.lines.count)
        if d.backend == "ghidra" { #expect(!rects.tokens.isEmpty) }
        #expect(!h.addresses.isEmpty)

        if let out = ProcessInfo.processInfo.environment["SEE_SLICE_SNAPSHOT"], let view = window.contentView,
           let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) {
            view.cacheDisplay(in: view.bounds, to: rep)
            try rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: out))
        }

        // Escape in the pseudocode clears it.
        text.cancelOperation(nil)
        #expect(model.sliceHighlight == nil)
        // Escape in the listing clears it too (instead of going back).
        model.highlightSlice(.backward, line: line, token: span.index)
        try await UIResponsivenessTests.until(timeout: .seconds(30)) { model.sliceHighlight != nil }
        let history = model.historyIndex
        let esc = try #require(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0, windowNumber: window.windowNumber,
                                                context: nil, characters: "\u{1b}", charactersIgnoringModifiers: "\u{1b}", isARepeat: false, keyCode: 53))
        listing.keyDown(with: esc)
        #expect(model.sliceHighlight == nil)
        #expect(model.historyIndex == history)
        window.close()
    }

    /// Slices on a hand-built graph: x = a * 5; y = b + 7; z = call(x); use(y); return z - 2.
    @Test func slicerOnGraph() {
        // varnodes: 0 a, 1 b, 2 c5, 3 x, 4 c7, 5 y, 6 z, 7 c2, 8 r
        func vn(_ def: Int32, high: Int32, flags: UInt32 = 0, param: Int32 = -1) -> DataFlowGraph.Varnode {
            .init(offset: 0, size: 4, flags: flags, defOp: def, high: high, param: param)
        }
        let g = DataFlowGraph(ops: [
            .init(address: 0x10, target: nil, opcode: 32, output: 3, inputs: [0, 2], block: 0),
            .init(address: 0x14, target: nil, opcode: 19, output: 5, inputs: [1, 4], block: 0),
            .init(address: 0x18, target: 0x100, opcode: 7, output: 6, inputs: [-1, 3], block: 0),
            .init(address: 0x1c, target: 0x200, opcode: 7, output: -1, inputs: [-1, 5], block: 0),
            .init(address: 0x20, target: nil, opcode: 20, output: 8, inputs: [6, 7], block: 0),
            .init(address: 0x24, target: nil, opcode: 10, output: -1, inputs: [-1, 8], block: 0),
        ], varnodes: [
            vn(-1, high: 0, flags: 2, param: 0), vn(-1, high: 1, flags: 2, param: 1), vn(-1, high: 2, flags: 1),
            vn(0, high: 3), vn(-1, high: 4, flags: 1), vn(1, high: 5), vn(2, high: 6), vn(-1, high: 7, flags: 1), vn(4, high: 8),
        ])
        let back = DataFlowSlicer.backward(g, from: LocalSlice(varnodes: [8]))
        #expect(back.ops == [4, 2, 0])
        #expect(!back.varnodes.contains(1) && back.varnodes.contains(0))
        let fwd = DataFlowSlicer.forward(g, from: LocalSlice(varnodes: [1]))
        #expect(fwd.ops == [1, 3])
        let fwdA = DataFlowSlicer.forward(g, from: LocalSlice(varnodes: [0]))
        #expect(fwdA.ops == [0, 2, 4, 5])
        let du = DataFlowSlicer.defUse(g, from: LocalSlice(varnodes: [6]))
        #expect(du.ops == [2, 4])
    }
}
