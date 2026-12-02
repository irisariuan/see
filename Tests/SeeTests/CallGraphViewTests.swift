import Testing
import Foundation
import AppKit
import SwiftUI
import SeeTools
import SeeAnalysis
@testable import SeeUI

/// Renders the call graph pane on a real binary. Opt-in (it analyses a whole app):
/// `SEE_CALLGRAPH_BINARY=/path/to/binary swift test --filter CallGraphViewTests`; set
/// `SEE_CALLGRAPH_SNAPSHOT=/dir` to write PNGs of the pane there.
@MainActor @Suite(.serialized) struct CallGraphViewTests {
    nonisolated static let binary = ProcessInfo.processInfo.environment["SEE_CALLGRAPH_BINARY"]

    @Test(.enabled(if: binary != nil)) func rendersAndFollowsOnRealBinary() async throws {
        _ = NSApplication.shared
        let model = try await UIResponsivenessTests.document(Self.binary!)
        let p = model.program
        // A function with both callers and a handful of callees, once call xrefs are in.
        var root: FunctionInfo?
        try await UIResponsivenessTests.until(timeout: .seconds(180)) {
            root = p.functions().filter { $0.kind == .normal && (4...14).contains($0.callees.count) }
                .first { !p.callers(of: $0.address).isEmpty }
            return root != nil
        }
        let f = try #require(root)
        let g = CallGraph.build(root: f.address, depth: 2, showImports: true, source: CallGraph.source(p))
        print("call graph of \(p.label(for: f.address)): \(g.functionCount) functions, \(g.edges.count) edges, imports \(g.nodes.count(where: \.isImport)), more \(g.nodes.count(where: \.isMore)), truncated \(g.truncated)")
        #expect(g.functionCount > 1)
        let noImports = CallGraph.build(root: f.address, depth: 2, showImports: false, source: CallGraph.source(p))
        #expect(noImports.nodes.allSatisfy { !$0.isImport || $0.address == f.address })

        model.layout.root = .split(id: UUID(), axis: .horizontal, fraction: 0.4,
                                   first: .leaf(PaneLeaf(kind: .listing)), second: .leaf(PaneLeaf(kind: .callGraph)))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1600, height: 900), styleMask: [.titled, .resizable],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: DocumentRootView(model: model).environment(AppModel.shared))
        defer { window.close() }
        model.go(to: f.address)
        for _ in 0..<200 { SelectionFollowTests.settle(window, turns: 2); try await Task.sleep(for: .milliseconds(10)) }
        snapshot(window, "callgraph-1")

        // Follow: navigating to a callee recentres the pane.
        if let callee = f.callees.first(where: { p.function(at: $0)?.kind == .normal }) {
            model.go(to: callee)
            for _ in 0..<150 { SelectionFollowTests.settle(window, turns: 2); try await Task.sleep(for: .milliseconds(10)) }
            snapshot(window, "callgraph-2")
        }
        model.showCallGraph()
        #expect(model.layout.root.leaves.count(where: { $0.kind == .callGraph }) == 1, "reuses the open pane")
    }

    private func snapshot(_ window: NSWindow, _ name: String) {
        guard let dir = ProcessInfo.processInfo.environment["SEE_CALLGRAPH_SNAPSHOT"], let view = window.contentView,
              let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        view.cacheDisplay(in: view.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir).appendingPathComponent(name + ".png"))
    }
}
