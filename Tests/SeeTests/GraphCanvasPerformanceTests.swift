import Testing
import Foundation
import AppKit
import SwiftUI
import SeeCore
import SeeTools
import SeeAnalysis
@testable import SeeUI

/// Frame cost of the graph panes on a big real graph: the CFG of the function with the most
/// blocks, and a deep call graph and proximity graph around it. Opt-in (it analyses a whole
/// binary): `SEE_GRAPH_BENCH_BINARY=/usr/bin/sqlite3 swift test --filter GraphCanvasPerformanceTests`.
@MainActor @Suite(.serialized) struct GraphCanvasPerformanceTests {
    nonisolated static let binary = ProcessInfo.processInfo.environment["SEE_GRAPH_BENCH_BINARY"]

    @Test(.enabled(if: binary != nil)) func panZoomSelectOnRealGraphs() async throws {
        _ = NSApplication.shared
        let model = try await UIResponsivenessTests.document(Self.binary!)
        let p = model.program
        let f = try #require(p.functions().filter { $0.kind == .normal }.max { $0.blocks.count < $1.blocks.count })
        // The call graph around the function with the most callees.
        let hub = try #require(p.functions().filter { $0.kind == .normal }.max { $0.callees.count < $1.callees.count })
        print("bench: \(p.label(for: f.address)) has \(f.blocks.count) blocks; \(p.label(for: hub.address)) has \(hub.callees.count) callees")
        for kind in [DetailMode.graph, .callGraph, .proximity] {
            model.layout.root = .leaf(PaneLeaf(kind: kind))
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1600, height: 1000), styleMask: [.titled, .resizable],
                                  backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = NSHostingView(rootView: DocumentRootView(model: model).environment(AppModel.shared))
            defer { window.close() }
            model.go(to: kind == .graph ? f.address : hub.address)
            if kind == .callGraph { UserDefaults.standard.set(3, forKey: "callGraph.depth") }
            if kind == .proximity { UserDefaults.standard.set(2, forKey: "proximity.depth") }
            var events: CanvasEventView.EventView?
            try await UIResponsivenessTests.until(timeout: .seconds(120)) {
                SelectionFollowTests.settle(window, turns: 1)
                events = SelectionFollowTests.find(CanvasEventView.EventView.self, in: window.contentView!)
                return events != nil
            }
            for _ in 0..<20 { SelectionFollowTests.settle(window, turns: 2); try await Task.sleep(for: .milliseconds(20)) }
            let ev = try #require(events)
            let clock = ContinuousClock()
            func frames(_ n: Int, _ step: (Int) -> Void) -> Duration {
                let start = clock.now
                for i in 0..<n { step(i); SelectionFollowTests.settle(window, turns: 1) }
                return (clock.now - start) / n
            }
            let pan = frames(60) { i in ev.onScroll?(i % 20 < 10 ? 25 : -25, i % 40 < 20 ? 30 : -30) }
            let zoomOut = frames(30) { _ in ev.onMagnify?(0.93, CGPoint(x: 800, y: 500)) }
            let panOut = frames(40) { i in ev.onScroll?(i % 20 < 10 ? 25 : -25, i % 40 < 20 ? 30 : -30) }
            let zoomIn = frames(30) { _ in ev.onMagnify?(1 / 0.93, CGPoint(x: 800, y: 500)) }
            let blocks = kind == .graph ? f.blocks.prefix(20).map(\.start) : Array(hub.callees.prefix(20))
            let select = frames(blocks.count) { i in model.go(to: blocks[i], origin: .history) }
            snapshot(window, "\(kind)-zoomed-in")
            for _ in 0..<12 { ev.onMagnify?(0.85, CGPoint(x: 800, y: 500)) }
            SelectionFollowTests.settle(window, turns: 2)
            snapshot(window, "\(kind)-zoomed-out")
            print("bench \(kind): pan \(pan) | zoom-out \(zoomOut) | pan zoomed-out \(panOut) | zoom-in \(zoomIn) | select \(select) per frame")
        }
    }

    private func snapshot(_ window: NSWindow, _ name: String) {
        guard let dir = ProcessInfo.processInfo.environment["SEE_GRAPH_BENCH_SNAPSHOT"], let view = window.contentView,
              let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        view.cacheDisplay(in: view.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir).appendingPathComponent(name + ".png"))
    }
}
