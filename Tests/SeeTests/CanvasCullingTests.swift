import Testing
import Foundation
import AppKit
import SwiftUI
@testable import SeeUI

/// The shared graph canvas stays cheap on big graphs: content is culled to the viewport's
/// window, pans inside the window do not rebuild content, and frames fit a budget.
@MainActor @Suite(.serialized) struct CanvasCullingTests {
    // MARK: Viewport math

    @Test func windowCoversTheVisibleAreaWithAMargin() {
        let t = CanvasTransform(scale: 2, offset: CGPoint(x: 1000, y: 400))
        let vp = CanvasViewport(t, viewport: CGSize(width: 800, height: 600))
        let visible = t.visibleRect(viewport: CGSize(width: 800, height: 600))
        #expect(visible == CGRect(x: 500, y: 200, width: 400, height: 300))
        #expect(vp.window.contains(visible))
        #expect(vp.window.width <= visible.width * 2 && vp.window.height <= visible.height * 3)
        #expect(vp.shows(CGRect(x: 600, y: 300, width: 10, height: 10)))
        #expect(!vp.shows(CGRect(x: 5000, y: 300, width: 10, height: 10)))
        #expect(vp.shows(CGPoint(x: 0, y: 0), CGPoint(x: 700, y: 0), CGPoint(x: 700, y: 900), CGPoint(x: 5000, y: 900)))
        #expect(!vp.shows(CGPoint(x: 3000, y: 3000), CGPoint(x: 3100, y: 3100)))
        #expect(vp.scaled(CGRect(x: 1, y: 2, width: 3, height: 4)) == CGRect(x: 2, y: 4, width: 6, height: 8))
    }

    @Test func smallPansKeepTheViewportZoomReplacesIt() {
        let size = CGSize(width: 800, height: 600)
        var t = CanvasTransform(scale: 1, offset: .zero)
        let vp = CanvasViewport(t, viewport: size)
        t.offset.x += 100
        #expect(vp.covers(t, viewport: size))
        t.offset.x += 1000
        #expect(!vp.covers(t, viewport: size))
        t = CanvasTransform(scale: 1.1, offset: .zero)
        #expect(!vp.covers(t, viewport: size))
    }

    @Test func detailDependsOnScaleAndCount() {
        let near = CanvasViewport(scale: 1, window: .zero), far = CanvasViewport(scale: 0.25, window: .zero)
        #expect(near.detailed(visibleCount: 10_000))
        #expect(far.detailed(visibleCount: CanvasViewport.maxDetailedNodes))
        #expect(!far.detailed(visibleCount: CanvasViewport.maxDetailedNodes + 1))
    }

    // MARK: A big synthetic graph in a real window

    final class Counter { var builds = 0; var drawn = 0 }

    /// 5,000 boxes with two text lines each (a 50 × 100 grid) and an edge per box.
    struct BigGraph: View {
        static let columns = 50, rows = 100
        static let frames: [CGRect] = (0..<(columns * rows)).map { i in
            CGRect(x: CGFloat(i % columns) * 220 + 20, y: CGFloat(i / columns) * 90 + 20, width: 180, height: 50)
        }
        static let edges: [GraphScene.Edge] = frames.indices.compactMap { i in
            guard i + columns < frames.count else { return nil }
            let a = frames[i], b = frames[i + columns]
            return GraphScene.Edge(start: CGPoint(x: a.midX, y: a.maxY), c1: CGPoint(x: a.midX, y: a.maxY + 20),
                                   c2: CGPoint(x: b.midX, y: b.minY - 20), end: CGPoint(x: b.midX, y: b.minY), color: .taken)
        }
        static let size = CGSize(width: CGFloat(columns) * 220 + 40, height: CGFloat(rows) * 90 + 40)
        let counter: Counter

        var body: some View {
            ZoomableCanvas(contentSize: Self.size, resetKey: 0) { vp in
                let visible = Self.frames.indices.filter { vp.shows(Self.frames[$0]) }
                let _ = (counter.builds += 1, counter.drawn = visible.count)
                ZStack(alignment: .topLeading) {
                    CanvasEdges(viewport: vp, edges: Self.edges)
                    if vp.detailed(visibleCount: visible.count) {
                        ForEach(visible, id: \.self) { i in
                            let f = vp.scaled(Self.frames[i])
                            VStack(alignment: .leading) {
                                Text("node \(i)").font(.system(size: 11 * vp.scale, design: .monospaced))
                                Text("0x\(String(i * 16, radix: 16))").font(.system(size: 11 * vp.scale, design: .monospaced))
                            }
                            .padding(6 * vp.scale)
                            .frame(width: f.width, height: f.height, alignment: .topLeading)
                            .background(RoundedRectangle(cornerRadius: 8 * vp.scale).fill(Color(nsColor: .controlBackgroundColor)))
                            .onTapGesture {}
                            .offset(x: f.minX, y: f.minY)
                        }
                    } else {
                        CanvasBoxes(viewport: vp, boxes: visible.map { CanvasBox(id: $0, frame: Self.frames[$0]) }) { _ in }
                    }
                }
            }
        }
    }

    @Test func bigGraphPansWithoutRebuildingAndStaysWithinBudget() async throws {
        _ = NSApplication.shared
        await TimingLock.timed { @MainActor @Sendable in await measureBigGraph() }
    }

    private func measureBigGraph() async {
        do {
            let counter = Counter()
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1200, height: 800), styleMask: [.titled, .resizable],
                                  backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = NSHostingView(rootView: BigGraph(counter: counter))
            defer { window.close() }
            for _ in 0..<5 { SelectionFollowTests.settle(window, turns: 2) }
            let ev = try? #require(SelectionFollowTests.find(CanvasEventView.EventView.self, in: window.contentView!))
            guard let ev else { return }
            #expect(counter.drawn > 0 && counter.drawn < 200, "culled to the window (\(counter.drawn) of \(BigGraph.frames.count))")

            // Small pans move built content: no rebuild.
            let before = counter.builds
            for i in 0..<20 { ev.onScroll?(i % 2 == 0 ? 15 : -15, 10 * (i % 2 == 0 ? 1 : -1)); SelectionFollowTests.settle(window, turns: 1) }
            #expect(counter.builds == before, "pans inside the window rebuilt content \(counter.builds - before) times")

            let clock = ContinuousClock()
            func perFrame(_ n: Int, _ step: (Int) -> Void) -> Duration {
                let start = clock.now
                for i in 0..<n { step(i); SelectionFollowTests.settle(window, turns: 1) }
                return (clock.now - start) / n
            }
            let pan = perFrame(60) { _ in ev.onScroll?(-40, -30) }
            let zoomOut = perFrame(25) { _ in ev.onMagnify?(0.92, CGPoint(x: 600, y: 400)) }
            #expect(counter.drawn > CanvasViewport.maxDetailedNodes, "zoomed out over many nodes")
            let panOut = perFrame(40) { _ in ev.onScroll?(60, 40) }
            let zoomIn = perFrame(25) { _ in ev.onMagnify?(1 / 0.92, CGPoint(x: 600, y: 400)) }
            print("canvas culling: pan \(pan), zoom-out \(zoomOut), pan zoomed-out \(panOut), zoom-in \(zoomIn) per frame")
            // A frame at 60 Hz is 16.7 ms; the budget leaves headroom for a loaded machine.
            // Drawn without culling, this graph took about 64 ms per pan frame and 400 ms per zoom step.
            let budget: Duration = .milliseconds(40)
            for (what, d) in [("pan", pan), ("zoom out", zoomOut), ("pan zoomed out", panOut), ("zoom in", zoomIn)] {
                #expect(d < budget, "\(what) took \(d) per frame")
            }
        }
    }
}
