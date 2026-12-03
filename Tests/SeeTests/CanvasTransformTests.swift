import Foundation
import Testing
@testable import SeeUI

/// Pan/zoom math shared by the control-flow graph and the call graph.
struct CanvasTransformTests {
    private func close(_ a: CGPoint, _ b: CGPoint) -> Bool { abs(a.x - b.x) < 1e-9 && abs(a.y - b.y) < 1e-9 }

    @Test func zoomKeepsThePointUnderTheAnchor() {
        var t = CanvasTransform(scale: 1, offset: CGPoint(x: 120, y: 80))
        let anchor = CGPoint(x: 300, y: 200)
        let before = t.contentPoint(at: anchor)
        for factor in [1.1, 1.7, 0.6, 2.5, 0.3] {
            t.zoom(to: t.scale * factor, anchor: anchor)
            #expect(close(t.contentPoint(at: anchor), before))
        }
    }

    @Test func zoomIsClampedAndStillAnchored() {
        var t = CanvasTransform(scale: 2, offset: CGPoint(x: 50, y: 50))
        let anchor = CGPoint(x: 10, y: 400)
        let before = t.contentPoint(at: anchor)
        t.zoom(to: 100, anchor: anchor)
        #expect(t.scale == CanvasTransform.maxScale)
        #expect(close(t.contentPoint(at: anchor), before))
        t.zoom(to: 0.001, anchor: anchor)
        #expect(t.scale == CanvasTransform.minScale)
        #expect(close(t.contentPoint(at: anchor), before))
    }

    @Test func fitShowsAllContentCentred() {
        let content = CGSize(width: 4000, height: 1000), viewport = CGSize(width: 800, height: 644)
        let t = CanvasTransform.fit(content: content, viewport: viewport, topInset: 44)
        let visible = t.visibleRect(viewport: viewport)
        #expect(visible.minX <= 0 && visible.maxX >= content.width)
        // Centred horizontally: equal margins on both sides.
        #expect(abs(-visible.minX - (visible.maxX - content.width)) < 1e-6)
        // Huge graphs fit at the minimum scale; tiny ones never exceed the maximum.
        #expect(CanvasTransform.fitScale(content: CGSize(width: 1e6, height: 10), viewport: viewport, topInset: 0) == CanvasTransform.minScale)
        #expect(CanvasTransform.fitScale(content: CGSize(width: 10, height: 10), viewport: viewport, topInset: 0) == CanvasTransform.maxScale)
    }

    @Test func zoomSliderStopsAtFitAndActualSize() {
        let one = CanvasZoomPopover.position(of: 1)
        #expect(CanvasZoomPopover.zoom(at: one) == 1)
        #expect(CanvasZoomPopover.zoom(at: one + 0.002) == 1)
        let fit = 0.4, pf = CanvasZoomPopover.position(of: fit)
        #expect(CanvasZoomPopover.zoom(at: pf + 0.002, fit: fit) == fit)
        let free = CanvasZoomPopover.zoom(at: (one + pf) / 2, fit: fit)
        #expect(free != 1 && free != fit)
        #expect(abs(CanvasZoomPopover.position(of: CanvasZoomPopover.zoom(at: 0.3)) - 0.3) < 1e-9)
    }

    @MainActor @Test func pinchStopsAtStopsButLeavesTheStartingOne() {
        let p = CanvasPinch()
        p.begin(at: 1, stops: [1, 0.5])
        // Starting at 100%: it does not hold until the fingers leave it.
        #expect(p.zoom(for: 1.01, from: 1) == 1.01)
        #expect(p.zoom(for: 1.2, from: 1.01) > 1.2)
        // Coming back within 3% of 100% holds there.
        let z = p.zoom(for: 1 / 1.2, from: 1.2)
        #expect(z == 1)
        p.end()
        // Outside a pinch (⌘-scroll) nothing holds.
        let free = p.zoom(for: 1.01, from: 0.995)
        #expect(abs(free - 0.995 * 1.01) < 1e-9, "got \(free)")
    }

    @Test func clampKeepsContentReachable() {
        let content = CGSize(width: 2000, height: 1000), viewport = CGSize(width: 800, height: 600)
        var t = CanvasTransform(scale: 1, offset: CGPoint(x: 99_999, y: -99_999))
        t.clamp(content: content, viewport: viewport)
        #expect(t.offset.x == 2000 - 800 + CanvasTransform.slack)
        #expect(t.offset.y == -CanvasTransform.slack)
        // Small content can sit anywhere inside the viewport, but not leave it.
        var small = CanvasTransform(scale: 1, offset: CGPoint(x: 5000, y: 5000))
        small.clamp(content: CGSize(width: 100, height: 100), viewport: viewport)
        #expect(small.offset.x <= CanvasTransform.slack && small.offset.y <= CanvasTransform.slack)
    }

    @Test func initialPlacementCentres() {
        let t = CanvasTransform.initial(content: CGSize(width: 400, height: 300), viewport: CGSize(width: 800, height: 600),
                                        centreVertically: true, topInset: 0)
        #expect(close(t.offset, CGPoint(x: -200, y: -150)))
        let top = CanvasTransform.initial(content: CGSize(width: 400, height: 3000), viewport: CGSize(width: 800, height: 600),
                                          centreVertically: false, topInset: 0)
        #expect(top.offset.y < 0)  // starts at the top with a small margin
    }
}

/// The chain a hovered graph node keeps lit.
struct GraphChainTests {
    @Test func chainFollowsEdgesBothWaysAndNothingElse() {
        // 1 → 2 → 3, 4 → 2, 2 → 5, 6 → 7 (unrelated), 3 → 8 ← 9 (9 is a sibling, not a chain member)
        let edges = [(1, 2), (2, 3), (4, 2), (2, 5), (6, 7), (3, 8), (9, 8)]
        let c = GraphChain(2, edges: edges)
        for n in [1, 2, 3, 4, 5, 8] { #expect(c.contains(n)) }
        for n in [6, 7, 9] { #expect(!c.contains(n)) }
        #expect(c.contains(edge: 1, 2) && c.contains(edge: 3, 8))
        #expect(!c.contains(edge: 9, 8) && !c.contains(edge: 6, 7))
        // A loop through the hovered node stays lit.
        let loop = GraphChain(1, edges: [(1, 2), (2, 1), (3, 4)])
        #expect(loop.contains(edge: 2, 1) && !loop.contains(3))
    }

    @Test func hoveredEdgeLightsWhatLeadsInAndOut() {
        // 1 → 2 → 3 → 4, 5 → 3, 2 → 6
        let c = GraphChain(.edge(2, 3), edges: [(1, 2), (2, 3), (3, 4), (5, 3), (2, 6)])
        #expect(c.contains(edge: 1, 2) && c.contains(edge: 2, 3) && c.contains(edge: 3, 4))
        // Into the edge's end from elsewhere, or out of its start elsewhere: not this chain.
        #expect(!c.contains(edge: 5, 3) && !c.contains(edge: 2, 6))
        #expect(!c.contains(5) && !c.contains(6))
    }

    @Test func edgeHitTestFindsTheNearestCurve() {
        func line(_ y: CGFloat, _ a: Int, _ b: Int) -> GraphScene.Edge {
            GraphScene.Edge(start: CGPoint(x: 0, y: y), c1: CGPoint(x: 33, y: y), c2: CGPoint(x: 66, y: y), end: CGPoint(x: 100, y: y),
                            color: .accent, fromKey: a, toKey: b)
        }
        let edges = [line(0, 1, 2), line(10, 3, 4)]
        #expect(GraphChain.edge(at: CGPoint(x: 50, y: 2), in: edges, tolerance: 5) == .edge(1, 2))
        #expect(GraphChain.edge(at: CGPoint(x: 50, y: 7), in: edges, tolerance: 5) == .edge(3, 4))
        #expect(GraphChain.edge(at: CGPoint(x: 50, y: 30), in: edges, tolerance: 5) == nil)
    }
}
