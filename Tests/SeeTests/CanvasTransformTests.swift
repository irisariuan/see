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
