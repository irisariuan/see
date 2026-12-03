import Foundation
import Testing
@testable import SeeUI

/// Hiding, folding and link spreading shared by every graph pane.
struct GraphArrangementTests {
    // 0 → 1 → 2 → 3, 0 → 4 → 3, 2 → 5
    let links = [(0, 1), (1, 2), (2, 3), (0, 4), (4, 3), (2, 5)]

    @Test func hidingANodeFoldsOnlyWhatIsReachableSolelyThroughIt() {
        var a = GraphArrangement()
        a.hiddenNodes = [1]
        let f = GraphFold(a, origin: 0, links: links, directed: true)
        #expect(f.isStub(1))
        // 2 and 5 hang off 1 only; 3 is still reached through 4.
        #expect(!f.shows(2) && !f.shows(5) && f.shows(3) && f.shows(4))
        #expect(f.folded[.node(1)] == 2)
        #expect(f.shows(link: 0, 1) && !f.shows(link: 1, 2) && f.shows(link: 4, 3))
    }

    @Test func hidingALinkLeavesItsEndAsAStub() {
        var a = GraphArrangement()
        a.hiddenLinks = [GraphLinkKey(1, 2)]
        let f = GraphFold(a, origin: 0, links: links, directed: true)
        #expect(f.isStub(2) && f.shows(link: 1, 2))
        #expect(!f.shows(5) && f.shows(3))
        #expect(f.folded[.edge(1, 2)] == 1)
        // A link whose end is reached another way hides nothing.
        var b = GraphArrangement()
        b.hiddenLinks = [GraphLinkKey(4, 3)]
        let g = GraphFold(b, origin: 0, links: links, directed: true)
        #expect(!g.isStub(3) && g.folded[.edge(4, 3)] == 0)
    }

    @Test func undirectedFoldMeasuresFromTheRootBothWays() {
        // Callers -2 → -1 → root 0 → 1 → 2
        let calls = [(-2, -1), (-1, 0), (0, 1), (1, 2)]
        var a = GraphArrangement()
        a.hiddenNodes = [-1, 1]
        let f = GraphFold(a, origin: 0, links: calls, directed: false)
        #expect(!f.shows(-2) && !f.shows(2) && f.isStub(-1) && f.isStub(1))
        #expect(f.shows(link: -1, 0) && f.shows(link: 0, 1) && !f.shows(link: 1, 2))
    }

    @Test func nothingHiddenShowsEverything() {
        let f = GraphFold(GraphArrangement(), origin: 0, links: links, directed: true)
        #expect(f.shows(3) && !f.isStub(1) && f.shows(link: 2, 5))
    }

    @Test func columnsAreOrderedByTheirNeighbours() {
        // Column 1 lists "b" before "a", but a is linked to the top root node and b to the bottom one.
        let cols: [Int: [String]] = [0: ["r1", "r2"], 1: ["b", "a"], -1: ["y", "x"]]
        let out = GraphColumns.order(cols, links: [("r1", "a"), ("r2", "b"), ("x", "r1"), ("y", "r2")])
        #expect(out[1] == ["a", "b"])
        #expect(out[-1] == ["x", "y"])
        #expect(out[0] == ["r1", "r2"])
    }

    @Test func linksSharingAPortSpreadAcrossTheSide() {
        let a = CGRect(x: 0, y: 0, width: 100, height: 30)
        var s = GraphScene(size: CGSize(width: 400, height: 400))
        for (i, x) in [300.0, -100.0].enumerated() {
            s.edges.append(GraphScene.Edge(start: CGPoint(x: 50, y: 30), c1: CGPoint(x: 50, y: 60), c2: CGPoint(x: x, y: 170),
                                           end: CGPoint(x: x, y: 200), color: .accent, fromKey: 1, toKey: 10 + i))
        }
        s.spreadPorts(frames: [1: a])
        // The link going right leaves right of the one going left, both inside the side.
        #expect(s.edges[0].start.x > s.edges[1].start.x)
        #expect(s.edges.allSatisfy { $0.start.x > a.minX && $0.start.x < a.maxX && $0.start.y == a.maxY })
        #expect(s.edges[0].c1.x == s.edges[0].start.x)
    }
}
