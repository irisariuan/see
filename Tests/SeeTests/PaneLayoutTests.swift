import Foundation
import Testing
@testable import SeeUI

@MainActor
@Suite struct PaneLayoutTests {
    @Test func toolOpensAsFullWidthPaneBelowAndIsReused() throws {
        let layout = PaneLayout(root: .split(id: UUID(), axis: .horizontal, fraction: 0.5,
                                             first: .leaf(PaneLeaf(kind: .listing)), second: .leaf(PaneLeaf(kind: .pseudocode))))
        layout.showTool(.debugger)
        guard case .split(_, .vertical, _, .split, .leaf(let tool)) = layout.root else { Issue.record("not below"); return }
        #expect(tool.tool == .debugger && layout.focused == tool.id)
        layout.focused = layout.root.leaves[0].id
        layout.showTool(.debugger)
        #expect(layout.leafCount == 3 && layout.focused == tool.id)
        // Picking a view in the tool's pane drops the tool.
        layout.setKind(tool.id, .hex)
        #expect(layout.root.leaf(tool.id)?.tool == nil && layout.leaf(showing: .debugger) == nil)
        // Old saved layouts (no `tool` key) still decode.
        let old = try JSONDecoder().decode(PaneLeaf.self, from: Data(#"{"id":"\#(UUID())","kind":"hex"}"#.utf8))
        #expect(old.tool == nil)
    }

    @Test func onlyAPanesOuterBandDocksAWindow() {
        let f = CGRect(x: 0, y: 0, width: 800, height: 400)   // band: 140 across, 100 down
        #expect(PaneDropZone.dockEdge(at: CGPoint(x: 400, y: 200), in: f) == nil)
        #expect(PaneDropZone.dockEdge(at: CGPoint(x: 150, y: 200), in: f) == nil)
        #expect(PaneDropZone.dockEdge(at: CGPoint(x: 130, y: 200), in: f) == .leading)
        #expect(PaneDropZone.dockEdge(at: CGPoint(x: 790, y: 200), in: f) == .trailing)
        #expect(PaneDropZone.dockEdge(at: CGPoint(x: 400, y: 20), in: f) == .top)
        #expect(PaneDropZone.dockEdge(at: CGPoint(x: 400, y: 390), in: f) == .bottom)
        // In a corner the relatively nearer edge wins.
        #expect(PaneDropZone.dockEdge(at: CGPoint(x: 20, y: 60), in: f) == .leading)
    }

    @Test func insertsAndReplacesPanesFromOtherWindows() {
        let target = PaneLeaf(kind: .listing)
        let layout = PaneLayout(root: .leaf(target))
        let incoming = PaneLeaf(kind: .hex, tool: .script)
        #expect(layout.insert(incoming, beside: target.id, axis: .horizontal, before: true))
        #expect(layout.root.leaves.map(\.id) == [incoming.id, target.id] && layout.focused == incoming.id)
        let other = PaneLeaf(kind: .graph)
        layout.replace(incoming.id, with: other)
        #expect(layout.root.leaves.map(\.id) == [other.id, target.id] && layout.focused == other.id)
        #expect(!layout.insert(incoming, beside: UUID(), axis: .vertical, before: false))
    }
    @Test func swapsPanesAcrossNestedSplits() throws {
        let listing = PaneLeaf(kind: .listing)
        let hex = PaneLeaf(kind: .hex)
        let graph = PaneLeaf(kind: .graph)
        let horizontal = UUID()
        let vertical = UUID()
        let layout = PaneLayout(root: .split(id: horizontal, axis: .horizontal, fraction: 0.6,
                                             first: .leaf(listing),
                                             second: .split(id: vertical, axis: .vertical, fraction: 0.3,
                                                            first: .leaf(hex), second: .leaf(graph))))

        layout.swap(listing.id, with: graph.id)

        let expected: PaneNode = .split(id: horizontal, axis: .horizontal, fraction: 0.6,
                                       first: .leaf(graph),
                                       second: .split(id: vertical, axis: .vertical, fraction: 0.3,
                                                      first: .leaf(hex), second: .leaf(listing)))
        #expect(layout.root == expected)
        #expect(layout.focused == listing.id)
        #expect(layout.focusedKind == .listing)

        let data = try JSONEncoder().encode(layout.root)
        #expect(try JSONDecoder().decode(PaneNode.self, from: data) == expected)
    }

    @Test func ignoresDropsOutsideValidPanes() {
        let layout = PaneLayout(kind: .listing)
        let source = layout.focused
        let root = layout.root

        layout.swap(source, with: source)
        layout.swap(source, with: UUID())
        layout.swap(UUID(), with: source)

        #expect(layout.root == root)
        #expect(layout.focused == source)
    }

    /// Side by side → drag the right pane onto the left pane's lower half → stacked.
    @Test func dropOnLowerHalfSplitsDown() throws {
        let listing = PaneLeaf(kind: .listing), pseudo = PaneLeaf(kind: .pseudocode)
        let layout = PaneLayout(root: .split(id: UUID(), axis: .horizontal, fraction: 0.5, first: .leaf(listing), second: .leaf(pseudo)))
        layout.move(pseudo.id, onto: listing.id, at: .bottom)
        guard case .split(_, .vertical, 0.5, .leaf(let top), .leaf(let bottom)) = layout.root else {
            Issue.record("expected a vertical split, got \(layout.root)"); return
        }
        #expect(top == listing && bottom == pseudo)
        #expect(layout.focused == pseudo.id)

        layout.move(pseudo.id, onto: listing.id, at: .top)
        guard case .split(_, .vertical, _, .leaf(let top2), .leaf(let bottom2)) = layout.root else {
            Issue.record("expected a vertical split, got \(layout.root)"); return
        }
        #expect(top2 == pseudo && bottom2 == listing)
    }

    @Test func edgeDropsInNestedTrees() {
        let a = PaneLeaf(kind: .listing), b = PaneLeaf(kind: .pseudocode), c = PaneLeaf(kind: .graph)
        let layout = PaneLayout(root: .split(id: UUID(), axis: .horizontal, fraction: 0.4, first: .leaf(a),
                                             second: .split(id: UUID(), axis: .vertical, fraction: 0.5, first: .leaf(b), second: .leaf(c))))
        // c goes to the left of a: the right column collapses to b.
        layout.move(c.id, onto: a.id, at: .leading)
        guard case .split(_, .horizontal, 0.4, .split(_, .horizontal, 0.5, .leaf(let l), .leaf(let r)), .leaf(let right)) = layout.root else {
            Issue.record("unexpected tree \(layout.root)"); return
        }
        #expect(l == c && r == a && right == b)
        #expect(layout.leafCount == 3)
        // Centre still swaps.
        layout.move(b.id, onto: c.id, at: .center)
        #expect(layout.root.leaves.map(\.id) == [b.id, a.id, c.id])
    }

    @Test func zonesFollowTheNearestEdge() {
        let f = CGRect(x: 100, y: 100, width: 400, height: 200)
        #expect(PaneDropZone.at(CGPoint(x: 300, y: 200), in: f) == .center)
        #expect(PaneDropZone.at(CGPoint(x: 300, y: 110), in: f) == .top)
        #expect(PaneDropZone.at(CGPoint(x: 300, y: 290), in: f) == .bottom)
        #expect(PaneDropZone.at(CGPoint(x: 110, y: 200), in: f) == .leading)
        #expect(PaneDropZone.at(CGPoint(x: 490, y: 200), in: f) == .trailing)
        #expect(PaneDropZone.bottom.highlight(in: CGSize(width: 400, height: 200)) == CGRect(x: 0, y: 100, width: 400, height: 100))
    }
}

@MainActor
@Suite struct PaneHandleInsetTests {
    /// Traffic lights as AppKit lays them out in a toolbar-less pane window.
    let buttons = CGRect(x: 9, y: 9, width: 60, height: 14)

    @Test func movesBesideTrafficLightsInAPaneUnderThem() throws {
        let inset = try #require(PaneHandleInset(pane: CGRect(x: 0, y: 0, width: 900, height: 680), buttons: buttons))
        #expect(inset.leading == buttons.maxX + PaneHandleInset.gap)
        #expect(inset.top + PaneHandleInset.height / 2 == buttons.midY)   // centred on their row
        #expect(inset.cornerContains(CGPoint(x: inset.leading + 5, y: 10)))
        #expect(!inset.cornerContains(CGPoint(x: 20, y: 15)))           // the lights themselves
    }

    @Test func offsetsByThePaneOrigin() throws {
        // Top-left pane of a split pane window that starts a few points in.
        let inset = try #require(PaneHandleInset(pane: CGRect(x: 4, y: 2, width: 400, height: 300), buttons: buttons))
        #expect(inset.leading == buttons.maxX - 4 + PaneHandleInset.gap)
    }

    @Test func standardWhereTheLightsAreElsewhereOrHidden() {
        // Main window: the lights sit in the toolbar above the panes; right-hand split pane.
        #expect(PaneHandleInset(pane: CGRect(x: 300, y: 88, width: 900, height: 600), buttons: buttons) == nil)
        #expect(PaneHandleInset(pane: CGRect(x: 450, y: 0, width: 450, height: 680), buttons: buttons) == nil)
        // Full screen: no buttons.
        #expect(PaneHandleInset(pane: CGRect(x: 0, y: 0, width: 900, height: 680), buttons: nil) == nil)
        #expect(PaneHandleInset.standard.cornerContains(CGPoint(x: 10, y: 10)))
    }
}
