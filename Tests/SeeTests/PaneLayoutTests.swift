import Foundation
import Testing
@testable import SeeUI

@MainActor
@Suite struct PaneLayoutTests {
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
}
