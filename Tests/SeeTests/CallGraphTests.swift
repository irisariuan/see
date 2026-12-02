import Foundation
import Testing
@testable import SeeUI

/// Call graph neighbourhood building (depth, caps, import filtering) on a synthetic call graph.
@Suite struct CallGraphTests {
    /// Synthetic program: `calls[a]` are a's callees; callers are derived; `imports` are stubs.
    private func source(_ calls: [UInt64: [UInt64]], imports: Set<UInt64> = []) -> CallGraph.Source {
        var callers: [UInt64: [UInt64]] = [:]
        for (a, cs) in calls { for c in cs { callers[c, default: []].append(a) } }
        let callersOf = callers.mapValues { $0.sorted() }
        return CallGraph.Source(callees: { calls[$0] ?? [] },
                                callers: { callersOf[$0] ?? [] },
                                isImport: { imports.contains($0) },
                                name: { "f_\(String($0, radix: 16))" })
    }

    private func column(_ g: CallGraph, _ a: UInt64) -> Int? { g.node(.function(a))?.column }

    // 1 → 2 → 3 → 4 → 5 (chain), 0x10 → 1, 0x11 → 0x10
    private let chain: [UInt64: [UInt64]] = [1: [2], 2: [3], 3: [4], 4: [5], 0x10: [1], 0x11: [0x10]]

    @Test func depthLimitsBothSides() {
        let g1 = CallGraph.build(root: 1, depth: 1, showImports: true, source: source(chain))
        #expect(Set(g1.nodes.compactMap(\.address)) == [1, 2, 0x10])
        #expect(column(g1, 1) == 0 && column(g1, 2) == 1 && column(g1, 0x10) == -1)

        let g3 = CallGraph.build(root: 1, depth: 3, showImports: true, source: source(chain))
        #expect(Set(g3.nodes.compactMap(\.address)) == [1, 2, 3, 4, 0x10, 0x11])
        #expect(column(g3, 4) == 3 && column(g3, 0x11) == -2)
        #expect(!g3.truncated)
        #expect(g3.edges.contains(.init(from: .function(0x11), to: .function(0x10))))
        #expect(g3.edges.contains(.init(from: .function(3), to: .function(4))))
    }

    @Test func reachableDepthIsWhereTheGraphStopsGrowing() {
        let src = source(chain)
        #expect(CallGraph.reachableDepth(root: 1, showImports: true, source: src) == 4)    // callees 2…5
        #expect(CallGraph.reachableDepth(root: 0x11, showImports: true, source: src) == 6) // 0x10, 1…5
        #expect(CallGraph.reachableDepth(root: 5, showImports: true, source: src) == 6)    // callers 4…1, 0x10, 0x11
        let all = CallGraph.build(root: 1, depth: 4, showImports: true, source: src)
        let more = CallGraph.build(root: 1, depth: 9, showImports: true, source: src)
        #expect(all.nodes == more.nodes)
        // A lone function still allows depth 1; a cycle terminates.
        #expect(CallGraph.reachableDepth(root: 0x99, showImports: true, source: src) == 1)
        #expect(CallGraph.reachableDepth(root: 1, showImports: true, source: source([1: [2], 2: [1]])) == 1)
    }

    @Test func depthZeroIsJustTheRoot() {
        let g = CallGraph.build(root: 1, depth: 0, showImports: true, source: source(chain))
        #expect(g.nodes.count == 1 && g.edges.isEmpty)
    }

    @Test func perParentCapAddsMoreNode() {
        let fan: [UInt64: [UInt64]] = [1: Array(100..<120)]
        let g = CallGraph.build(root: 1, depth: 1, maxNodes: 100, maxPerParent: 5, showImports: true, source: source(fan))
        #expect(g.functionCount == 6)
        let more = g.node(.more(parent: 1, side: .callee))
        #expect(more?.hiddenCount == 15)
        #expect(more?.column == 1)
        #expect(g.edges.contains(.init(from: .function(1), to: .more(parent: 1, side: .callee))))
        #expect(!g.truncated)  // per-parent cap, not the global budget
    }

    @Test func clickingMoreShowsMore() {
        let fan: [UInt64: [UInt64]] = [1: Array(100..<120)]
        let id = CallGraph.NodeID.more(parent: 1, side: .callee)
        let g = CallGraph.build(root: 1, depth: 1, maxNodes: 100, maxPerParent: 5, extra: [id: 10], showImports: true, source: source(fan))
        #expect(g.functionCount == 16)
        #expect(g.node(id)?.hiddenCount == 5)
        let all = CallGraph.build(root: 1, depth: 1, maxNodes: 100, maxPerParent: 5, extra: [id: 40], showImports: true, source: source(fan))
        #expect(all.functionCount == 21)
        #expect(all.node(id) == nil)
        // Extra nodes go past the global cap without taking room from other parents.
        let capped = CallGraph.build(root: 1, depth: 1, maxNodes: 3, maxPerParent: 50, extra: [id: 4], showImports: true, source: source(fan))
        #expect(capped.functionCount == 7)
        #expect(capped.node(id)?.hiddenCount == 14)
    }

    @Test func globalCapTruncates() {
        // Root calls 10 functions, each of which calls 10 more.
        var calls: [UInt64: [UInt64]] = [1: Array(10..<20)]
        for p in UInt64(10)..<20 { calls[p] = (0..<10).map { 0x1000 + p * 16 + $0 } }
        let g = CallGraph.build(root: 1, depth: 2, maxNodes: 25, maxPerParent: 50, showImports: true, source: source(calls))
        #expect(g.functionCount == 25)
        #expect(g.truncated)
        let hidden = g.nodes.filter(\.isMore).reduce(0) { $0 + $1.hiddenCount }
        #expect(hidden > 0)
        #expect(g.functionCount + hidden <= 111)
    }

    @Test func importsShownDistinctlyOrHidden() {
        let calls: [UInt64: [UInt64]] = [1: [2, 0x500, 0x501], 2: [0x500]]
        let imports: Set<UInt64> = [0x500, 0x501]
        let shown = CallGraph.build(root: 1, depth: 2, showImports: true, source: source(calls, imports: imports))
        #expect(shown.node(.function(0x500))?.isImport == true)
        #expect(shown.node(.function(2))?.isImport == false)
        // A stub reached twice appears once, with both edges.
        #expect(shown.nodes.filter { $0.address == 0x500 }.count == 1)
        #expect(shown.edges.contains(.init(from: .function(2), to: .function(0x500))))

        let hidden = CallGraph.build(root: 1, depth: 2, showImports: false, source: source(calls, imports: imports))
        #expect(Set(hidden.nodes.compactMap(\.address)) == [1, 2])
        #expect(hidden.nodes.allSatisfy { !$0.isMore })  // filtered stubs aren't "more"
    }

    @Test func importRootIsKeptAndNotExpanded() {
        let calls: [UInt64: [UInt64]] = [1: [0x500], 2: [0x500]]
        let g = CallGraph.build(root: 0x500, depth: 2, showImports: false, source: source(calls, imports: [0x500]))
        #expect(Set(g.nodes.compactMap(\.address)) == [0x500, 1, 2])
        #expect(column(g, 1) == -1)
    }

    @Test func recursionAndCyclesDontDuplicate() {
        // 1 calls itself and 2; 2 calls 1 back.
        let calls: [UInt64: [UInt64]] = [1: [1, 2], 2: [1]]
        let g = CallGraph.build(root: 1, depth: 3, showImports: true, source: source(calls))
        #expect(g.nodes.count == 2)
        #expect(!g.edges.contains(.init(from: .function(1), to: .function(1))))
        #expect(g.edges.contains(.init(from: .function(2), to: .function(1))))
        #expect(g.edges.contains(.init(from: .function(1), to: .function(2))))
        // First reached as a caller (callers are walked first).
        #expect(column(g, 2) == -1)
    }

    @Test func layoutPlacesColumnsLeftToRight() {
        let g = CallGraph.build(root: 1, depth: 3, showImports: true, source: source(chain))
        let l = CallGraphLayout.build(g, charWidth: 7)
        let xs = [0x11, 0x10, 1, 2, 3, 4].map { l.frames[.function(UInt64($0))]!.minX }
        #expect(xs == xs.sorted())
        #expect(Set(xs).count == xs.count)
        for f in l.frames.values { #expect(f.maxX <= l.size.width && f.maxY <= l.size.height) }
    }
}
