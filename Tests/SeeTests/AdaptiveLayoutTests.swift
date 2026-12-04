import Foundation
import SwiftUI
import Testing
@testable import SeeUI

@Suite struct AdaptiveLayoutTests {
    typealias Split = AdaptiveSplit<EmptyView, EmptyView>
    let a = CGSize(width: 200, height: 100), b = CGSize(width: 300, height: 150)

    @Test func splitFollowsTheRoomThenTheShape() {
        // Only side by side fits (short strip under the listing).
        #expect(Split.isHorizontal(CGSize(width: 900, height: 200), minFirst: a, minSecond: b))
        // Only stacked fits (narrow column).
        #expect(!Split.isHorizontal(CGSize(width: 400, height: 700), minFirst: a, minSecond: b))
        // Both fit: by shape.
        #expect(Split.isHorizontal(CGSize(width: 1200, height: 600), minFirst: a, minSecond: b))
        #expect(!Split.isHorizontal(CGSize(width: 600, height: 800), minFirst: a, minSecond: b))
        // Neither fits: by shape too.
        #expect(Split.isHorizontal(CGSize(width: 450, height: 200), minFirst: a, minSecond: b))
    }

    @Test func shareKeepsBothMinimumsWhenPossible() {
        #expect(Split.clampedShare(0.1, total: 1000, minFirst: 200, minSecond: 300) == 0.2)
        #expect(Split.clampedShare(0.9, total: 1000, minFirst: 200, minSecond: 300) == 0.7)
        #expect(Split.clampedShare(0.4, total: 1000, minFirst: 200, minSecond: 300) == 0.4)
        // Too small for both: the middle.
        #expect(Split.clampedShare(0.1, total: 300, minFirst: 200, minSecond: 300) == 0.5)
    }

    @Test func flowRowWrapsGreedily() {
        let sizes = [CGSize(width: 50, height: 20), CGSize(width: 60, height: 24), CGSize(width: 70, height: 20)]
        let one = FlowRow.lines(sizes, width: 500, spacing: 8)
        #expect(one == [.init(range: 0..<3, width: 196, height: 24)])
        let two = FlowRow.lines(sizes, width: 130, spacing: 8)
        #expect(two.map(\.range) == [0..<2, 2..<3])
        // A child wider than the row still gets a row of its own.
        #expect(FlowRow.lines(sizes, width: 40, spacing: 8).count == 3)
    }
}
