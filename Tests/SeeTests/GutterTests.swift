import Testing
import Foundation
import AppKit
@testable import SeeUI

/// With line numbers on, a breakpoint is drawn behind its line number, so the gutter is only as
/// wide as the numbers (no separate breakpoint column).
@MainActor @Suite(.serialized) struct GutterTests {
    @Test func gutterFitsTheNumbers() {
        let digit = ("0" as NSString).size(withAttributes: [.font: Theme.nsCodeFont]).width
        let small = PseudocodeGutter.width(lineCount: 11, lineNumbers: true)
        #expect(small <= ceil(2 * digit) + 2 * PseudocodeGutter.numberPadding)
        #expect(PseudocodeGutter.width(lineCount: 12_345, lineNumbers: true) > small, "grows with the digit count")
        #expect(PseudocodeGutter.width(lineCount: 11, lineNumbers: false) == 20)
    }

    /// Renders the listing and pseudocode with line numbers and a breakpoint. Set
    /// SEE_LAYOUT_SNAPSHOT_DIR to write `gutter.png` there.
    @Test func breakpointOverlapsLineNumber() async throws {
        let defaults = UserDefaults.standard
        let previous = defaults.object(forKey: "showCodeLineNumbers")
        defaults.set(true, forKey: "showCodeLineNumbers")
        defer { defaults.set(previous, forKey: "showCodeLineNumbers") }
        let h = try await SelectionFollowTests.harness()
        let d = try #require(h.controller.shown)
        let line = try #require(d.lines.indices.dropFirst(3).first { h.controller.breakpointAddress(on: $0) != nil })
        let address = try #require(h.controller.breakpointAddress(on: line))
        h.model.toggleCodeBreakpoint(at: address)
        h.model.go(to: address)
        try await Task.sleep(for: .milliseconds(300))
        SelectionFollowTests.settle(h.window, turns: 6)
        let gutter = try #require(SelectionFollowTests.find(PseudocodeGutter.self, in: h.window.contentView!))
        #expect(gutter.frame.width == PseudocodeGutter.width(lineCount: d.lines.count, lineNumbers: true))
        if let dir = ProcessInfo.processInfo.environment["SEE_LAYOUT_SNAPSHOT_DIR"], let view = h.window.contentView,
           let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) {
            view.cacheDisplay(in: view.bounds, to: rep)
            try rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir).appending(path: "gutter.png"))
        }
        h.model.toggleCodeBreakpoint(at: address)
        h.window.close()
    }
}
