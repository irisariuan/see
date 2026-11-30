import Testing
import Foundation
import AppKit
import SwiftUI
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools
@testable import SeeUI

/// Cursor linking between the pseudocode and the listing stays instant: moving the caret in one
/// pane and having the other (plus the inspector, navigator and other observers) follow costs
/// well under a frame of main-thread time. Drives the real window content (DocumentRootView in
/// an offscreen window) against a large function of a system binary.
@MainActor
@Suite(.serialized) struct SelectionFollowTests {
    /// Main-thread CPU budget per caret move, including the SwiftUI update and redraw it causes.
    static let budget = 16.0  // ms

    static func threadCPU() -> Double {
        var ts = timespec()
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts)
        return Double(ts.tv_sec) * 1000 + Double(ts.tv_nsec) / 1e6
    }

    /// Let SwiftUI and AppKit settle: run the main run loop briefly, then draw.
    static func settle(_ window: NSWindow, turns: Int = 3) {
        for _ in 0..<turns { RunLoop.main.run(mode: .default, before: Date(timeIntervalSinceNow: 0.002)) }
        window.contentView?.layoutSubtreeIfNeeded()
        window.displayIfNeeded()
    }

    static func find<T: NSView>(_ type: T.Type, in view: NSView) -> T? {
        if let v = view as? T { return v }
        for s in view.subviews { if let v = find(type, in: s) { return v } }
        return nil
    }

    struct Harness {
        var model: DocumentModel
        var window: NSWindow
        var text: PseudoTextView
        var controller: PseudocodeController
        var listing: ListingNSView
    }

    /// A window showing the listing and pseudocode of a large function. For profiling,
    /// SEE_FOLLOW_BINARY / SEE_FOLLOW_MAX_INSNS pick another binary or function size and
    /// SEE_PROFILE_ROUNDS repeats the move sequences (run `sample` on the test process meanwhile).
    static func harness() async throws -> Harness {
        _ = NSApplication.shared
        let binary = ProcessInfo.processInfo.environment["SEE_FOLLOW_BINARY"] ?? UIResponsivenessTests.textEdit
        let model = try await UIResponsivenessTests.document(binary)
        model.layout.root = .split(id: UUID(), axis: .horizontal, fraction: 0.5,
                                   first: .leaf(PaneLeaf(kind: .listing)), second: .leaf(PaneLeaf(kind: .pseudocode)))
        model.showInspector = true
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1700, height: 1000), styleMask: [.titled, .resizable],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: DocumentRootView(model: model).environment(AppModel.shared))
        // A large function that still decompiles quickly.
        let limit = ProcessInfo.processInfo.environment["SEE_FOLLOW_MAX_INSNS"].flatMap(Int.init) ?? 1500
        let f = try #require(model.program.functions().filter { $0.kind == .normal && $0.instructionCount < limit }
            .max { $0.instructionCount < $1.instructionCount })
        model.go(to: f.address)
        try await UIResponsivenessTests.until(timeout: .seconds(120)) {
            settle(window, turns: 1)
            return model.decompiled?.address == f.address && find(PseudoTextView.self, in: window.contentView!)?.controller?.shown?.address == f.address
                && find(ListingNSView.self, in: window.contentView!) != nil
        }
        let text = try #require(find(PseudoTextView.self, in: window.contentView!))
        let listing = try #require(find(ListingNSView.self, in: window.contentView!))
        // Let the listing index and first viewport decode land.
        try await Task.sleep(for: .seconds(1))
        settle(window)
        return Harness(model: model, window: window, text: text, controller: text.controller!, listing: listing)
    }

    static func report(_ name: String, _ costs: [Double]) -> (median: Double, p90: Double) {
        let sorted = costs.sorted()
        let median = sorted[sorted.count / 2], p90 = sorted[min(sorted.count - 1, sorted.count * 9 / 10)]
        print(String(format: "%@: %d moves, median %.2f ms, p90 %.2f ms, max %.2f ms", name, costs.count, median, p90, sorted.last ?? 0))
        return (median, p90)
    }

    @Test func pseudocodeCaretAndListingRowFollowWithinAFrame() async throws {
        let h = try await Self.harness()
        let d = try #require(h.controller.shown)
        print("function \(d.name): \(d.lines.count) lines")
        let lines = h.controller.lineRanges.indices.filter { d.lines[$0].tokens.contains { $0.address != nil } }
        try #require(lines.count > 20)

        // Pseudocode → listing: put the caret on successive lines (arrow keys / clicks).
        h.window.makeFirstResponder(h.text)
        var pseudo: [Double] = []
        let rounds = ProcessInfo.processInfo.environment["SEE_PROFILE_ROUNDS"].flatMap(Int.init) ?? 1
        for l in Array(repeating: Array(lines.prefix(60)), count: rounds).joined() {
            let start = Self.threadCPU()
            h.text.setSelectedRange(NSRange(location: h.controller.lineRanges[l].location + d.lines[l].indent, length: 0))
            Self.settle(h.window)
            pseudo.append(Self.threadCPU() - start)
        }
        #expect(h.model.selection != nil)

        // Listing → pseudocode: arrow down through rows of the function.
        h.window.makeFirstResponder(h.listing)
        var listing: [Double] = []
        let down = try #require(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0, windowNumber: h.window.windowNumber,
                                                 context: nil, characters: "\u{F701}", charactersIgnoringModifiers: "\u{F701}", isARepeat: false, keyCode: 125))
        let up = try #require(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0, windowNumber: h.window.windowNumber,
                                               context: nil, characters: "\u{F700}", charactersIgnoringModifiers: "\u{F700}", isARepeat: false, keyCode: 126))
        for i in 0..<(60 * rounds) {
            if i > 0, i % 60 == 0 { for _ in 0..<60 { h.listing.keyDown(with: up) } }
            let start = Self.threadCPU()
            h.listing.keyDown(with: down)
            Self.settle(h.window)
            listing.append(Self.threadCPU() - start)
        }

        // A single move followed by a rest: includes the inspector catching up (it follows the
        // selection once it settles). Must stay under the hang detector's threshold.
        h.window.makeFirstResponder(h.text)
        func rest() -> Double {
            let start = Self.threadCPU()
            let until = Date(timeIntervalSinceNow: 0.3)
            while Date() < until { RunLoop.main.run(mode: .default, before: Date(timeIntervalSinceNow: 0.01)); h.window.displayIfNeeded() }
            return Self.threadCPU() - start
        }
        var rested: [Double] = []
        for l in Array(repeating: Array(lines.dropFirst(5).prefix(8)), count: rounds).joined() {
            let idle = rest()  // what the window costs anyway (animations, timers) over the same span
            let start = Self.threadCPU()
            h.text.setSelectedRange(NSRange(location: h.controller.lineRanges[l].location + d.lines[l].indent, length: 0))
            let moved = Self.threadCPU() - start + rest()
            rested.append(max(0, moved - idle))
        }

        let p = Self.report("pseudocode caret → listing", pseudo)
        let l = Self.report("listing row → pseudocode", listing)
        let r = Self.report("caret move then rest (inspector included)", rested)
        #expect(p.median < Self.budget, "pseudocode caret move costs \(p.median) ms of main-thread time")
        #expect(l.median < Self.budget, "listing row move costs \(l.median) ms of main-thread time")
        #expect(r.median < 50, "a caret move plus the inspector update costs \(r.median) ms of main-thread time")
        h.window.close()
    }

    /// The functions list keeps the clicked function's row selected once navigation settles,
    /// even though the pseudocode then puts the caret (and the document selection) on an
    /// address inside the function rather than its entry, and follows navigation made elsewhere.
    @Test func functionsListKeepsClickedRowSelected() async throws {
        let h = try await Self.harness()
        let model = h.model
        model.tab = .functions
        try await UIResponsivenessTests.until(timeout: .seconds(60)) {
            Self.settle(h.window, turns: 1)
            return model.navigator.completed?.tab == .functions && Self.functionTable(in: h.window) != nil
        }
        let table = try #require(Self.functionTable(in: h.window))
        let list = try #require(model.navigator.list)
        let candidates = model.program.functions()
            .filter { $0.kind == .normal && $0.instructionCount > 40 && $0.instructionCount < 600 && $0.address != model.currentFunctionAddress }
        let g = try #require(candidates.first)
        let other = try #require(candidates.dropFirst().first)
        let row = try #require(list.row(of: g.address))

        // Click the row: the table selects it, the navigator navigates, the pseudocode reloads.
        table.selectRowIndexes([row], byExtendingSelection: false)
        try await UIResponsivenessTests.until(timeout: .seconds(120)) {
            Self.settle(h.window, turns: 1)
            return model.decompiled?.address == g.address && h.controller.shown?.address == g.address
        }
        try await Task.sleep(for: .milliseconds(300))
        Self.settle(h.window)
        #expect(model.currentFunctionAddress == g.address)
        #expect(table.selectedRow == row, "clicked row lost its selection (selection \(model.selection?.hex ?? "nil"))")

        // A caret move inside the function keeps its row.
        let d = try #require(h.controller.shown)
        if let l = h.controller.lineRanges.indices.last(where: { d.lines[$0].tokens.contains { $0.address.map { $0 != g.address } ?? false } }) {
            h.window.makeFirstResponder(h.text)
            h.text.setSelectedRange(NSRange(location: h.controller.lineRanges[l].location + d.lines[l].indent, length: 0))
            Self.settle(h.window)
            #expect(model.selection != g.address)
            #expect(table.selectedRow == row)
        }

        // Navigating elsewhere selects that function's row, without navigating back.
        model.go(to: other.address)
        try await Task.sleep(for: .milliseconds(300))
        Self.settle(h.window)
        #expect(table.selectedRow == list.row(of: other.address))
        #expect(model.currentFunctionAddress == other.address)
        h.window.close()
    }

    static func functionTable(in window: NSWindow) -> NSTableView? {
        func walk(_ v: NSView) -> NSTableView? {
            if let t = v as? NSTableView, t.delegate is LazyListView.Coordinator { return t }
            for s in v.subviews { if let t = walk(s) { return t } }
            return nil
        }
        return window.contentView.flatMap(walk)
    }

    /// The binary-searched token lookup matches the linear "first containing, else first ending
    /// at the caret" rule it replaced, including adjacent and empty spans.
    @Test func spanLookupMatchesLinearScan() {
        let token = CodeToken(kind: .variable, text: "x")
        let ranges = [(0, 3), (3, 2), (7, 0), (7, 4), (12, 1), (13, 5), (20, 0), (25, 3)]
        let spans = ranges.enumerated().map { i, r in
            PseudocodeController.Span(range: NSRange(location: r.0, length: r.1), line: i, token: token)
        }
        for offset in -1...30 {
            let linear = spans.first { NSLocationInRange(offset, $0.range) } ?? spans.first { NSMaxRange($0.range) == offset }
            #expect(PseudocodeController.span(at: offset, in: spans)?.line == linear?.line, "offset \(offset)")
        }
        #expect(PseudocodeController.span(at: 0, in: []) == nil)
    }
}
