import Testing
import Foundation
import AppKit
import SwiftUI
import SeeTools
@testable import SeeUI

/// Switching a pane from disassembly to pseudocode froze the app for ~6 s. The switch must not
/// block the main thread while the function decompiles and its text lays out.
@MainActor @Suite(.serialized) struct PaneSwitchTests {
    @Test(arguments: [false, true]) func listingToPseudocodeStaysResponsive(_ split: Bool) async throws {
        _ = NSApplication.shared
        let binary = ProcessInfo.processInfo.environment["SEE_SWITCH_BINARY"] ?? RenameResponsivenessTests.binary
        let model = try await UIResponsivenessTests.document(binary)
        let leaf = PaneLeaf(kind: .listing)
        // Alone, or beside a pseudocode pane (the default layout).
        model.layout.root = split ? .split(id: UUID(), axis: .horizontal, fraction: 0.5, first: .leaf(leaf), second: .leaf(PaneLeaf(kind: .pseudocode)))
                                  : .leaf(leaf)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1500, height: 900), styleMask: [.titled, .resizable],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: DocumentRootView(model: model).environment(AppModel.shared))
        defer { window.close() }
        let limit = ProcessInfo.processInfo.environment["SEE_SWITCH_MAX_INSNS"].flatMap(Int.init) ?? 150
        let f = try #require(model.program.functions().filter { $0.kind == .normal && $0.instructionCount < limit }
            .max { $0.instructionCount < $1.instructionCount })
        model.go(to: f.address)
        try await UIResponsivenessTests.until(timeout: .seconds(120)) {
            SelectionFollowTests.settle(window, turns: 1)
            return SelectionFollowTests.find(ListingNSView.self, in: window.contentView!) != nil
                && (!split || SelectionFollowTests.find(PseudoTextView.self, in: window.contentView!)?.controller?.shown?.address == f.address)
        }
        try await Task.sleep(for: .seconds(1))
        SelectionFollowTests.settle(window, turns: 10)

        HangDetector.start(threshold: .milliseconds(30))
        HangDetector.reset()
        let clock = ContinuousClock()
        let start = clock.now
        let logStart = model.activityLog.count
        model.layout.setKind(leaf.id, .pseudocode)
        let deadline = clock.now + .seconds(60)
        var shown = false
        while clock.now < deadline, !shown {
            SelectionFollowTests.settle(window, turns: 1)
            shown = SelectionFollowTests.find(PseudoTextView.self, in: window.contentView!)?.controller?.shown?.address == f.address
            try await Task.sleep(for: .milliseconds(10))
        }
        if !shown {
            print("not shown: decompiled \(model.decompiled?.address.hex ?? "nil") want \(f.address.hex), decompiling \(model.decompiling)")
            for e in model.activityLog.dropFirst(logStart).prefix(30) { print("  log:", e.text) }
        }
        #expect(shown, "pseudocode appears")
        let elapsed = clock.now - start
        // Let any work after the text appears land too.
        let end = clock.now + .seconds(1)
        while clock.now < end { SelectionFollowTests.settle(window, turns: 2); try await Task.sleep(for: .milliseconds(10)) }
        let runs = model.activityLog.dropFirst(logStart).filter { $0.text.hasPrefix("Decompiling ") }.count
        if runs > 1 || ProcessInfo.processInfo.environment["SEE_SWITCH_LOG"] != nil {
            for e in model.activityLog.dropFirst(logStart).prefix(60) { print("  log:", e.text) }
        }
        let hangs = HangDetector.hangs
        HangDetector.stop()
        let worst = hangs.map(\.duration).max() ?? .zero
        print("switch to pseudocode for \(f.instructionCount) instructions: shown after \(elapsed), worst main-thread block \(worst), \(runs) decompile runs")
        for h in hangs.sorted(by: { $0.duration > $1.duration }).prefix(3) {
            print("HANG \(h.duration) at \(h.site ?? "?")")
            for frame in h.stack.prefix(40) where frame.contains("SeeUI") || frame.contains("SeeDecompiler") || frame.contains("AppKit") || frame.contains("SwiftUI") {
                print("   ", frame)
            }
        }
        // The pane's appear/disappear hooks fired on every branch change, so each decompile
        // start swapped the view, cancelled itself and started again.
        // One pane appeared once, however often its content changed (decompiling → text).
        #expect(model.pseudocodeAppearances == (split ? 2 : 1), "appearances: \(model.pseudocodeAppearances)")
        #expect(model.visiblePseudocodePanes == (split ? 2 : 1))
        #expect(runs <= 1, "the function decompiles at most once (zero when cached)")
        #expect(worst < .milliseconds(250), "main thread blocked \(worst) while switching")
    }
}
