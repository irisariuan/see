import Testing
import Foundation
import AppKit
import SwiftUI
import SeeTools
@testable import SeeUI

/// Renaming with the Swift (or Objective-C) navigator open froze the app for ~11 s: the rename
/// counted as a function-set change, which rebuilt every index, and the Swift navigator was a
/// SwiftUI List whose whole type tree was re-diffed on the main actor. Renames must now cost
/// little main-thread time with the real window on screen.
@MainActor @Suite(.serialized) struct RenameResponsivenessTests {
    static var binary: String {
        let music = "/System/Applications/Music.app/Contents/MacOS/Music"
        return FileManager.default.fileExists(atPath: music) ? music : UIResponsivenessTests.calculator
    }

    @Test(arguments: [NavigatorTab.swift, .objc, .symbols])
    func renameWithNavigatorOpenStaysResponsive(_ tab: NavigatorTab) async throws {
        _ = NSApplication.shared
        let model = try await UIResponsivenessTests.document(Self.binary)
        model.tab = tab
        // A filter matching nearly everything opens modules and kind groups (old and new tree),
        // the state the freeze was reported in.
        if tab == .swift { model.filter = "e" }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1500, height: 900), styleMask: [.titled, .resizable],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: DocumentRootView(model: model).environment(AppModel.shared))
        defer { window.close() }
        // Wait for the navigator's content (and Swift metadata) to load.
        try await UIResponsivenessTests.until(timeout: .seconds(180)) {
            SelectionFollowTests.settle(window, turns: 1)
            switch tab {
            case .swift: return model.m6.swift != nil && SelectionFollowTests.find(NSOutlineView.self, in: window.contentView!).map { $0.numberOfRows > 0 } == true
            case .objc: return model.navigator.objcTree != nil
            default: return model.navigator.list != nil && !model.navigator.searching
            }
        }
        // Measure a quiet window: no decompilation in flight (its progress animation redraws).
        try await UIResponsivenessTests.until(timeout: .seconds(300)) {
            SelectionFollowTests.settle(window, turns: 1)
            return !model.decompiling && model.decompileActivity == nil
        }
        try await Task.sleep(for: .seconds(1))
        SelectionFollowTests.settle(window, turns: 10)

        // Idle baseline: the same 2 s window with no edit.
        let idleStart = SelectionFollowTests.threadCPU()
        let idleEnd = ContinuousClock.now + .seconds(2)
        while ContinuousClock.now < idleEnd {
            SelectionFollowTests.settle(window, turns: 2)
            try await Task.sleep(for: .milliseconds(10))
        }
        let idle = SelectionFollowTests.threadCPU() - idleStart
        print(String(format: "%@ idle: %.0f ms of main-thread CPU (2 s window)", "\(tab)", idle))

        let target = try #require(model.program.functions().first { $0.kind == .normal }?.address)
        let functionsRevision = model.functionsRevision
        var cpu = 0.0
        let probe = ProcessInfo.processInfo.environment["SEE_RENAME_PROBE"] != nil
        if probe { HangDetector.start(threshold: .milliseconds(12)); HangDetector.reset() }
        for i in 0..<3 {
            let start = SelectionFollowTests.threadCPU()
            model.rename(target, to: "renamed_for_test_\(i)")
            // Let the edit, the coalesced refresh and the navigator's rebuild run to completion.
            let end = ContinuousClock.now + .seconds(2)
            while ContinuousClock.now < end {
                SelectionFollowTests.settle(window, turns: 2)
                try await Task.sleep(for: .milliseconds(10))
            }
            cpu = max(cpu, SelectionFollowTests.threadCPU() - start)
        }
        if probe {
            for h in HangDetector.hangs.prefix(4) {
                print("HANG \(h.duration)")
                for f in h.stack.prefix(40) where f.contains("SeeUI") || f.contains("SwiftUI") || f.contains("AppKit") { print("  ", f) }
            }
            HangDetector.stop()
        }
        await model.edits.drain()
        print(String(format: "%@ on %@: worst rename %.0f ms of main-thread CPU (2 s window)", "\(tab)", (Self.binary as NSString).lastPathComponent, cpu))
        #expect(model.functionsRevision == functionsRevision, "a rename does not change the function set")
        #expect(model.program.name(at: target) == "renamed_for_test_2")
        // Other main-actor tests running in parallel share the main thread and make the numbers
        // meaningless; judge only a quiet run (`swift test --filter RenameResponsiveness`).
        // Before the fix a rename cost 2.6–11 s; now ~0.2 s.
        if idle < 300 {
            #expect(cpu < 600, "main-thread CPU per rename (includes 2 s of idle redraws)")
        } else {
            print("main thread busy with other tests (idle \(Int(idle)) ms); CPU bound not checked")
        }
        model.rename(target, to: "")
        await model.edits.drain()
    }
}
