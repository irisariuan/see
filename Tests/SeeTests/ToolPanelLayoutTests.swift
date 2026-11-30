import Testing
import Foundation
import AppKit
import SwiftUI
import SeeTools
@testable import SeeUI

/// Tool views shown in the bottom panel must fill it. `HSplitView` sizes to its children's
/// ideal height unless they can grow, which left the emulator's form clipped in a short strip.
@MainActor @Suite(.serialized) struct ToolPanelLayoutTests {
    static let workspace = Workspace(projectsDirectory: nil)

    static func model() async throws -> DocumentModel {
        let s = try workspace.open(path: "/System/Applications/Calculator.app/Contents/MacOS/Calculator")
        _ = await workspace.waitForAnalysis(s, timeout: 120)
        return DocumentModel(session: s)
    }

    static func splitViews(in v: NSView) -> [NSSplitView] {
        (v as? NSSplitView).map { [$0] } ?? [] + v.subviews.flatMap { splitViews(in: $0) }
    }

    @Test(arguments: [SeeTool.emulator, .typeEditor, .diff, .debugger])
    func splitToolFillsThePanel(_ tool: SeeTool) async throws {
        let model = try await Self.model()
        let size = NSSize(width: 1000, height: 360)
        let host = NSHostingView(rootView: tool.view(model).frame(maxWidth: .infinity, maxHeight: .infinity))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.borderless], backing: .buffered, defer: false)
        window.contentView = host
        host.frame = NSRect(origin: .zero, size: size)
        for _ in 0..<5 { host.layoutSubtreeIfNeeded(); try await Task.sleep(for: .milliseconds(20)) }
        let splits = Self.splitViews(in: host)
        let split = try #require(splits.max { $0.frame.height < $1.frame.height }, "\(tool) has a split view")
        // The split may sit below a header (debugger controls), but must reach the panel's bottom
        // and be much taller than a form's ideal height.
        let frame = split.convert(split.bounds, to: host)
        #expect(frame.height >= size.height * 0.6, "\(tool) split is \(frame.height) of \(size.height)")
        if tool == .emulator {
            #expect(abs(frame.height - size.height) < 1, "emulator fills the panel")
            if let dir = ProcessInfo.processInfo.environment["SEE_LAYOUT_SNAPSHOT_DIR"],
               let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) {
                host.cacheDisplay(in: host.bounds, to: rep)
                try rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir).appending(path: "emulator.png"))
            }
        }
    }
}
