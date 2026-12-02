import Testing
import Foundation
import AppKit
import SwiftUI
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler
import SeeTypes
@testable import SeeUI

/// The look-up gesture (force click) on pseudocode tokens opens the preview for that object,
/// and every preview kind renders against a real binary. With SEE_PREVIEW_SNAPSHOTS=<dir> each
/// preview is also written there as a PNG.
@MainActor
@Suite(.serialized) struct ObjectPreviewViewTests {
    /// A mouse event at the middle of `range` in the pseudocode text view.
    static func event(at range: NSRange, in text: PseudoTextView) throws -> NSEvent {
        let lm = try #require(text.layoutManager), tc = try #require(text.textContainer)
        var r = lm.boundingRect(forGlyphRange: lm.glyphRange(forCharacterRange: range, actualCharacterRange: nil), in: tc)
        r = r.offsetBy(dx: text.textContainerOrigin.x, dy: text.textContainerOrigin.y)
        let p = text.convert(NSPoint(x: r.midX, y: r.midY), to: nil)
        return try #require(NSEvent.mouseEvent(with: .leftMouseDown, location: p, modifierFlags: [], timestamp: 0,
                                               windowNumber: text.window?.windowNumber ?? 0, context: nil, eventNumber: 0,
                                               clickCount: 1, pressure: 1))
    }

    /// Renders a preview offscreen until it settles; writes a PNG when snapshots are enabled.
    static func render(_ target: PeekTarget, model: DocumentModel, name: String) async throws -> NSView {
        let host = NSHostingView(rootView: ObjectPreview(model: model, target: target, close: nil))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 700, height: 700), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = NSAppearance(named: .aqua)
        window.contentView = host
        for _ in 0..<150 {  // decompiles and decodes land asynchronously
            SelectionFollowTests.settle(window, turns: 1)
            try await Task.sleep(for: .milliseconds(20))
        }
        let size = host.fittingSize
        #expect(size.width >= 300 && size.height >= 60, "\(name) preview is \(size)")
        if let dir = ProcessInfo.processInfo.environment["SEE_PREVIEW_SNAPSHOTS"] {
            host.frame = NSRect(origin: .zero, size: size)
            window.setContentSize(size)
            SelectionFollowTests.settle(window)
            if let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) {
                host.cacheDisplay(in: host.bounds, to: rep)
                try rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir).appendingPathComponent("\(name).png"))
            }
        }
        window.close()
        return host
    }

    @Test func forceClickOnACallPreviewsTheCallee() async throws {
        let h = try await SelectionFollowTests.harness()
        let facts = PeekFacts.of(h.model)
        let call = try #require(h.controller.allSpans.first { $0.token.kind == .function && $0.token.target.map(facts.isFunctionStart) == true },
                                "no resolved call in \(h.controller.shown?.name ?? "?")")
        h.text.quickLook(with: try Self.event(at: call.range, in: h.text))
        #expect(Peek.lastTarget == .function(call.token.target!))
        Peek.current?.close()

        // A force click on a local is not an object: the system look-up handles it instead.
        if let local = h.controller.allSpans.first(where: { $0.token.kind == .variable }) {
            try await Task.sleep(for: .seconds(1))  // past ForceClick.justFired
            let before = Peek.lastTarget
            h.text.quickLook(with: try Self.event(at: local.range, in: h.text))
            #expect(Peek.lastTarget == before)
        }
    }

    @Test func everyKindRenders() async throws {
        let model = try await UIResponsivenessTests.document(UIResponsivenessTests.textEdit)
        let p = model.program
        let f = try #require(p.functions().filter { $0.kind == .normal && $0.instructionCount > 40 && $0.instructionCount < 400 }.first)
        _ = try await Self.render(.function(f.address), model: model, name: "function")
        let s = try #require(p.strings().first { $0.value.count > 12 })
        _ = try await Self.render(.string(s.address), model: model, name: "string")
        let data = try #require(p.image.sections.first { $0.name == "__data" || $0.name == "__const" }?.address)
        _ = try await Self.render(.data(data), model: model, name: "data")
        _ = try await Self.render(.code(f.address + 8), model: model, name: "code")
        let types = TypeArchive.forProgram(p).allTypes()
        let type = try #require((types.first { $0.name == "CGRect" } ?? types.first)?.name)
        _ = try await Self.render(.type(type), model: model, name: "type")
    }
}
