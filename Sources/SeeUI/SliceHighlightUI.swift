import AppKit
import SeeCore
import SeeAnalysis
import SeeDecompiler

/// A data-flow slice highlighted in the pseudocode (lines and tokens) and the listing
/// (instruction rows). Escape in either view clears it.
struct SliceHighlight: Equatable {
    var function: Address
    var direction: SliceDirection
    /// What the slice started from (for the status text).
    var seed: String
    /// Displayed pseudocode lines (0-based) and tokens in the slice.
    var lines: Set<Int>
    var tokens: Set<TokenRef>
    /// Def-use: lines that define the variable.
    var definitionLines: Set<Int>
    var addresses: Set<Address>

    var title: String {
        let kind = switch direction {
        case .backward: "Backward slice"
        case .forward: "Forward slice"
        case .defUse: "Def-use"
        }
        return "\(kind) of \(seed): \(lines.count) line\(lines.count == 1 ? "" : "s")"
    }

    static let lineColor = NSColor.systemOrange.withAlphaComponent(0.2)
    static let definitionColor = NSColor.systemGreen.withAlphaComponent(0.24)
    static let tokenColor = NSColor.systemOrange
}

extension DocumentModel {
    /// Slice from token `token` of line `line` of the displayed pseudocode and highlight it.
    func highlightSlice(_ direction: SliceDirection, line: Int, token: Int) {
        guard let shown = decompiled else { return }
        let dec = session.decompiler
        let seedText = shown.lines[safe: line]?.tokens[safe: token]?.text ?? "selection"
        Task {
            let result: Result<SliceHighlight, SeeError> = await Task.detached(priority: .userInitiated) {
                do throws(SeeError) {
                    let flow = try dec.decompileWithDataFlow(shown.address)
                    return .success(try DocumentModel.slice(direction, shown: shown, flow: flow, line: line, token: token, seedText: seedText))
                } catch {
                    return .failure(error)
                }
            }.value
            guard decompiled?.address == shown.address else { return }
            switch result {
            case .success(let h):
                sliceHighlight = h
            case .failure(let e):
                sliceHighlight = nil
                NSSound.beep()
                presentSliceError(e.message)
            }
        }
    }

    func clearSliceHighlight() { if sliceHighlight != nil { sliceHighlight = nil } }

    private func presentSliceError(_ message: String) {
        let alert = NSAlert()
        alert.messageText = L("No data-flow slice here")
        alert.informativeText = message
        alert.runModal()
    }

    /// Compute the slice on the data-flow decompilation and map it to the displayed one. When
    /// both are the same text (the usual case: Ghidra on both) tokens map one to one; otherwise
    /// (another backend on screen) lines map through instruction addresses.
    nonisolated static func slice(_ direction: SliceDirection, shown: DecompiledFunction, flow: DecompiledFunction,
                                  line: Int, token: Int, seedText: String) throws(SeeError) -> SliceHighlight {
        let aligned = shown.lines.count == flow.lines.count
            && zip(shown.lines, flow.lines).allSatisfy { $0.tokens.count == $1.tokens.count }
        var seed: LocalSlice?
        if aligned {
            seed = DataFlowSlicer.seed(for: TokenRef(line: line, token: token), in: flow)
        } else if shown.lines.indices.contains(line), shown.lines[line].tokens.indices.contains(token) {
            // Another backend's text: the Ghidra token printed from the same instruction (the same
            // name first), else the variable by name.
            let t = shown.lines[line].tokens[token]
            var candidates: [TokenRef] = []
            if let a = t.address {
                for (li, l) in flow.lines.enumerated() {
                    for (ti, ft) in l.tokens.enumerated() where ft.address == a && ft.dataFlowVarnode != nil && ft.kind != .constant {
                        candidates.append(TokenRef(line: li, token: ti))
                    }
                }
            }
            let same = candidates.first { flow.lines[$0.line].tokens[$0.token].baseName == t.baseName }
            if let r = same ?? (t.kind == .constant ? nil : candidates.first) {
                seed = DataFlowSlicer.seed(for: r, in: flow)
            } else {
                seed = DataFlowSlicer.seed(variable: t.baseName, in: flow)
            }
        }
        guard let g = flow.dataFlow, let seed, !seed.isEmpty else {
            throw .notFound("“\(seedText)” has no data flow (pick a variable, parameter or operator)")
        }
        let s = DataFlowSlicer.compute(direction, g, from: seed)
        let p = DataFlowSlicer.project(s, direction: direction, in: flow)
        var h = SliceHighlight(function: shown.address, direction: direction, seed: seedText, lines: Set(p.lines),
                               tokens: Set(p.tokens), definitionLines: Set(p.definitionLines), addresses: Set(p.addresses))
        if !aligned {
            h.tokens = []
            h.definitionLines = []
            h.lines = Set(shown.lines.indices.filter { i in shown.lines[i].tokens.contains { $0.address.map(h.addresses.contains) == true } })
        }
        return h
    }
}

extension PseudocodeController {
    /// Slice items for the context menu at `offset`.
    func sliceMenuItems(at offset: Int) -> [NSMenuItem] {
        guard session == nil, let sp = tokenSpan(at: offset) ?? span(at: offset),
              [.variable, .parameter, .global, .constant, .field].contains(sp.token.kind) else { return [] }
        let line = sp.line, index = sp.index
        var items: [NSMenuItem] = [.separator()]
        items.append(ClosureMenuItem("Highlight Backward Slice") { [weak self] in self?.model.highlightSlice(.backward, line: line, token: index) })
        items.append(ClosureMenuItem("Highlight Forward Slice") { [weak self] in self?.model.highlightSlice(.forward, line: line, token: index) })
        items.append(ClosureMenuItem("Highlight Def-Use") { [weak self] in self?.model.highlightSlice(.defUse, line: line, token: index) })
        if model.sliceHighlight != nil {
            items.append(ClosureMenuItem("Clear Slice Highlight  ⎋") { [weak self] in self?.model.clearSliceHighlight() })
        }
        return items
    }

    /// Line and token rectangles of the active slice.
    func sliceRects(in tv: NSTextView) -> (lines: [NSRect], definitions: [NSRect], tokens: [NSRect]) {
        guard let h = model.sliceHighlight, let d = shown, h.function == d.address,
              let lm = tv.layoutManager, let tc = tv.textContainer, lm.numberOfGlyphs > 0 else { return ([], [], []) }
        let origin = tv.textContainerOrigin
        let width = max(tv.bounds.width, tv.enclosingScrollView?.contentSize.width ?? 0)
        let length = (tv.string as NSString).length
        func lineRect(_ i: Int) -> NSRect {
            let g = lm.glyphIndexForCharacter(at: min(lineRanges[i].location, max(0, length - 1)))
            var b = lm.lineFragmentRect(forGlyphAt: min(g, lm.numberOfGlyphs - 1), effectiveRange: nil).offsetBy(dx: origin.x, dy: origin.y)
            b.origin.x = 0
            b.size.width = width
            return b
        }
        let lines = h.lines.filter { $0 < lineRanges.count }.sorted()
        let defs = lines.filter(h.definitionLines.contains)
        var tokens: [NSRect] = []
        if !h.tokens.isEmpty {
            for sp in allSpans where h.tokens.contains(TokenRef(line: sp.line, token: sp.index)) {
                let gr = lm.glyphRange(forCharacterRange: sp.range, actualCharacterRange: nil)
                tokens.append(lm.boundingRect(forGlyphRange: gr, in: tc).offsetBy(dx: origin.x, dy: origin.y))
            }
        }
        return (lines.filter { !h.definitionLines.contains($0) }.map(lineRect), defs.map(lineRect), tokens)
    }

    func drawSlice(in tv: NSTextView) {
        let r = sliceRects(in: tv)
        guard !r.lines.isEmpty || !r.definitions.isEmpty else { return }
        SliceHighlight.lineColor.setFill()
        for l in r.lines { l.fill() }
        SliceHighlight.definitionColor.setFill()
        for l in r.definitions { l.fill() }
        for t in r.tokens {
            let box = NSBezierPath(roundedRect: t.insetBy(dx: -2, dy: 0), xRadius: 3, yRadius: 3)
            SliceHighlight.tokenColor.withAlphaComponent(0.22).setFill()
            box.fill()
            SliceHighlight.tokenColor.withAlphaComponent(0.85).setStroke()
            box.lineWidth = 1
            box.stroke()
        }
    }
}
