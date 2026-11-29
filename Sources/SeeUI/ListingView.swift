import SwiftUI
import AppKit
import SeeCore
import SeeLoaders
import SeeSleigh
import SeeAnalysis

/// Row index for the whole-code listing. 16 bytes per row; built off the main actor.
struct ListingRow: Sendable {
    enum Kind: UInt8, Sendable { case header, instruction, data, blank }
    var address: Address
    var length: UInt16
    var kind: Kind
}

enum ListingBuilder {
    /// Rows for all code sections: function headers, analysed instructions, and undefined
    /// bytes as data rows (so every address is reachable).
    nonisolated static func build(_ p: Program) -> [ListingRow] {
        var rows: [ListingRow] = []
        let fns = p.functions().sorted { $0.address < $1.address }
        var fi = 0
        for sec in p.image.codeSections.sorted(by: { $0.address < $1.address }) {
            var cursor = sec.address
            let end = sec.address + sec.size
            rows.reserveCapacity(rows.count + Int(sec.size / 4))
            while fi < fns.count, fns[fi].address < sec.address { fi += 1 }
            func emitData(upTo limit: Address) {
                while cursor < limit {
                    let chunk = UInt16(min(UInt64(16 - Int(cursor % 16)), limit - cursor))
                    rows.append(ListingRow(address: cursor, length: chunk, kind: .data))
                    cursor += UInt64(chunk)
                }
            }
            while fi < fns.count, fns[fi].address < end {
                let f = fns[fi]
                fi += 1
                if f.address < cursor { continue }
                emitData(upTo: f.address)
                rows.append(ListingRow(address: f.address, length: 0, kind: .blank))
                rows.append(ListingRow(address: f.address, length: 0, kind: .header))
                for b in f.blocks.sorted(by: { $0.start < $1.start }) where b.start >= cursor {
                    emitData(upTo: b.start)
                    var a = b.start
                    for l in b.lengths {
                        rows.append(ListingRow(address: a, length: UInt16(l), kind: .instruction))
                        a += UInt64(l)
                    }
                    cursor = a
                }
            }
            emitData(upTo: end)
        }
        return rows
    }

    /// Index of the row showing `addr` (instruction/data row containing it).
    nonisolated static func row(for addr: Address, in rows: [ListingRow]) -> Int? {
        var lo = 0, hi = rows.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if rows[mid].address <= addr { lo = mid + 1 } else { hi = mid }
        }
        var i = lo - 1
        while i >= 0 {
            let r = rows[i]
            if r.kind == .instruction || r.kind == .data {
                return addr < r.address + UInt64(max(1, r.length)) ? i : (i + 1 < rows.count ? i + 1 : i)
            }
            if r.address < addr { return i }
            i -= 1
        }
        return rows.isEmpty ? nil : 0
    }
}

struct ListingRepresentable: NSViewRepresentable {
    var model: DocumentModel
    var onActivate: () -> Void = {}

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = true
        scroll.backgroundColor = .textBackgroundColor
        scroll.automaticallyAdjustsContentInsets = true
        let view = ListingNSView(model: model)
        view.onActivate = onActivate
        scroll.documentView = view
        view.rebuild()
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let view = scroll.documentView as? ListingNSView else { return }
        view.onActivate = onActivate
        _ = model.functionsRevision
        _ = model.annotationRevision
        _ = model.linkedAddresses
        _ = model.agentCursor
        _ = model.occurrenceText
        view.sync()
    }
}

/// Virtualised listing: draws only visible rows with cached attributed strings. Decoding of
/// visible instructions is batched through one engine borrow per draw.
final class ListingNSView: NSView {
    let model: DocumentModel
    /// Called on click so the enclosing pane takes focus.
    var onActivate: () -> Void = {}
    private var rows: [ListingRow] = []
    private var cache: [Int: NSAttributedString] = [:]
    private var builtRevision = -1
    private var annotationRevision = -1
    private var selectedRow: Int?
    private var lastSelection: Address?
    private var rowHeight: CGFloat = 17
    private var charWidth: CGFloat = 7.2
    private var building = false

    init(model: DocumentModel) {
        self.model = model
        super.init(frame: .zero)
        updateMetrics()
    }

    required init?(coder: NSCoder) { fatalError() }

    override var isFlipped: Bool { true }
    override var acceptsFirstResponder: Bool { true }
    override var isOpaque: Bool { true }

    private func updateMetrics() {
        let f = Theme.nsCodeFont
        rowHeight = ceil(f.ascender - f.descender + f.leading + 4)
        charWidth = ("M" as NSString).size(withAttributes: [.font: f]).width
    }

    func rebuild() {
        guard !building else { return }
        building = true
        let p = model.program
        let rev = model.functionsRevision
        Task.detached(priority: .userInitiated) {
            let rows = ListingBuilder.build(p)
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.building = false
                self.rows = rows
                self.builtRevision = rev
                self.cache.removeAll()
                self.resize()
                self.lastSelection = nil
                self.sync()
                self.needsDisplay = true
            }
        }
    }

    private func resize() {
        let width = max(enclosingScrollView?.contentSize.width ?? 800, charWidth * 140)
        setFrameSize(NSSize(width: width, height: CGFloat(rows.count) * rowHeight + 40))
    }

    override func viewDidEndLiveResize() {
        super.viewDidEndLiveResize()
        resize()
    }

    /// Pull state from the model (selection, revisions) and scroll if the selection moved.
    private var lastOccurrence: String?

    func sync() {
        if model.occurrenceText != lastOccurrence {
            lastOccurrence = model.occurrenceText
            needsDisplay = true
        }
        if model.functionsRevision != builtRevision { rebuild() }
        if model.annotationRevision != annotationRevision {
            annotationRevision = model.annotationRevision
            cache.removeAll()
            needsDisplay = true
        }
        if let sel = model.selection, sel != lastSelection, !rows.isEmpty {
            lastSelection = sel
            selectedRow = ListingBuilder.row(for: sel, in: rows)
            if let r = selectedRow { scrollToRow(r) }
            needsDisplay = true
        } else {
            needsDisplay = true
        }
    }

    private func scrollToRow(_ r: Int) {
        guard let clip = enclosingScrollView?.contentView else { return }
        let y = CGFloat(r) * rowHeight
        let visible = clip.documentVisibleRect
        if y < visible.minY + rowHeight * 2 || y > visible.maxY - rowHeight * 3 {
            let target = max(0, y - visible.height * 0.35)
            clip.scroll(to: NSPoint(x: visible.minX, y: target))
            enclosingScrollView?.reflectScrolledClipView(clip)
        }
    }

    // MARK: Drawing

    override func draw(_ dirtyRect: NSRect) {
        NSColor.textBackgroundColor.setFill()
        dirtyRect.fill()
        guard !rows.isEmpty else {
            let msg = model.status.isComplete ? "No code sections" : "Analysing… \(model.status.message)"
            (msg as NSString).draw(at: NSPoint(x: 16, y: 16), withAttributes: [.font: NSFont.systemFont(ofSize: 13), .foregroundColor: NSColor.secondaryLabelColor])
            return
        }
        let first = max(0, Int(dirtyRect.minY / rowHeight))
        let last = min(rows.count - 1, Int(dirtyRect.maxY / rowHeight) + 1)
        guard first <= last else { return }
        prepare(first...last)
        let linked = model.linkedAddresses
        let agent = model.agentCursor
        for i in first...last {
            let y = CGFloat(i) * rowHeight
            let r = rows[i]
            let rowRect = NSRect(x: 0, y: y, width: bounds.width, height: rowHeight)
            if i == selectedRow {
                NSColor.selectedContentBackgroundColor.withAlphaComponent(window?.isKeyWindow == true ? 0.28 : 0.14).setFill()
                rowRect.fill()
            } else if r.kind == .instruction, linked.contains(r.address) {
                NSColor.controlAccentColor.withAlphaComponent(0.12).setFill()
                rowRect.fill()
            }
            if let agent, r.kind == .instruction, agent == r.address {
                NSColor.systemPurple.setFill()
                NSRect(x: 0, y: y, width: 3, height: rowHeight).fill()
            }
            if let occ = model.occurrenceText, let str = cache[i]?.string { drawOccurrences(of: occ, in: str, y: y) }
            cache[i]?.draw(at: NSPoint(x: 12, y: y + 2))
        }
    }

    /// Boxes behind whole-word matches of the pseudocode's selected name (monospaced font, so
    /// columns map straight to x positions).
    private func drawOccurrences(of text: String, in line: String, y: CGFloat) {
        let ns = line as NSString, len = (text as NSString).length
        guard len > 0 else { return }
        var from = 0
        var rects: [NSRect] = []
        while from < ns.length {
            let r = ns.range(of: text, options: .literal, range: NSRange(location: from, length: ns.length - from))
            if r.location == NSNotFound { break }
            let before = r.location == 0 ? " " : ns.substring(with: NSRange(location: r.location - 1, length: 1))
            let after = NSMaxRange(r) >= ns.length ? " " : ns.substring(with: NSRange(location: NSMaxRange(r), length: 1))
            let isWord = { (c: String) in c.unicodeScalars.allSatisfy { CharacterSet.alphanumerics.contains($0) || $0 == "_" } }
            if !isWord(before) && !isWord(after) {
                rects.append(NSRect(x: 12 + CGFloat(r.location) * charWidth, y: y + 1, width: CGFloat(len) * charWidth, height: rowHeight - 2))
            }
            from = NSMaxRange(r)
        }
        OccurrenceStyle.drawOthers(rects)
    }

    private func prepare(_ range: ClosedRange<Int>) {
        let p = model.program
        let missing = range.filter { cache[$0] == nil }
        guard !missing.isEmpty else { return }
        let insnRows = missing.filter { rows[$0].kind == .instruction }
        let decoded = p.instructions(at: insnRows.map { rows[$0].address })
        var byRow: [Int: Instruction] = [:]
        for (k, i) in insnRows.enumerated() { if let d = decoded[k] { byRow[i] = d } }
        for i in missing { cache[i] = render(rows[i], insn: byRow[i], program: p) }
        if cache.count > 4000 {
            let keep = Set(range)
            cache = cache.filter { keep.contains($0.key) }
        }
    }

    private func render(_ r: ListingRow, insn: Instruction?, program p: Program) -> NSAttributedString {
        let s = NSMutableAttributedString()
        let font = Theme.nsCodeFont
        func add(_ t: String, _ c: NSColor, _ f: NSFont = Theme.nsCodeFont) { s.append(NSAttributedString(string: t, attributes: [.font: f, .foregroundColor: c])) }
        func pad(_ t: String, _ n: Int) -> String { t.count >= n ? t + " " : t + String(repeating: " ", count: n - t.count) }
        let addr = pad(r.address.paddedHex(digits: 9), 12)
        switch r.kind {
        case .blank:
            return s
        case .header:
            let name = p.name(at: r.address) ?? r.address.hex
            let callers = p.callers(of: r.address).count
            add(addr, Theme.address)
            add(name + ":", Theme.functionHeader, Theme.nsCodeFontBold)
            var extra = ""
            if let f = p.function(at: r.address) {
                if f.kind == .importStub { extra += "   ; import stub" }
                if f.isNoReturn { extra += "   ; noreturn" }
            }
            if callers > 0 { extra += "   ; \(callers) caller\(callers == 1 ? "" : "s")" }
            if let c = p.comment(at: r.address) { extra += "   ; \(c)" }
            add(extra, Theme.comment)
        case .instruction:
            add(addr, Theme.address)
            let bytes = p.image.bytes(at: r.address, count: Int(r.length)).map { $0.prefix(8).map { String(format: "%02x", $0) }.joined() } ?? ""
            add(pad(bytes, 17), Theme.bytes)
            guard let insn else { add("??", .systemRed); return s }
            let flow = insn.flow != .fallthrough
            add(pad(insn.mnemonic, 9), flow ? Theme.flowMnemonic : Theme.mnemonic)
            add(insn.operands, Theme.operand)
            var notes: [String] = []
            if let t = insn.target, let n = p.name(at: t) { notes.append(n) }
            else if let ref = p.xrefs(from: r.address).first(where: { !$0.kind.isCode }) {
                if let str = p.string(at: ref.to) { notes.append("\"" + str.value.prefix(60).replacingOccurrences(of: "\n", with: "\\n") + "\"") }
                else if let n = p.name(at: ref.to) { notes.append(n) }
            }
            if let c = p.comment(at: r.address) { notes.append(c) }
            if !notes.isEmpty {
                add("    ; ", Theme.comment)
                add(notes.joined(separator: " · "), p.comment(at: r.address) != nil ? Theme.comment : Theme.symbolRef)
            }
        case .data:
            add(addr, Theme.address)
            let b = p.image.bytes(at: r.address, count: Int(r.length))
            add(pad(b.map { $0.map { String(format: "%02x", $0) }.joined() } ?? "", 17), Theme.bytes)
            add(pad("db", 9), .secondaryLabelColor)
            add(b.map { $0.map { String(format: "0x%02x", $0) }.joined(separator: ", ") } ?? "(zero-fill)", .tertiaryLabelColor)
        }
        _ = font
        return s
    }

    // MARK: Interaction

    private func row(at point: NSPoint) -> Int? {
        let i = Int(point.y / rowHeight)
        return i >= 0 && i < rows.count ? i : nil
    }

    override func mouseDown(with event: NSEvent) {
        onActivate()
        window?.makeFirstResponder(self)
        guard let i = row(at: convert(event.locationInWindow, from: nil)) else { return }
        selectRow(i, recordHistory: false)
        if event.clickCount == 2 { followTarget() }
    }

    override func menu(for event: NSEvent) -> NSMenu? {
        guard let i = row(at: convert(event.locationInWindow, from: nil)) else { return nil }
        selectRow(i, recordHistory: false)
        let m = NSMenu()
        m.addItem(withTitle: "Rename…", action: #selector(renameAction), keyEquivalent: "n").keyEquivalentModifierMask = []
        m.addItem(withTitle: "Comment…", action: #selector(commentAction), keyEquivalent: ";").keyEquivalentModifierMask = []
        m.addItem(withTitle: "Toggle Bookmark", action: #selector(bookmarkAction), keyEquivalent: "")
        m.addItem(withTitle: "Follow Reference", action: #selector(followAction), keyEquivalent: "")
        m.addItem(.separator())
        m.addItem(withTitle: "Copy Address", action: #selector(copyAddress), keyEquivalent: "")
        m.addItem(withTitle: "Copy Line", action: #selector(copyLine), keyEquivalent: "")
        return m
    }

    private func selectRow(_ i: Int, recordHistory: Bool) {
        selectedRow = i
        let a = rows[i].address
        lastSelection = a
        if recordHistory { model.go(to: a) } else { model.go(to: a, origin: .history) }
        needsDisplay = true
    }

    private var selectedAddress: Address? { selectedRow.map { rows[$0].address } }

    private func followTarget() {
        guard let a = selectedAddress else { return }
        if let t = model.program.instruction(at: a)?.target { model.go(to: t); return }
        if let ref = model.program.xrefs(from: a).first { model.go(to: ref.to) }
    }

    @objc private func renameAction() { model.renameTarget = renameCandidate() }
    @objc private func commentAction() { model.commentTarget = selectedAddress }
    @objc private func bookmarkAction() { if let a = selectedAddress { model.toggleBookmark(a) } }
    @objc private func followAction() { followTarget() }
    @objc private func copyAddress() {
        guard let a = selectedAddress else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(a.hex, forType: .string)
    }
    @objc private func copyLine() {
        guard let i = selectedRow, let s = cache[i]?.string else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }

    /// Rename the referenced symbol if the line has one, otherwise the containing function / address.
    private func renameCandidate() -> Address? {
        guard let i = selectedRow else { return nil }
        let r = rows[i]
        if r.kind == .header { return r.address }
        if let t = model.program.instruction(at: r.address)?.target { return t }
        if let ref = model.program.xrefs(from: r.address).first(where: { !$0.kind.isCode }) { return ref.to }
        return model.program.function(containing: r.address)?.address ?? r.address
    }

    override func keyDown(with event: NSEvent) {
        let key = event.charactersIgnoringModifiers ?? ""
        let mods = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        switch (key, mods.isEmpty) {
        case ("n", true): renameAction()
        case (";", true): commentAction()
        case ("g", true): model.showGoTo = true
        case ("x", true): model.showInspector = true
        case (" ", true): model.mode = model.mode == .graph ? .listing : .graph
        case ("\t", true): model.mode = model.mode == .pseudocode ? .listing : .pseudocode
        case ("\r", true): followTarget()
        case ("\u{1b}", true): model.goBack()
        default:
            switch event.keyCode {
            case 125: moveSelection(+1)
            case 126: moveSelection(-1)
            case 121: moveSelection(+30)
            case 116: moveSelection(-30)
            default: super.keyDown(with: event)
            }
        }
    }

    private func moveSelection(_ delta: Int) {
        guard !rows.isEmpty else { return }
        var i = (selectedRow ?? 0) + delta
        i = max(0, min(rows.count - 1, i))
        while rows[i].kind == .blank, i + (delta > 0 ? 1 : -1) >= 0, i + (delta > 0 ? 1 : -1) < rows.count { i += delta > 0 ? 1 : -1 }
        selectRow(i, recordHistory: false)
        scrollToRow(i)
    }
}
