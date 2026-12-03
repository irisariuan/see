import SwiftUI
import AppKit
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeTools

/// Hosts the hex document view in a scroll view with a column-offset ruler.
struct HexRepresentable: NSViewRepresentable {
    var model: DocumentModel
    var state: HexViewState

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = true
        scroll.backgroundColor = .textBackgroundColor
        scroll.automaticallyAdjustsContentInsets = true
        // macOS 14+ views don't clip by default: without this the column ruler's labels draw
        // past the pane into whatever sits beside it (the Data Inspector) when space is tight.
        scroll.clipsToBounds = true
        let view = HexDocumentNSView(model: model, state: state)
        scroll.documentView = view
        let ruler = HexColumnRuler(scrollView: scroll, document: view)
        scroll.horizontalRulerView = ruler
        scroll.hasHorizontalRuler = true
        scroll.rulersVisible = true
        state.view = view
        view.sync()
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let view = scroll.documentView as? HexDocumentNSView else { return }
        _ = model.selection
        _ = model.m6.byteSelection
        _ = model.annotationRevision
        _ = state.redrawToken
        _ = state.allowEditing
        view.applyAppearance(CodeAppearance.shared.revision)
        view.sync()
    }
}

/// Fixed header above the rows showing the byte offset of each column. As a ruler it scrolls
/// horizontally with the content and stays put vertically.
final class HexColumnRuler: NSRulerView {
    private weak var document: HexDocumentNSView?

    init(scrollView: NSScrollView, document: HexDocumentNSView) {
        self.document = document
        super.init(scrollView: scrollView, orientation: .horizontalRuler)
        clientView = document
        ruleThickness = document.rowHeight + 2
        reservedThicknessForMarkers = 0
        reservedThicknessForAccessoryView = 0
        clipsToBounds = true
        setAccessibilityElement(false)
    }

    required init(coder: NSCoder) { fatalError() }

    override var requiredThickness: CGFloat { (document?.rowHeight ?? 16) + 2 }
    override var isFlipped: Bool { true }

    override func draw(_ dirtyRect: NSRect) {
        NSColor.textBackgroundColor.setFill()
        bounds.fill()
        NSColor.separatorColor.setFill()
        NSRect(x: 0, y: bounds.height - 1, width: bounds.width, height: 1).fill()
        guard let doc = document else { return }
        let dx = convert(NSPoint.zero, from: doc).x
        let attrs: [NSAttributedString.Key: Any] = [.font: Theme.nsCodeFont, .foregroundColor: NSColor.tertiaryLabelColor]
        let y = (bounds.height - doc.rowHeight) / 2 + 1
        for i in 0..<16 {
            let label = String(format: "%02x", i) as NSString
            label.draw(at: NSPoint(x: dx + doc.hexX(i), y: y), withAttributes: attrs)
        }
        ("0123456789abcdef" as NSString).draw(at: NSPoint(x: dx + doc.asciiX(0), y: y), withAttributes: attrs)
        ("Address" as NSString).draw(at: NSPoint(x: dx + doc.margin, y: y), withAttributes: attrs)
    }
}

/// Virtualised hex view over the whole image: draws only the visible rows; row ↔ address
/// mapping comes from `HexLayout`, so scrolling across hundreds of MB costs nothing extra.
final class HexDocumentNSView: NSView, NSMenuItemValidation {
    let model: DocumentModel
    let state: HexViewState
    private(set) var layout: HexLayout
    private(set) var rowHeight: CGFloat = 17
    private var charWidth: CGFloat = 7.2
    let margin: CGFloat = 12
    private var addrDigits = 9
    private var lastSelection: Address?
    private var pendingNibble: UInt8?
    private var dragging = false
    private var patchGeneration = -1
    private var patched = HexRangeSet()

    /// Copy format used by ⌘C (the context menu sets it).
    var copyFormat: HexCopyFormat {
        get { HexCopyFormat(rawValue: UserDefaults.standard.string(forKey: "hexCopyFormat") ?? "") ?? .hex }
        set { UserDefaults.standard.set(newValue.rawValue, forKey: "hexCopyFormat") }
    }

    init(model: DocumentModel, state: HexViewState) {
        self.model = model
        self.state = state
        self.layout = HexLayout(image: model.program.image)
        super.init(frame: .zero)
        let top = layout.lastAddress ?? 0
        addrDigits = max(8, String(top, radix: 16).count)
        updateMetrics()
        setAccessibilityElement(true)
        setAccessibilityRole(.group)
        setAccessibilityRoleDescription("hex editor")
        setAccessibilityLabel("Hex bytes")
    }

    required init?(coder: NSCoder) { fatalError() }

    override var isFlipped: Bool { true }
    override var acceptsFirstResponder: Bool { true }
    override var isOpaque: Bool { true }

    private var appearanceRevision = CodeAppearance.shared.revision

    func applyAppearance(_ revision: Int) {
        guard revision != appearanceRevision else { return }
        appearanceRevision = revision
        updateMetrics()
        resizeFrame()
        needsDisplay = true
        enclosingScrollView?.horizontalRulerView?.needsDisplay = true
    }

    private func updateMetrics() {
        let f = Theme.nsCodeFont
        rowHeight = ceil(f.ascender - f.descender + f.leading + 4)
        charWidth = ("M" as NSString).size(withAttributes: [.font: f]).width
    }

    // MARK: Geometry (columns are character cells; the font is monospaced)

    private var hexStartCol: Int { addrDigits + 3 }
    private var asciiStartCol: Int { hexStartCol + 16 * 3 + 2 }
    private var totalCols: Int { asciiStartCol + 16 + 2 }
    func hexX(_ i: Int) -> CGFloat { margin + CGFloat(hexStartCol + i * 3 + (i >= 8 ? 1 : 0)) * charWidth }
    func asciiX(_ i: Int) -> CGFloat { margin + CGFloat(asciiStartCol + i) * charWidth }
    private func rowY(_ r: Int) -> CGFloat { CGFloat(r) * rowHeight }

    private var contentWidth: CGFloat { margin * 2 + CGFloat(totalCols) * charWidth }

    private func resizeFrame() {
        let width = max(enclosingScrollView?.contentSize.width ?? 600, contentWidth)
        let height = CGFloat(layout.rowCount) * rowHeight + rowHeight
        if frame.size != NSSize(width: width, height: height) { setFrameSize(NSSize(width: width, height: height)) }
    }

    override func resize(withOldSuperviewSize oldSize: NSSize) {
        super.resize(withOldSuperviewSize: oldSize)
        resizeFrame()
    }

    private var clipObserver: (any NSObjectProtocol)?
    /// Address to reveal once the scroll view has a size (the first sync runs before layout).
    private var pendingReveal: Address?

    override func viewDidMoveToSuperview() {
        super.viewDidMoveToSuperview()
        if let o = clipObserver { NotificationCenter.default.removeObserver(o); clipObserver = nil }
        guard let clip = superview else { return }
        clip.postsFrameChangedNotifications = true
        clipObserver = NotificationCenter.default.addObserver(forName: NSView.frameDidChangeNotification, object: clip, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.clipResized() }
        }
        resizeFrame()
    }

    private func clipResized() {
        resizeFrame()
        if let a = pendingReveal, (enclosingScrollView?.contentView.documentVisibleRect.height ?? 0) > 0 {
            pendingReveal = nil
            scrollTo(a, center: true)
        }
    }

    // MARK: State sync

    /// Pull state from the model: follow external selection changes, refresh after edits.
    func sync() {
        resizeFrame()
        if let sel = model.selection, sel != lastSelection {
            lastSelection = sel
            if let range = model.m6.byteSelection, range.count > 1, range.lowerBound == sel, layout.isMapped(sel) {
                // A listing row (or another view) selected a byte range: select all of it here.
                pendingNibble = nil
                state.anchor = range.lowerBound
                state.cursor = range.upperBound - 1
                DispatchQueue.main.async { [weak self] in self?.scrollTo(range.lowerBound, center: true) }
            } else if let a = layout.nearestMapped(sel, forward: true) ?? layout.nearestMapped(sel, forward: false), a != state.cursor {
                pendingNibble = nil
                state.cursor = a
                state.anchor = a
                DispatchQueue.main.async { [weak self] in self?.scrollTo(a, center: true) }
            }
        } else if state.cursor == nil, let first = layout.firstAddress {
            state.cursor = first
            state.anchor = first
        }
        needsDisplay = true
    }

    func scrollTo(_ a: Address, center: Bool) {
        guard let r = layout.rowIndex(for: a), let clip = enclosingScrollView?.contentView else { return }
        let y = rowY(r)
        let visible = clip.documentVisibleRect
        guard visible.height > 0 else { pendingReveal = a; return }
        if y < visible.minY + rowHeight || y > visible.maxY - rowHeight * 2 {
            let target: CGFloat
            if center { target = y - visible.height * 0.35 }
            else if y < visible.minY + rowHeight { target = y - rowHeight }
            else { target = y - visible.height + rowHeight * 2 }
            clip.scroll(to: NSPoint(x: visible.minX, y: max(0, min(target, frame.height - visible.height))))
            enclosingScrollView?.reflectScrolledClipView(clip)
        }
    }

    /// Select `range` (search results, external callers) and reveal it.
    func select(_ range: Range<Address>) {
        guard !range.isEmpty else { return }
        pendingNibble = nil
        state.anchor = range.lowerBound
        state.cursor = range.upperBound - 1
        publishCursor(range.lowerBound)
        scrollTo(range.lowerBound, center: true)
        needsDisplay = true
    }

    private func publishCursor(_ a: Address? = nil) {
        guard let c = a ?? state.cursor else { return }
        lastSelection = c
        // Share the selected range so the listing tints the same bytes.
        model.m6.byteSelection = state.selection.map { $0.lowerBound..<($0.upperBound + 1) }
        model.go(to: c, origin: .history)
        NSAccessibility.post(element: self, notification: .valueChanged)
    }

    // MARK: Byte classes

    private enum Shade: Int { case none, code, string, pointer, patched, match, selection }

    private func shadeColor(_ s: Shade) -> NSColor? {
        switch s {
        case .none: nil
        case .code: HexTint.code.fill
        case .string: HexTint.string.fill
        case .pointer: HexTint.pointer.fill
        case .patched: HexTint.patched.fill
        case .match: HexTint.match.fill
        case .selection:
            window?.isKeyWindow == true && window?.firstResponder === self
                ? .selectedTextBackgroundColor : .unemphasizedSelectedTextBackgroundColor
        }
    }

    private func refreshPatches() {
        let img = model.program.image
        let gen = img.patchGeneration
        guard gen != patchGeneration else { return }
        patchGeneration = gen
        patched = HexRangeSet(img.patches.map(\.range))
    }

    // MARK: Drawing

    private static let hexDigits: [unichar] = Array("0123456789abcdef".utf16)

    override func draw(_ dirtyRect: NSRect) {
        NSColor.textBackgroundColor.setFill()
        dirtyRect.fill()
        guard layout.rowCount > 0 else {
            ("No mapped segments" as NSString).draw(at: NSPoint(x: 16, y: 16), withAttributes: [.font: NSFont.systemFont(ofSize: 13), .foregroundColor: NSColor.secondaryLabelColor])
            return
        }
        refreshPatches()
        let first = max(0, Int(dirtyRect.minY / rowHeight))
        let last = min(layout.rowCount - 1, Int(dirtyRect.maxY / rowHeight) + 1)
        guard first <= last else { return }
        for r in first...last {
            guard let row = layout.row(r) else { continue }
            let y = rowY(r)
            switch row.kind {
            case .bytes: drawBytes(row, y: y)
            case .segment(let i): drawSegmentHeader(layout.segments[i], y: y)
            case .section(let i): drawSectionHeader(layout.sections[i], y: y)
            case .gap(let g): drawGap(g, y: y)
            }
        }
    }

    private func sizeText(_ n: UInt64) -> String { ByteCountFormatter.string(fromByteCount: Int64(clamping: n), countStyle: .memory) }

    private func drawSegmentHeader(_ seg: Segment, y: CGFloat) {
        let rect = NSRect(x: 0, y: y, width: bounds.width, height: rowHeight)
        NSColor.quaternarySystemFill.setFill()
        rect.fill()
        NSColor.separatorColor.setFill()
        NSRect(x: 0, y: y, width: bounds.width, height: 1).fill()
        let s = NSMutableAttributedString()
        s.append(NSAttributedString(string: seg.name, attributes: [.font: Theme.nsCodeFontBold, .foregroundColor: NSColor.labelColor]))
        var detail = "   \(seg.protection.description)   \(seg.vmaddr.hex) – \((seg.vmaddr + seg.vmsize).hex)   \(sizeText(seg.vmsize))"
        if seg.fileSize < seg.vmsize { detail += seg.fileSize == 0 ? "   zero-fill" : "   \(sizeText(seg.vmsize - seg.fileSize)) zero-fill" }
        s.append(NSAttributedString(string: detail, attributes: [.font: Theme.nsCodeFont, .foregroundColor: NSColor.secondaryLabelColor]))
        s.draw(at: NSPoint(x: margin, y: y + 2))
    }

    private func drawSectionHeader(_ sec: SeeLoaders.Section, y: CGFloat) {
        NSColor.separatorColor.withAlphaComponent(0.5).setFill()
        NSRect(x: margin, y: y + rowHeight - 1, width: max(0, asciiX(16) - margin), height: 1).fill()
        let s = NSMutableAttributedString()
        s.append(NSAttributedString(string: sec.fullName, attributes: [.font: Theme.nsCodeFont, .foregroundColor: NSColor.secondaryLabelColor]))
        let detail = "   \(sec.kind.rawValue)   \(sec.address.hex) – \(sec.range.upperBound.hex)   \(sizeText(sec.size))"
        s.append(NSAttributedString(string: detail, attributes: [.font: Theme.nsCodeFont, .foregroundColor: NSColor.tertiaryLabelColor]))
        s.draw(at: NSPoint(x: margin + 2 * charWidth, y: y + 2))
    }

    private func drawGap(_ g: Range<Address>, y: CGFloat) {
        NSColor.quaternarySystemFill.withAlphaComponent(0.5).setFill()
        NSRect(x: 0, y: y, width: bounds.width, height: rowHeight).fill()
        let text = "⋯   unmapped   \(g.lowerBound.hex) – \(g.upperBound.hex)   \(sizeText(g.upperBound - g.lowerBound))   ⋯"
        (text as NSString).draw(at: NSPoint(x: margin + CGFloat(hexStartCol) * charWidth, y: y + 2),
                                withAttributes: [.font: Theme.nsCodeFont, .foregroundColor: NSColor.tertiaryLabelColor])
    }

    private func drawBytes(_ row: HexRowInfo, y: CGFloat) {
        let img = model.program.image
        let vis = row.visible
        let data = img.availableBytes(at: vis.lowerBound, count: vis.count)
        let sel = state.selection
        let idx = state.index
        let matches = state.matches, mlen = state.matchLength
        var shades = [Shade](repeating: .none, count: 16)
        var bytes = [Int](repeating: -1, count: 16)   // -1 outside the row, -2 zero-fill
        for i in 0..<16 {
            let a = row.address &+ UInt64(i)
            guard vis.contains(a) else { continue }
            let k = Int(a - vis.lowerBound)
            bytes[i] = k < data.count ? Int(data[k]) : -2
            if let sel, sel.contains(a), sel.count > 1 || state.cursor == nil { shades[i] = .selection }
            else if mlen > 0, HexSearch.isInMatch(a, matches: matches, length: mlen) { shades[i] = .match }
            else if patched.contains(a) { shades[i] = .patched }
            else if let idx {
                if idx.pointers.contains(a) { shades[i] = .pointer }
                else if idx.strings.contains(a) { shades[i] = .string }
                else if idx.code.contains(a) { shades[i] = .code }
            }
        }
        // Backgrounds, merged across runs of the same shade.
        var i = 0
        while i < 16 {
            let s = shades[i]
            var j = i
            while j + 1 < 16, shades[j + 1] == s { j += 1 }
            if let c = shadeColor(s) {
                c.setFill()
                let pad = charWidth / 2
                NSRect(x: hexX(i) - pad, y: y, width: hexX(j) + 2 * charWidth + pad - (hexX(i) - pad), height: rowHeight).fill()
                NSRect(x: asciiX(i), y: y, width: asciiX(j + 1) - asciiX(i), height: rowHeight).fill()
            }
            i = j + 1
        }
        // Cursor.
        if let c = state.cursor, vis.contains(c) {
            let ci = Int(c - row.address)
            let focused = window?.firstResponder === self && window?.isKeyWindow == true
            let hexRect = NSRect(x: hexX(ci) - 1, y: y + 1, width: 2 * charWidth + 2, height: rowHeight - 2)
            let ascRect = NSRect(x: asciiX(ci), y: y + 1, width: charWidth, height: rowHeight - 2)
            let (active, other) = state.column == .hex ? (hexRect, ascRect) : (ascRect, hexRect)
            NSColor.controlAccentColor.withAlphaComponent(focused ? 0.45 : 0.25).setFill()
            NSBezierPath(roundedRect: active, xRadius: 3, yRadius: 3).fill()
            NSColor.controlAccentColor.withAlphaComponent(0.8).setStroke()
            let p = NSBezierPath(roundedRect: other.insetBy(dx: 0.5, dy: 0.5), xRadius: 2, yRadius: 2)
            p.lineWidth = 1
            p.stroke()
        }
        // Text: one attributed line per row, coloured per byte.
        var chars = [unichar](repeating: 0x20, count: totalCols)
        let addr = row.address.paddedHex(digits: addrDigits)
        for (k, u) in addr.utf16.enumerated() where k < chars.count { chars[k] = u }
        for i in 0..<16 {
            let h = hexStartCol + i * 3 + (i >= 8 ? 1 : 0), a = asciiStartCol + i
            switch bytes[i] {
            case -1: break
            case -2:
                chars[h] = 0xb7; chars[h + 1] = 0xb7; chars[a] = 0xb7
            default:
                let b = bytes[i]
                chars[h] = Self.hexDigits[b >> 4]; chars[h + 1] = Self.hexDigits[b & 0xf]
                chars[a] = (0x20..<0x7f).contains(b) ? unichar(b) : 0x2e
            }
        }
        var pendingCol: Int?
        if let n = pendingNibble, let c = state.cursor, vis.contains(c) {
            let ci = Int(c - row.address)
            let h = hexStartCol + ci * 3 + (ci >= 8 ? 1 : 0)
            chars[h] = Self.hexDigits[Int(n)]; chars[h + 1] = 0x5f
            pendingCol = h
        }
        let line = NSMutableAttributedString(string: String(utf16CodeUnits: chars, count: chars.count),
                                             attributes: [.font: Theme.nsCodeFont, .foregroundColor: NSColor.labelColor])
        line.addAttribute(.foregroundColor, value: NSColor.secondaryLabelColor, range: NSRange(location: 0, length: addrDigits))
        for i in 0..<16 where bytes[i] != -1 {
            let h = hexStartCol + i * 3 + (i >= 8 ? 1 : 0), a = asciiStartCol + i
            let b = bytes[i]
            let addrI = row.address &+ UInt64(i)
            let color: NSColor
            if b == -2 { color = .quaternaryLabelColor }
            else if patched.contains(addrI) { color = .systemRed }
            else if b == 0 { color = .tertiaryLabelColor }
            else { color = .labelColor }
            if color != .labelColor { line.addAttribute(.foregroundColor, value: color, range: NSRange(location: h, length: 2)) }
            let ac: NSColor = b == -2 ? .quaternaryLabelColor : (patched.contains(addrI) ? .systemRed : (b == 0 ? .quaternaryLabelColor : ((0x20..<0x7f).contains(b) ? .labelColor : .tertiaryLabelColor)))
            if ac != .labelColor { line.addAttribute(.foregroundColor, value: ac, range: NSRange(location: a, length: 1)) }
        }
        if let h = pendingCol {
            line.addAttributes([.foregroundColor: NSColor.controlAccentColor, .font: Theme.nsCodeFontBold], range: NSRange(location: h, length: 2))
        }
        line.draw(at: NSPoint(x: margin, y: y + 2))
    }

    // MARK: Hit testing

    private struct ByteHit { var address: Address; var column: HexViewState.Column }

    /// Byte under `p`; rows that aren't bytes snap to the nearest bytes row (for drags).
    private func byteHit(at p: NSPoint, snap: Bool) -> ByteHit? {
        guard layout.rowCount > 0 else { return nil }
        var r = Int(floor(p.y / rowHeight))
        if !snap, r < 0 || r >= layout.rowCount { return nil }
        r = max(0, min(layout.rowCount - 1, r))
        guard let row = layout.row(r) else { return nil }
        let target: HexRowInfo
        if row.kind == .bytes { target = row }
        else if snap, let j = layout.bytesRow(from: r, step: 1) ?? layout.bytesRow(from: r, step: -1), let tr = layout.row(j) { target = tr }
        else { return nil }
        let column: HexViewState.Column = p.x >= asciiX(0) - charWidth ? .ascii : .hex
        var i: Int
        if column == .ascii {
            i = Int(floor((p.x - asciiX(0)) / charWidth))
        } else {
            let rel = (p.x - hexX(0) + charWidth / 2) / charWidth
            i = rel < 24 ? Int(floor(rel / 3)) : Int(floor((rel - 1) / 3))
        }
        i = max(0, min(15, i))
        var a = target.address + UInt64(i)
        a = max(target.visible.lowerBound, min(target.visible.upperBound - 1, a))
        return ByteHit(address: a, column: column)
    }

    // MARK: Mouse

    override func mouseDown(with event: NSEvent) {
        window?.makeFirstResponder(self)
        let p = convert(event.locationInWindow, from: nil)
        guard let hit = byteHit(at: p, snap: false) else { return }
        pendingNibble = nil
        state.column = hit.column
        if event.modifierFlags.contains(.shift), let c = state.cursor {
            if state.anchor == nil { state.anchor = c }
        } else {
            state.anchor = hit.address
        }
        state.cursor = hit.address
        dragging = true
        publishCursor()
        needsDisplay = true
    }

    override func mouseDragged(with event: NSEvent) {
        guard dragging else { return }
        autoscroll(with: event)
        let p = convert(event.locationInWindow, from: nil)
        guard let hit = byteHit(at: p, snap: true), hit.address != state.cursor else { return }
        state.cursor = hit.address
        needsDisplay = true
    }

    override func mouseUp(with event: NSEvent) {
        if dragging { publishCursor() }
        dragging = false
    }

    override func menu(for event: NSEvent) -> NSMenu? {
        let p = convert(event.locationInWindow, from: nil)
        if let hit = byteHit(at: p, snap: false), !(state.selection?.contains(hit.address) ?? false) {
            state.anchor = hit.address
            state.cursor = hit.address
            state.column = hit.column
            publishCursor()
            needsDisplay = true
        }
        let m = NSMenu()
        for f in HexCopyFormat.allCases {
            let item = m.addItem(withTitle: L("Copy as \(f.title)"), action: #selector(copyAsAction(_:)), keyEquivalent: f == copyFormat ? "c" : "")
            item.representedObject = f.rawValue
            item.target = self
        }
        m.addItem(withTitle: L("Copy Address"), action: #selector(copyAddress), keyEquivalent: "").target = self
        m.addItem(.separator())
        m.addItem(withTitle: L("Show in Disassembly"), action: #selector(showInListing), keyEquivalent: "").target = self
        m.addItem(withTitle: L("Follow Pointer"), action: #selector(followPointer), keyEquivalent: "").target = self
        m.addItem(withTitle: L("Find…"), action: #selector(showFind), keyEquivalent: "f").target = self
        m.addItem(.separator())
        let edit = m.addItem(withTitle: L("Allow Editing"), action: #selector(toggleEditing), keyEquivalent: "")
        edit.target = self
        edit.state = state.allowEditing ? .on : .off
        return m
    }

    func validateMenuItem(_ item: NSMenuItem) -> Bool {
        switch item.action {
        case #selector(copy(_:)), #selector(copyAsAction(_:)): return state.selection != nil
        case #selector(followPointer): return pointerTarget() != nil
        default: return true
        }
    }

    // MARK: Actions

    @objc func copy(_ sender: Any?) { copySelection(as: copyFormat) }

    @objc private func copyAsAction(_ sender: NSMenuItem) {
        guard let f = (sender.representedObject as? String).flatMap(HexCopyFormat.init(rawValue:)) else { return }
        copyFormat = f
        copySelection(as: f)
    }

    @objc private func copyAddress() {
        guard let c = state.selection?.lowerBound else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(c.hex, forType: .string)
    }

    @objc private func showInListing() { if let c = state.cursor { model.revealInListing(c) } }
    @objc private func toggleEditing() { state.allowEditing.toggle(); pendingNibble = nil; needsDisplay = true }
    @objc private func showFind() { state.openSearch() }
    @objc private func followPointer() { if let t = pointerTarget() { model.go(to: t) } }

    /// Fixup-aware pointer stored at the cursor, when it points into the image.
    private func pointerTarget() -> Address? {
        guard let c = state.cursor, let t = model.program.image.pointer(at: c), layout.isMapped(t) else { return nil }
        return t
    }

    /// Standard Find menu items (⌘F / ⌘G / ⇧⌘G), when the app's menu sends them.
    @objc func performFindPanelAction(_ sender: Any?) { findAction(tag: (sender as? NSMenuItem)?.tag ?? 1) }
    override func performTextFinderAction(_ sender: Any?) { findAction(tag: (sender as? NSMenuItem)?.tag ?? 1) }

    private func findAction(tag: Int) {
        switch tag {
        case 2: state.step?(true)
        case 3: state.step?(false)
        default: state.openSearch()
        }
    }

    /// Bytes in the selection (zero-fill reads as zero; unmapped gaps are skipped). Capped at 16 MiB.
    func selectedBytes() -> [UInt8] {
        guard let sel = state.selection else { return [] }
        let img = model.program.image
        let cap: UInt64 = 16 << 20
        var out: [UInt8] = []
        var a = sel.lowerBound
        let end = sel.upperBound &+ 1
        while a < end, UInt64(out.count) < cap {
            guard layout.isMapped(a), let seg = img.segment(containing: a) else {
                guard let n = layout.nearestMapped(a, forward: true), n > a else { break }
                a = n
                continue
            }
            let stop = min(end, seg.range.upperBound, a + (cap - UInt64(out.count)))
            let n = Int(stop - a)
            let chunk = img.availableBytes(at: a, count: n)
            out.append(contentsOf: chunk)
            if chunk.count < n { out.append(contentsOf: repeatElement(0, count: n - chunk.count)) }
            a = stop
        }
        return out
    }

    private func copySelection(as f: HexCopyFormat) {
        let bytes = selectedBytes()
        guard !bytes.isEmpty else { NSSound.beep(); return }
        let name = state.selection.map { "data_" + $0.lowerBound.paddedHex(digits: 0) } ?? "bytes"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(f.format(bytes, name: name), forType: .string)
    }

    // MARK: Keyboard

    private var pageRows: Int {
        max(1, Int((enclosingScrollView?.contentView.documentVisibleRect.height ?? 300) / rowHeight) - 2)
    }

    override func keyDown(with event: NSEvent) {
        let mods = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        let shift = mods.contains(.shift)
        let cmd = mods.contains(.command)
        let key = event.charactersIgnoringModifiers?.lowercased() ?? ""
        if cmd {
            switch key {
            case "f": state.openSearch(); return
            case "g": state.step?(!shift); return
            case "c": copy(nil); return
            default: break
            }
        }
        switch event.keyCode {
        case 123: cmd ? moveToRowEdge(start: true, extend: shift) : moveBytes(-1, extend: shift); return
        case 124: cmd ? moveToRowEdge(start: false, extend: shift) : moveBytes(+1, extend: shift); return
        case 126: cmd ? moveTo(layout.firstAddress, extend: shift) : moveRows(-1, extend: shift); return
        case 125: cmd ? moveTo(layout.lastAddress, extend: shift) : moveRows(+1, extend: shift); return
        case 116: moveRows(-pageRows, extend: shift); return
        case 121: moveRows(+pageRows, extend: shift); return
        case 115: moveTo(layout.firstAddress, extend: shift); return
        case 119: moveTo(layout.lastAddress, extend: shift); return
        case 48:
            state.column = state.column == .hex ? .ascii : .hex
            pendingNibble = nil
            needsDisplay = true
            return
        case 53:
            if pendingNibble != nil { pendingNibble = nil; needsDisplay = true; return }
            if state.showSearch { state.showSearch = false; return }
            if let c = state.cursor { state.anchor = c; needsDisplay = true }
            return
        default: break
        }
        guard !cmd, !mods.contains(.control) else { super.keyDown(with: event); return }
        if state.allowEditing, let chars = event.characters, !chars.isEmpty {
            if state.column == .hex {
                if let v = UInt8(chars, radix: 16), chars.count == 1 { typeNibble(v); return }
            } else if let s = chars.unicodeScalars.first, s.isASCII, (0x20..<0x7f).contains(s.value) {
                typeByte(UInt8(s.value)); return
            }
        } else if !state.allowEditing, key == "g" {
            model.showGoTo = true
            return
        } else if !state.allowEditing, let ch = event.characters, ch.count == 1, ch.unicodeScalars.first.map({ (0x21..<0x7f).contains($0.value) }) == true {
            // Typing while editing is off: hint instead of silently ignoring.
            NSSound.beep()
            state.editingHint = true
            return
        }
        super.keyDown(with: event)
    }

    private func setCursor(_ a: Address, extend: Bool) {
        pendingNibble = nil
        if state.editError != nil { state.editError = nil }
        if !extend { state.anchor = a } else if state.anchor == nil { state.anchor = state.cursor ?? a }
        state.cursor = a
        scrollTo(a, center: false)
        publishCursor()
        needsDisplay = true
    }

    private func moveTo(_ a: Address?, extend: Bool) { if let a { setCursor(a, extend: extend) } }

    private func moveBytes(_ n: Int, extend: Bool) {
        guard let c = state.cursor else { moveTo(layout.firstAddress, extend: false); return }
        if let a = layout.address(c, offsetBy: n) { setCursor(a, extend: extend) }
    }

    private func moveRows(_ n: Int, extend: Bool) {
        guard let c = state.cursor, let r = layout.rowIndex(for: c), let row = layout.row(r) else {
            moveTo(layout.firstAddress, extend: false); return
        }
        let col = c - row.address
        let t = max(0, min(layout.rowCount - 1, r + n))
        guard let tr = layout.bytesRow(from: t, step: n) ?? layout.bytesRow(from: t, step: -n), let trow = layout.row(tr) else { return }
        let a = max(trow.visible.lowerBound, min(trow.visible.upperBound - 1, trow.address + col))
        setCursor(a, extend: extend)
    }

    private func moveToRowEdge(start: Bool, extend: Bool) {
        guard let c = state.cursor, let r = layout.rowIndex(for: c), let row = layout.row(r) else { return }
        setCursor(start ? row.visible.lowerBound : row.visible.upperBound - 1, extend: extend)
    }

    // MARK: Editing (through the program's undoable patch edits)

    private func typeNibble(_ v: UInt8) {
        guard let c = state.cursor else { return }
        if let hi = pendingNibble {
            pendingNibble = nil
            if write(hi << 4 | v, at: c) { advanceAfterWrite(c) }
        } else {
            pendingNibble = v
            state.anchor = c
        }
        needsDisplay = true
    }

    private func typeByte(_ b: UInt8) {
        guard let c = state.cursor else { return }
        if write(b, at: c) { advanceAfterWrite(c) }
    }

    private func advanceAfterWrite(_ c: Address) {
        if let n = layout.address(c, offsetBy: 1), n != c { setCursor(n, extend: false) }
        else { needsDisplay = true }
    }

    /// Patch one byte on the document's edit queue (re-analysis of the patched function runs
    /// there, not here). The cursor advances at once; a rejected write beeps and reports when
    /// the queue gets to it. Writes stay in typing order.
    private func write(_ b: UInt8, at a: Address) -> Bool {
        guard layout.isMapped(a) else {
            NSSound.beep()
            state.editError = "\(a.hex) is not mapped"
            return false
        }
        Task { [weak self] in
            guard let self else { return }
            if let error = await self.model.patch([b], at: a) {
                NSSound.beep()
                self.state.editError = error.message
            }
            self.patchGeneration = -1
            self.needsDisplay = true
        }
        return true
    }

    // MARK: Accessibility

    override func accessibilityValue() -> Any? {
        guard let c = state.cursor else { return "No byte selected" }
        let b = model.program.image.availableBytes(at: c, count: 1).first
        var s = "Address \(c.hex), " + (b.map { String(format: "byte 0x%02x", $0) } ?? "zero-fill")
        if let sel = state.selection, sel.count > 1 { s += ", \(sel.count) bytes selected" }
        return s
    }

    override func becomeFirstResponder() -> Bool { needsDisplay = true; return super.becomeFirstResponder() }
    override func resignFirstResponder() -> Bool { needsDisplay = true; pendingNibble = nil; return super.resignFirstResponder() }
}
