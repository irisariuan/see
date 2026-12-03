import SwiftUI
import AppKit
import SeeCore
import SeeLoaders
import SeeSleigh
import SeeAnalysis
import SeeTools
import SeeTypes

/// One materialized row of the listing.
struct ListingRow: Sendable {
    /// `item`: one line of a defined data item (`line` holds it). `comment`: one line of a
    /// plate, pre or post comment (`note` holds it).
    enum Kind: UInt8, Sendable { case header, instruction, data, blank, item, comment }
    var address: Address
    var length: UInt16
    var kind: Kind
    var line: DataLine? = nil
    var note: ListingNote? = nil
}

/// Store one record per basic block or unmapped code range. Rows are resolved from these
/// records on demand, including for sections that span millions of instructions.
/// The last listing index a document built, so a new listing pane (switching from
/// pseudocode, say) shows at once. Valid while every input it was built from is current.
struct ListingCache: Sendable {
    var functions: Int
    var notes: Int
    var annotations: Int
    var collapsed: Set<Address>
    var rows: ListingIndex
}

struct ListingIndex: Sendable {
    private nonisolated static let stride = 32

    private enum Content: Sendable {
        case marker(ListingRow.Kind)
        case data(first: UInt64)
        case fixedInstructions(width: UInt8)
        case instructions(lengths: [UInt8], checkpoints: [UInt64])
        /// The lines of one defined data item (DataItems+Render.swift).
        case item(lines: [DataLine])
        /// Plate, pre or post comment lines attached to `start` (ListingNotes).
        case notes([ListingNote])
    }

    private struct Span: Sendable {
        var row: Int
        var start: Address
        var end: Address
        var content: Content
    }

    private var spans: [Span] = []
    private(set) var count = 0
    var isEmpty: Bool { count == 0 }

    nonisolated init() {}

    /// Defined data items with their rendered lines, in address order (consumed by `appendData`).
    private var items: [(range: Range<Address>, lines: [DataLine])] = []
    private var itemCursor = 0
    private var notes = ListingNotes()

    /// `codeFlows` are user code flows (instructions without a function header); `items` are
    /// defined data items with their lines, shown in place of raw bytes.
    nonisolated init(sections: [SeeLoaders.Section], functions: [FunctionInfo], fixedWidth: Bool,
                     codeFlows: [UserCodeFlow] = [], items: [(range: Range<Address>, lines: [DataLine])] = [],
                     notes: ListingNotes = ListingNotes()) {
        self.items = items.filter { !$0.lines.isEmpty }
        self.notes = notes
        // Functions and headerless code flows, by entry.
        var units: [(entry: Address, blocks: [BasicBlock], header: Bool)] = functions.map { ($0.address, $0.blocks, true) }
        if !codeFlows.isEmpty {
            units += codeFlows.map { ($0.entry, $0.blocks, false) }
            units.sort { $0.entry < $1.entry }
        }
        var fi = 0
        for section in sections {
            var cursor = section.address
            let end = section.address + section.size
            while fi < units.count, units[fi].entry < cursor { fi += 1 }
            while fi < units.count, units[fi].entry < end {
                let f = units[fi]
                fi += 1
                if f.entry < cursor { continue }
                appendData(from: cursor, to: f.entry)
                cursor = max(cursor, f.entry)
                if f.header {
                    append(.marker(.blank), from: cursor, to: cursor, rows: 1)
                    appendNotes(self.notes.plate[cursor], at: cursor)
                    append(.marker(.header), from: cursor, to: cursor, rows: 1)
                }
                for block in f.blocks.sorted(by: { $0.start < $1.start }) where block.start >= cursor {
                    appendData(from: cursor, to: block.start)
                    cursor = max(cursor, appendBlock(block, fixedWidth: fixedWidth, plateShown: f.header ? f.entry : nil))
                }
            }
            appendData(from: cursor, to: end)
        }
        self.items = []
        self.notes = ListingNotes()
    }

    private nonisolated mutating func appendNotes(_ lines: [ListingNote]?, at address: Address) {
        guard let lines, !lines.isEmpty else { return }
        append(.notes(lines), from: address, to: address, rows: lines.count)
    }

    private nonisolated mutating func append(_ content: Content, from start: Address, to end: Address, rows: Int) {
        guard rows > 0 else { return }
        spans.append(Span(row: count, start: start, end: end, content: content))
        count += rows
    }

    /// Raw bytes between `start` and `end`, with defined data items in place of their bytes.
    private nonisolated mutating func appendData(from start: Address, to end: Address) {
        var cursor = start
        while itemCursor < items.count, items[itemCursor].range.upperBound <= cursor { itemCursor += 1 }
        while itemCursor < items.count, items[itemCursor].range.lowerBound < end {
            let it = items[itemCursor]
            itemCursor += 1
            guard it.range.lowerBound >= cursor else { continue }
            appendRaw(from: cursor, to: it.range.lowerBound)
            let itemEnd = min(it.range.upperBound, end)
            appendNotes(notes.above(it.range.lowerBound, plateShown: false), at: it.range.lowerBound)
            append(.item(lines: it.lines), from: it.range.lowerBound, to: itemEnd, rows: it.lines.count)
            appendNotes(notes.post[it.range.lowerBound], at: it.range.lowerBound)
            cursor = itemEnd
        }
        appendRaw(from: cursor, to: end)
    }

    private nonisolated mutating func appendRaw(from start: Address, to end: Address) {
        guard start < end else { return }
        let first = min(16 - start % 16, end - start)
        let rest = end - start - first
        append(.data(first: first), from: start, to: end, rows: 1 + Int(rest / 16) + (rest % 16 == 0 ? 0 : 1))
    }

    private nonisolated mutating func appendBlock(_ block: BasicBlock, fixedWidth: Bool, plateShown: Address? = nil) -> Address {
        let lengths = block.lengths
        guard let width = lengths.first else { return block.start }
        // Comment lines above or below an instruction split the block into runs around them.
        if !notes.isEmpty {
            var cursor = block.start
            var runStart = block.start
            var run: [UInt8] = []
            var split = false
            for w in lengths {
                if let above = notes.above(cursor, plateShown: cursor == plateShown) {
                    appendRun(start: runStart, lengths: run, fixedWidth: fixedWidth)
                    appendNotes(above, at: cursor)
                    run = []; runStart = cursor; split = true
                }
                run.append(w)
                if let below = notes.post[cursor] {
                    appendRun(start: runStart, lengths: run, fixedWidth: fixedWidth)
                    appendNotes(below, at: cursor)
                    run = []; runStart = cursor + UInt64(w); split = true
                }
                cursor += UInt64(w)
            }
            if split {
                appendRun(start: runStart, lengths: run, fixedWidth: fixedWidth)
                return cursor
            }
        }
        return appendRun(start: block.start, lengths: lengths, fixedWidth: fixedWidth)
    }

    @discardableResult
    private nonisolated mutating func appendRun(start: Address, lengths: [UInt8], fixedWidth: Bool) -> Address {
        guard let width = lengths.first else { return start }
        let block = (start: start, lengths: lengths)
        if fixedWidth {
            let end = block.start + UInt64(width) * UInt64(lengths.count)
            append(.fixedInstructions(width: width), from: block.start, to: end, rows: lengths.count)
            return end
        }
        var checkpoints: [UInt64] = []
        var offset: UInt64 = 0
        for (i, width) in lengths.enumerated() {
            if i % Self.stride == 0 { checkpoints.append(offset) }
            offset += UInt64(width)
        }
        let end = block.start + offset
        append(.instructions(lengths: lengths, checkpoints: checkpoints), from: block.start, to: end, rows: lengths.count)
        return end
    }

    nonisolated subscript(index: Int) -> ListingRow {
        let span = spans[Self.lastMatching(spans.count) { spans[$0].row <= index }]
        let row = index - span.row
        switch span.content {
        case .marker(let kind):
            return ListingRow(address: span.start, length: 0, kind: kind)
        case .data(let first):
            let address = row == 0 ? span.start : span.start + first + UInt64(row - 1) * 16
            return ListingRow(address: address, length: UInt16(row == 0 ? first : min(16, span.end - address)), kind: .data)
        case .fixedInstructions(let width):
            return ListingRow(address: span.start + UInt64(row) * UInt64(width), length: UInt16(width), kind: .instruction)
        case .instructions(let lengths, let checkpoints):
            let group = row / Self.stride
            let offset = lengths[(group * Self.stride)..<row].reduce(checkpoints[group]) { $0 + UInt64($1) }
            return ListingRow(address: span.start + offset, length: UInt16(lengths[row]), kind: .instruction)
        case .item(let lines):
            let l = lines[row]
            return ListingRow(address: l.address, length: UInt16(clamping: l.size), kind: .item, line: l)
        case .notes(let lines):
            return ListingRow(address: span.start, length: 0, kind: .comment, note: lines[row])
        }
    }

    nonisolated func row(for address: Address) -> Int? {
        guard !spans.isEmpty else { return nil }
        var i = Self.lastMatching(spans.count) { spans[$0].start <= address }
        guard i >= 0 else { return 0 }
        // Comment lines below an instruction share its address: the instruction's row wins.
        while i > 0, case .notes = spans[i].content { i -= 1 }
        let span = spans[i]
        guard address < span.end else { return i + 1 < spans.count ? spans[i + 1].row : count - 1 }
        let offset = address - span.start
        switch span.content {
        case .marker, .notes:
            return span.row
        case .data(let first):
            return span.row + (offset < first ? 0 : 1 + Int((offset - first) / 16))
        case .fixedInstructions(let width):
            return span.row + Int(offset / UInt64(width))
        case .instructions(let lengths, let checkpoints):
            let group = Self.lastMatching(checkpoints.count) { checkpoints[$0] <= offset }
            var row = group * Self.stride
            var end = checkpoints[group] + UInt64(lengths[row])
            while offset >= end {
                row += 1
                end += UInt64(lengths[row])
            }
            return span.row + row
        case .item(let lines):
            // The deepest line containing the address (headers come before their members).
            var best = 0
            for (i, l) in lines.enumerated() where l.address <= address {
                if address < l.address + UInt64(max(1, l.size)) { best = i }
            }
            return span.row + best
        }
    }

    /// Sections the listing shows: code and stubs plus every mapped data section (so defined
    /// data and data references can be shown in place), in address order, without overlaps.
    nonisolated static func sections(of image: LoadedImage) -> [SeeLoaders.Section] {
        let candidates = image.sections.filter { $0.size > 0 && $0.address > 0 && image.isMapped($0.address) }
            .sorted { $0.address < $1.address }
        var out: [SeeLoaders.Section] = []
        for s in candidates where out.last.map({ $0.address + $0.size <= s.address }) ?? true { out.append(s) }
        return out
    }

    private nonisolated static func lastMatching(_ count: Int, _ predicate: (Int) -> Bool) -> Int {
        var low = 0, high = count
        while low < high {
            let mid = (low + high) / 2
            if predicate(mid) { low = mid + 1 } else { high = mid }
        }
        return low - 1
    }
}

struct ListingRepresentable: NSViewRepresentable {
    var model: DocumentModel
    var onActivate: () -> Void = {}
    @AppStorage("showCodeLineNumbers") private var showLineNumbers = false
    @AppStorage("padCodeLineNumbers") private var padLineNumbers = false
    @AppStorage("showSourceLines") private var showSourceLines = false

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
        view.showLineNumbers = showLineNumbers
        scroll.documentView = view
        // Switching to the listing (from pseudocode, say) shows the last built index at once
        // instead of an empty view while it rebuilds.
        if !view.seedFromCache() { view.rebuild() }
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let view = scroll.documentView as? ListingNSView else { return }
        view.onActivate = onActivate
        _ = model.functionsRevision
        _ = model.annotationRevision
        _ = model.linkedAddresses
        _ = model.sliceHighlight
        _ = model.agentCursor
        _ = model.occurrenceText
        _ = model.codeBreakpoints
        _ = model.debugCoverage
        _ = model.referenceFlash
        _ = model.m6.byteSelection
        _ = model.m6.displayNames
        view.showLineNumbers = showLineNumbers
        view.padLineNumbers = padLineNumbers
        view.showSourceLines = showSourceLines && model.m6.hasDebugInfo
        view.debugPath = model.m6.debugPath
        view.applyAppearance(CodeAppearance.shared.revision)
        view.sync()
    }
}

/// Virtualised listing with an asynchronously decoded viewport.
final class ListingNSView: NSView {
    let model: DocumentModel
    /// Called on click so the enclosing pane takes focus.
    var onActivate: () -> Void = {}
    var showLineNumbers = false {
        didSet { if showLineNumbers != oldValue { resize(); needsDisplay = true } }
    }
    var padLineNumbers = false {
        didSet { if padLineNumbers != oldValue { needsDisplay = true } }
    }
    /// Annotate instructions that start a DWARF line-table row with "file:line".
    var showSourceLines = false {
        didSet { if showSourceLines != oldValue { invalidateRows(); needsDisplay = true } }
    }
    var debugPath: String? {
        didSet { if debugPath != oldValue { invalidateRows(); needsDisplay = true } }
    }
    private var sourceLines: [Address: DebugInfoQueries.SourceLine] = [:]
    private var lastDisplayNames = DisplayNames.empty
    /// With line numbers a breakpoint is a red capsule behind its number (Xcode style), so no
    /// separate breakpoint column is needed; without them it is a dot in an 18 pt column.
    private var breakpointWidth: CGFloat { showLineNumbers ? 0 : 18 }
    private lazy var breakpointAnimator: BreakpointAnimator = {
        let a = BreakpointAnimator()
        a.onFrame = { [weak self] in
            guard let self else { return }
            let v = self.visibleRect
            self.setNeedsDisplay(NSRect(x: 0, y: v.minY, width: self.breakpointWidth + self.lineNumberWidth, height: v.height))
        }
        return a
    }()
    private var lineNumberWidth: CGFloat {
        showLineNumbers ? ceil(CGFloat(max(2, String(rows.count).count)) * charWidth) + 14 : 0
    }
    private var codeX: CGFloat { breakpointWidth + lineNumberWidth + 7 }
    private var rows = ListingIndex()
    private var cache: [Int: NSAttributedString] = [:]
    private var instructions: [Int: Instruction] = [:]
    private var decodeGeneration = 0
    private var decoding = false
    private var builtRevision = -1
    private var annotationRevision = -1
    /// `ListingAnnotations.layoutRevision` the rows were built with (plate/pre/post comments).
    private var notesRevision = 0
    private var selectedRow: Int?
    private var lastSelection: Address?
    private var rowHeight: CGFloat = 17
    private var charWidth: CGFloat = 7.2
    private var buildingRevision: Int?
    /// Data item headers (struct/array) whose members are hidden in this pane.
    private var collapsedItems = Set<Address>()
    private let buildJob = LatestTask()
    private let decodeJob = LatestTask()

    init(model: DocumentModel) {
        self.model = model
        super.init(frame: .zero)
        updateMetrics()
    }

    required init?(coder: NSCoder) { fatalError() }

    override var isFlipped: Bool { true }
    override var acceptsFirstResponder: Bool { true }
    override var isOpaque: Bool { true }

    private var appearanceRevision = CodeAppearance.shared.revision

    /// Font or colour theme changed: re-measure and redraw every row with the new attributes.
    func applyAppearance(_ revision: Int) {
        guard revision != appearanceRevision else { return }
        appearanceRevision = revision
        updateMetrics()
        cache.removeAll(keepingCapacity: true)
        resize()
        if let r = selectedRow { scrollToRow(r) }
        needsDisplay = true
    }

    private func updateMetrics() {
        let f = Theme.nsCodeFont
        rowHeight = ceil(f.ascender - f.descender + f.leading + 4)
        charWidth = ("M" as NSString).size(withAttributes: [.font: f]).width
    }

    /// Build the line index off the main actor. A newer functions revision supersedes a build in
    /// flight (latest wins); asking again for the revision being built does nothing.
    func rebuild(force: Bool = false) {
        let rev = model.functionsRevision
        guard force || buildingRevision != rev else { return }
        buildingRevision = rev
        let p = model.program
        let collapsed = collapsedItems
        // The build reads the current annotations: `sync` need not rebuild again for them.
        let notes = ListingAnnotations.existing(for: p)?.layoutRevision ?? 0
        let annotations = model.annotationRevision
        if annotationRevision < 0 { annotationRevision = annotations; notesRevision = notes }
        needsDisplay = true
        buildJob.start(priority: .userInitiated) { [weak self] isCurrent in
            let rows = await EngineAsync.listingIndex(p, collapsed: collapsed)
            guard isCurrent(), let self else { return }
            self.buildingRevision = nil
            self.rows = rows
            self.builtRevision = rev
            self.model.listingCache = ListingCache(functions: rev, notes: notes, annotations: annotations, collapsed: collapsed, rows: rows)
            self.invalidateRows()
            self.resize()
            self.lastSelection = nil
            self.sync()
            self.needsDisplay = true
        }
    }

    /// Take the document's last built index when it is still current. True when it was.
    func seedFromCache() -> Bool {
        guard let c = model.listingCache, c.functions == model.functionsRevision,
              c.notes == (ListingAnnotations.existing(for: model.program)?.layoutRevision ?? 0),
              model.program.image.exceptionTables.isEmpty || c.annotations == model.annotationRevision else { return false }
        rows = c.rows
        collapsedItems = c.collapsed
        builtRevision = c.functions
        notesRevision = c.notes
        annotationRevision = model.annotationRevision
        resize()
        return true
    }

    private func resize() {
        let width = max(enclosingScrollView?.contentSize.width ?? 800, codeX + charWidth * 140)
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
        if model.m6.displayNames != lastDisplayNames {
            lastDisplayNames = model.m6.displayNames
            invalidateRows()
        }
        if model.annotationRevision != annotationRevision {
            annotationRevision = model.annotationRevision
            invalidateRows()
            needsDisplay = true
            let layout = ListingAnnotations.existing(for: model.program)?.layoutRevision ?? 0
            if layout != notesRevision {
                notesRevision = layout
                rebuild(force: true)
            } else if !model.program.image.exceptionTables.isEmpty {
                // Exception notes name handlers and funclets: a rename changes their text.
                rebuild(force: true)
            }
        }
        if let sel = model.selection, sel != lastSelection, !rows.isEmpty {
            lastSelection = sel
            selectedRow = rows.row(for: sel)
            if let r = selectedRow { scrollToRow(r) }
            needsDisplay = true
        } else {
            needsDisplay = true
        }
        if let f = model.referenceFlash, f != flashShown, !rows.isEmpty {
            flashShown = f
            if let r = rows.row(for: f.address) {
                ReferenceFlash.show(in: self, rect: NSRect(x: 0, y: CGFloat(r) * rowHeight, width: bounds.width, height: rowHeight))
            }
        }
    }

    private var flashShown: ReferenceFlash?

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
            let msg = !model.status.isComplete ? "Analysing… \(model.status.message)"
                : (buildingRevision != nil || builtRevision < 0) ? "Loading listing…" : "No code sections"
            (msg as NSString).draw(at: NSPoint(x: 16, y: 16), withAttributes: [.font: NSFont.systemFont(ofSize: 13), .foregroundColor: NSColor.secondaryLabelColor])
            return
        }
        // Draw the whole dirty rect, not just the visible part: responsive scrolling asks for
        // overdraw above and below the viewport, and rows drawn there are ready when scrolled in.
        let visible = dirtyRect.intersection(bounds)
        guard !visible.isEmpty else { return }
        let first = max(0, Int(visible.minY / rowHeight))
        let last = min(rows.count - 1, Int(visible.maxY / rowHeight) + 1)
        guard first <= last else { return }
        prepare(first...last)
        let linked = model.linkedAddresses
        let slice = model.sliceHighlight?.addresses ?? []
        let agent = model.agentCursor
        let breakpoints = model.codeBreakpoints
        breakpointAnimator.sync(breakpoints)
        let coverage = model.debugCoverage
        // A multi-byte range selected in the hex view (or by clicking a row) is tinted here too.
        let bytes = model.m6.byteSelection.flatMap { r in model.selection.map(r.contains) == true && r.count > 1 ? r : nil }
        let gutterWidth = breakpointWidth + lineNumberWidth
        let highlights = ListingHighlights(program: model.program)
        NSColor.separatorColor.setFill()
        NSRect(x: gutterWidth, y: dirtyRect.minY, width: 1, height: dirtyRect.height).fill()
        let numberStyle: [NSAttributedString.Key: Any] = [.font: Theme.nsCodeFont, .foregroundColor: NSColor.secondaryLabelColor]
        for i in first...last {
            let y = CGFloat(i) * rowHeight
            let r = rows[i]
            let rowRect = NSRect(x: 0, y: y, width: bounds.width, height: rowHeight)
            if let tint = highlights.color(for: r) {
                tint.setFill()
                rowRect.fill()
            }
            if i == selectedRow {
                NSColor.selectedContentBackgroundColor.withAlphaComponent(window?.isKeyWindow == true ? 0.28 : 0.14).setFill()
                rowRect.fill()
            } else if r.kind == .instruction, linked.contains(r.address) {
                NSColor.controlAccentColor.withAlphaComponent(0.12).setFill()
                rowRect.fill()
            } else if r.kind == .instruction, slice.contains(r.address) {
                SliceHighlight.lineColor.setFill()
                rowRect.fill()
            } else if let bytes, r.kind == .instruction || r.kind == .data || r.kind == .item,
                      r.address < bytes.upperBound, r.address + UInt64(max(1, r.length)) > bytes.lowerBound {
                NSColor.selectedContentBackgroundColor.withAlphaComponent(0.12).setFill()
                rowRect.fill()
            }
            if let agent, r.kind == .instruction, agent == r.address {
                NSColor.systemPurple.setFill()
                NSRect(x: 0, y: y, width: 3, height: rowHeight).fill()
            }
            if let occ = model.occurrenceText, let str = cache[i]?.string { drawOccurrences(of: occ, in: str, y: y) }
            if !coverage.isEmpty, r.kind == .instruction, coverage.contains(r.address) {
                // Executed by a debugger trace: a green bar just right of the gutter.
                NSColor.systemGreen.withAlphaComponent(0.85).setFill()
                NSRect(x: gutterWidth + 1, y: y, width: 3, height: rowHeight).fill()
            }
            let progress = r.kind == .instruction ? breakpointAnimator.progress(r.address, isSet: breakpoints.contains(r.address)) : 0
            // Drawn after the row highlight so it covers it: the whole gutter cell, full row height.
            let number = showLineNumbers ? PseudocodeGutter.lineNumber(i + 1, of: rows.count, pad: padLineNumbers) as NSString : nil
            if progress > 0 || number != nil {
                BreakpointMarker.draw(cell: NSRect(x: 0, y: y, width: gutterWidth, height: rowHeight), progress: progress,
                                      number: number, at: NSPoint(x: gutterWidth - 7 - (number?.size(withAttributes: numberStyle).width ?? 0), y: y + 2),
                                      attributes: numberStyle)
            }
            if let line = cache[i] {
                line.draw(at: NSPoint(x: codeX, y: y + 2))
            } else if r.kind == .instruction {
                // Not decoded yet: address and bytes now, the mnemonic when the decode lands.
                render(r, insn: nil, program: model.program, placeholder: true).draw(at: NSPoint(x: codeX, y: y + 2))
            }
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
                rects.append(NSRect(x: codeX + CGFloat(r.location) * charWidth, y: y + 1, width: CGFloat(len) * charWidth, height: rowHeight - 2))
            }
            from = NSMaxRange(r)
        }
        OccurrenceStyle.drawOthers(rects)
    }

    private func invalidateRows() {
        decodeGeneration += 1
        cache.removeAll(keepingCapacity: true)
        instructions.removeAll(keepingCapacity: true)
        sourceLines.removeAll(keepingCapacity: true)
    }

    /// Rows decoded ahead of the viewport in each direction, so fast scrolling lands on rows
    /// that are already rendered.
    private var prefetchRows: Int { max(64, Int(visibleRect.height / rowHeight) * 2) }
    private static let maxBatch = 512

    private func prepare(_ range: ClosedRange<Int>) {
        let p = model.program
        // The drawn rows first, then a margin around the viewport (nearest rows first).
        let view = visibleRect
        let vFirst = max(0, Int(view.minY / rowHeight)), vLast = min(rows.count - 1, Int(view.maxY / rowHeight) + 1)
        let lo = max(0, min(range.lowerBound, vFirst) - prefetchRows)
        let hi = min(rows.count - 1, max(range.upperBound, vLast) + prefetchRows)
        var order = Array(range)
        if vFirst <= vLast { order += vFirst...vLast }
        for d in 1...max(1, prefetchRows) {
            if vLast + d <= hi { order.append(vLast + d) }
            if vFirst - d >= lo { order.append(vFirst - d) }
        }
        var seen = Set<Int>()
        var pending: [(row: Int, item: ListingRow)] = []
        for i in order where cache[i] == nil && seen.insert(i).inserted {
            let row = rows[i]
            if row.kind == .instruction { if pending.count < Self.maxBatch { pending.append((i, row)) } }
            else if range.contains(i) { cache[i] = render(row, insn: nil, program: p) }
        }
        if cache.count > 6000 {
            let keep = lo...hi
            cache = cache.filter { keep.contains($0.key) }
            instructions = instructions.filter { keep.contains($0.key) }
        }
        guard !decoding, !pending.isEmpty else { return }
        decoding = true
        let pool = model.interactiveEngines
        let generation = decodeGeneration
        let batch = pending
        let session = showSourceLines ? model.session : nil
        let dsymPath = debugPath
        // One viewport decode at a time; the next draw requests whatever is still missing.
        decodeJob.start(priority: .userInitiated) { [weak self] _ in
            let addresses = batch.map(\.item.address)
            // Stack displacements show frame member names (`[sp, #var_28]`).
            let decoded = await StackFrameListing.rewrite(p, await EngineAsync.decode(pool, addresses: addresses))
            let lines = await EngineAsync.sourceLines(session, at: addresses, dsymPath: dsymPath)
            guard let self else { return }
            self.decoding = false
            if self.decodeGeneration == generation {
                self.sourceLines.merge(lines) { a, _ in a }
                for (i, row) in batch.enumerated() {
                    let instruction = i < decoded.count ? decoded[i] : nil
                    self.instructions[row.row] = instruction
                    self.cache[row.row] = self.render(row.item, insn: instruction, program: p)
                }
            }
            self.needsDisplay = true
        }
    }

    private func render(_ r: ListingRow, insn: Instruction?, program p: Program, placeholder: Bool = false) -> NSAttributedString {
        let s = NSMutableAttributedString()
        let font = Theme.nsCodeFont
        func add(_ t: String, _ c: NSColor, _ f: NSFont = Theme.nsCodeFont) { s.append(NSAttributedString(string: t, attributes: [.font: f, .foregroundColor: c])) }
        func pad(_ t: String, _ n: Int) -> String { t.count >= n ? t + " " : t + String(repeating: " ", count: n - t.count) }
        let addr = pad(r.address.paddedHex(digits: 9), 12)
        switch r.kind {
        case .blank:
            return s
        case .comment:
            guard let note = r.note else { return s }
            add(addr, Theme.address)
            add(note.kind == .plate ? "; " + note.text : "  ; " + note.text, Theme.comment, note.kind == .plate ? Theme.nsCodeFontBold : Theme.nsCodeFont)
        case .header:
            let name = model.prettyName(p.name(at: r.address) ?? r.address.hex)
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
            guard let insn else { if !placeholder { add("??", .systemRed) }; return s }
            let flow = insn.flow != .fallthrough
            add(pad(insn.mnemonic, 9), flow ? Theme.flowMnemonic : Theme.mnemonic)
            add(ListingAnnotationEditor.renderedOperands(p, insn), Theme.operand)
            var notes: [String] = []
            if let t = insn.target, let n = p.name(at: t) { notes.append(model.prettyName(n)) }
            else if let ref = p.xrefs(from: r.address).first(where: { !$0.kind.isCode }) {
                if let str = p.string(at: ref.to) { notes.append("\"" + str.value.prefix(60).replacingOccurrences(of: "\n", with: "\\n") + "\"") }
                else if let n = p.name(at: ref.to) { notes.append(model.prettyName(n)) }
            }
            if showSourceLines, let line = sourceLines[r.address], line.rowAddress == r.address {
                add("    ; ▸ \(line.fileName):\(line.line)", Theme.address)
            }
            if let c = p.comment(at: r.address) { notes.append(c) }
            let repeatable = p.repeatableComments(at: r.address)
            notes += repeatable
            if !notes.isEmpty {
                add("    ; ", Theme.comment)
                add(notes.joined(separator: " · "), p.comment(at: r.address) != nil || !repeatable.isEmpty ? Theme.comment : Theme.symbolRef)
            }
        case .item:
            guard let line = r.line else { return s }
            add(addr, Theme.address)
            let b = p.image.bytes(at: r.address, count: min(8, Int(r.length)))
            add(pad(b.map { $0.map { String(format: "%02x", $0) }.joined() } ?? "", 17), Theme.bytes)
            var lead = String(repeating: "  ", count: line.depth)
            if line.isHeader { lead += collapsedItems.contains(line.address) ? "▸ " : "▾ " }
            add(lead, Theme.comment)
            if let label = line.label {
                add(label + " ", Theme.operand)
            } else if line.depth == 0, let n = p.name(at: r.address) {
                add(model.prettyName(n) + " ", Theme.functionHeader)
            }
            add(pad(line.directive, 9), line.isHeader ? Theme.flowMnemonic : Theme.mnemonic)
            add(line.value, line.value.hasPrefix("\"") || line.value.hasPrefix("u\"") ? Theme.palette.constant : Theme.operand)
            var notes: [String] = []
            if let t = line.target {
                notes.append(p.string(at: t).map { "\"" + $0.value.prefix(60).replacingOccurrences(of: "\n", with: "\\n") + "\"" }
                             ?? model.prettyName(p.label(for: t)))
            }
            let comment = line.depth == 0 ? p.comment(at: r.address) : nil
            if let comment { notes.append(comment) }
            if line.depth == 0 { notes += p.repeatableComments(at: r.address) }
            if !notes.isEmpty {
                add("    ; ", Theme.comment)
                add(notes.joined(separator: " · "), comment != nil ? Theme.comment : Theme.symbolRef)
            }
        case .data:
            add(addr, Theme.address)
            let b = p.image.bytes(at: r.address, count: Int(r.length))
            // Same 8-byte cap as instruction rows: the full 16 bytes are in the db operands, and
            // printing all 32 hex digits here pushed the row past the view's 140-column width.
            add(pad(b.map { $0.prefix(8).map { String(format: "%02x", $0) }.joined() } ?? "", 17), Theme.bytes)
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
        let point = convert(event.locationInWindow, from: nil)
        guard let i = row(at: point) else { return }
        if point.x < breakpointWidth + lineNumberWidth {
            if rows[i].kind == .instruction, event.clickCount == 1 {
                model.toggleCodeBreakpoint(at: rows[i].address)
                needsDisplay = true
            }
            return
        }
        selectRow(i, recordHistory: false)
        if event.clickCount == 2 {
            if let line = rows[i].line, line.isHeader, line.target == nil { toggleCollapsed(line.address) } else { followTarget() }
        }
    }

    // MARK: Force click

    private var forceStage = ForceClick.Stage()

    override func pressureChange(with event: NSEvent) {
        if forceStage.isForceClick(event) { peek(at: convert(event.locationInWindow, from: nil)) }
    }

    /// The system's look-up gesture (force click or three-finger tap, per the user's setting).
    override func quickLook(with event: NSEvent) {
        guard !ForceClick.justFired else { return }
        peek(at: convert(event.locationInWindow, from: nil))
    }

    /// Peeks at what the row refers to (branch/call target, data reference), else the row itself.
    private func peek(at point: NSPoint) {
        guard let i = row(at: point) else { return }
        let r = rows[i]
        let target = instructions[i]?.target ?? r.line?.target ?? model.program.xrefs(from: r.address).first?.to ?? r.address
        let rect = NSRect(x: max(point.x - 1, 0), y: CGFloat(i) * rowHeight, width: 2, height: rowHeight)
        Peek.show(model: model, address: target, relativeTo: rect, of: self)
    }

    override func menu(for event: NSEvent) -> NSMenu? {
        guard let i = row(at: convert(event.locationInWindow, from: nil)) else { return nil }
        selectRow(i, recordHistory: false)
        let m = NSMenu()
        if rows[i].kind == .instruction {
            m.addItem(CodeToolsMenu.at(rows[i].address, in: model))
            for item in SymbolicSheet.menuItems(at: rows[i].address, in: model) { m.addItem(item) }
            m.addItem(.separator())
        }
        let address = rows[i].address
        m.addItem(ClosureMenuItem("Show in Hex") { [weak model] in model?.revealInHex(address) })
        if let plugins = PluginsModel.shared.addressMenu(address, in: model) { m.addItem(plugins) }
        if rows[i].kind == .data || rows[i].kind == .item {
            m.addItem(ClosureMenuItem("Edit Type…") { [weak model] in model?.editDataType(at: address) })
        }
        if let line = rows[i].line, line.isHeader {
            let collapsed = collapsedItems.contains(line.address)
            m.addItem(ClosureMenuItem(collapsed ? "Expand" : "Collapse") { [weak self] in self?.toggleCollapsed(line.address) })
        }
        m.addItem(model.dataDefinitionMenu(at: address, row: rows[i].kind == .item ? rows[i].line?.item : nil))
        if let frame = model.stackFrameMenuItem(at: address) { m.addItem(frame) }
        for item in model.listingAnnotationMenus(at: address, isInstruction: rows[i].kind == .instruction) { m.addItem(item) }
        m.addItem(.separator())
        m.addItem(withTitle: L("Rename…"), action: #selector(renameAction), keyEquivalent: "n").keyEquivalentModifierMask = []
        m.addItem(withTitle: L("Comment…"), action: #selector(commentAction), keyEquivalent: ";").keyEquivalentModifierMask = []
        m.addItem(withTitle: L("Toggle Bookmark"), action: #selector(bookmarkAction), keyEquivalent: "")
        m.addItem(withTitle: L("Follow Reference"), action: #selector(followAction), keyEquivalent: "")
        m.addItem(ClosureMenuItem("Show All References") { [weak model] in
            model?.referencesTarget = ReferencesRequest(address: address, outgoing: false)
        })
        m.addItem(.separator())
        m.addItem(withTitle: L("Copy Address"), action: #selector(copyAddress), keyEquivalent: "")
        m.addItem(withTitle: L("Copy Line"), action: #selector(copyLine), keyEquivalent: "")
        return m
    }

    private func selectRow(_ i: Int, recordHistory: Bool) {
        selectedRow = i
        let a = rows[i].address
        lastSelection = a
        model.m6.byteSelection = a..<(a + UInt64(max(1, rows[i].length)))
        if recordHistory { model.go(to: a) } else { model.go(to: a, origin: .history) }
        needsDisplay = true
    }

    private var selectedAddress: Address? { selectedRow.map { rows[$0].address } }
    private var selectedInstruction: Address? { selectedRow.flatMap { rows[$0].kind == .instruction ? rows[$0].address : nil } }
    /// The data item the selected row belongs to (its start), if any.
    private var selectedItemStart: Address? { selectedRow.flatMap { rows[$0].line?.item } }

    /// Show or hide the members of a struct/array header line.
    private func toggleCollapsed(_ address: Address) {
        if collapsedItems.remove(address) == nil { collapsedItems.insert(address) }
        rebuild(force: true)
    }

    private func followTarget() {
        guard let a = selectedAddress else { return }
        if let i = selectedRow, let t = instructions[i]?.target ?? rows[i].line?.target { model.go(to: t); return }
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
        if let t = instructions[i]?.target ?? r.line?.target { return t }
        if let line = r.line { return line.item }
        if let ref = model.program.xrefs(from: r.address).first(where: { !$0.kind.isCode }) { return ref.to }
        return model.program.function(containing: r.address)?.address ?? r.address
    }

    override func keyDown(with event: NSEvent) {
        let key = event.charactersIgnoringModifiers ?? ""
        let mods = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        // * (shift-8 on most layouts): make an array of the selected item.
        if event.characters == "*", mods.subtracting([.shift, .numericPad]).isEmpty {
            if let a = selectedAddress { model.promptArray(at: selectedItemStart ?? a) }
            return
        }
        switch (key, mods.isEmpty) {
        case ("n", true): renameAction()
        case (";", true): commentAction()
        case ("g", true): model.showGoTo = true
        case ("x", true): model.showInspector = true
        case (" ", true): model.mode = model.mode == .graph ? .listing : .graph
        case ("\t", true): model.mode = model.mode == .pseudocode ? .listing : .pseudocode
        case ("\r", true): followTarget()
        case ("\u{1b}", true): if model.sliceHighlight != nil { model.clearSliceHighlight() } else { model.goBack() }
        // Code/data definition (IDA keys): C code, D cycle data size, A string, U undefine, * array.
        case ("c", true): if let a = selectedAddress { model.defineCode(at: a) }
        case ("d", true): if let a = selectedAddress { model.cycleDataSize(at: a) }
        case ("a", true): if let a = selectedAddress { model.makeString(at: a) }
        case ("u", true): if let a = selectedAddress { model.undefine(at: a) }
        // Operand annotations (IDA keys): M equate, T struct offset, H decimal/hex, R char,
        // O offset, - negate, ~ invert.
        case ("m", true): if let a = selectedInstruction { model.promptEquate(at: a) }
        case ("t", true): if let a = selectedInstruction { model.promptStructOffset(at: a) }
        case ("h", true): if let a = selectedInstruction { model.toggleOperandDecimal(at: a) }
        case ("r", true): if let a = selectedInstruction { model.setOperandFormat(.char, at: a) }
        case ("o", true): if let a = selectedInstruction { model.setOperandFormat(.offset, at: a) }
        case ("-", true), ("_", _): if let a = selectedInstruction { model.setOperandFormat(.negate, at: a) }
        default:
            if event.characters == "~", let a = selectedInstruction { model.setOperandFormat(.invert, at: a); return }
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
        while rows[i].kind == .blank || rows[i].kind == .comment, i + (delta > 0 ? 1 : -1) >= 0, i + (delta > 0 ? 1 : -1) < rows.count { i += delta > 0 ? 1 : -1 }
        selectRow(i, recordHistory: false)
        scrollToRow(i)
    }
}
