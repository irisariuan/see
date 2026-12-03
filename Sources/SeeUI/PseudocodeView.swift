import SwiftUI
import AppKit
import SeeCore
import SeeAnalysis
import SeeDecompiler

/// Pseudocode editor. Built on NSTextView so it behaves like a normal editor (blinking caret,
/// arrow/option-arrow movement, shift-selection, find bar, copy), but the generated code is
/// read-only. Annotations include:
///
/// * **Rename in place**: typing, deleting, Return or double-click inside a variable,
///   parameter, global, function or label edits just that name; Return or moving the caret
///   away commits it, Esc cancels. Locals are renamed per function, the rest program-wide.
/// * **Integer representation**: right-click a literal to choose its display base or width.
/// * **Comments**: `;` adds or edits an end-of-line `//` comment on the caret line; `/` opens a
///   `//` line above it. Both attach to that line's instruction. Typing inside an existing
///   end-of-line comment edits it. Return saves; an empty comment removes it.
///
/// ⌘-click or ⌘↓ goes to a definition. Edits use the program's undo stack (shared with agents).
///
/// Occurrences: the name under the caret (or any selected text) is highlighted everywhere in
/// the function, marked in the right-hand overview strip and counted in a badge; ⌥⌘↓ / ⌥⌘↑
/// jump to the next / previous one.
struct PseudocodeView: View {
    @Bindable var model: DocumentModel
    var onActivate: () -> Void = {}
    @State private var occurrences = OccurrenceState()
    @State private var hovering = false

    var body: some View {
        // A ZStack, not a Group: modifiers on a Group apply to each branch, so `onAppear` /
        // `onDisappear` fired whenever the branch changed. Starting a decompile swapped the
        // branch, the "disappear" cancelled it and the "appear" restarted it, in a loop.
        ZStack {
            if model.decompiled != nil {
                PseudocodeTextView(model: model, onActivate: onActivate, occurrences: occurrences)
                    .overlay(alignment: .top) {
                        if let a = model.decompileActivity { DecompileProgressStrip(activity: a) }
                    }
                    .animation(.easeOut(duration: 0.2), value: model.decompileActivity == nil)
                    .overlay(alignment: .bottomTrailing) {
                        OccurrenceBadge(state: occurrences)
                            .padding(.trailing, 18).padding(.bottom, 10)
                    }
            } else if model.decompiling, let a = model.decompileActivity {
                TimelineView(.periodic(from: .now, by: 0.05)) { ctx in
                    VStack(spacing: 8) {
                        Text("Decompiling \(a.name)").font(.headline)
                        ProgressView(value: min(1, a.fraction(at: ctx.date))).progressViewStyle(.linear).frame(width: 320)
                        Text(DecompileWorkLine.text(a, now: ctx.date)).font(.caption).foregroundStyle(.secondary)
                    }
                }
            } else if model.decompiling {
                ProgressView("Decompiling…")
            } else if let e = model.decompileError {
                ContentUnavailableView("No Pseudocode", systemImage: "curlybraces", description: Text(e))
            } else {
                ContentUnavailableView("No Function", systemImage: "curlybraces", description: Text("Select an address inside a function."))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .overlay(alignment: .topTrailing) {
            // Shown while the pointer is over the pane, so it never covers code otherwise.
            DecompilerBackendMenu(model: model).padding(.top, 4).padding(.trailing, 18)
                .opacity(hovering ? 1 : 0)
                .allowsHitTesting(hovering)
                .animation(.easeOut(duration: 0.15), value: hovering)
        }
        .onHover { hovering = $0 }
        .onAppear { model.pseudocodeAppeared() }
        .onDisappear { model.pseudocodeDisappeared() }
    }
}

/// Tiny backend picker in the pane's top-right corner (Auto / Ghidra / native). In Auto it
/// shows which backend produced the function on screen.
private struct DecompilerBackendMenu: View {
    @Bindable var model: DocumentModel

    private var producedBy: String? {
        guard model.decompilerBackend == "auto", let d = model.decompiled else { return nil }
        return DocumentModel.backendTitle(d.backend)
    }
    private var label: String {
        let base = DocumentModel.backendTitle(model.decompilerBackend)
        let title = producedBy.map { "\(base) · \($0)" } ?? base
        return model.deobfuscation.isEmpty ? title : title + " · Deobf"
    }
    private var help: String {
        if model.decompilerBackend == "auto", let d = model.decompiled, d.backend != "native",
           let why = d.warnings.first(where: { $0.hasPrefix("Decompiled with Ghidra") }) { return why }
        return "Decompiler backend"
    }

    var body: some View {
        let backends = model.availableDecompilerBackends
        if backends.count > 1 {
            Menu {
                Picker("Decompiler", selection: $model.decompilerBackend) {
                    ForEach(backends, id: \.self) { Text(DocumentModel.backendTitle($0)).tag($0) }
                }
                .pickerStyle(.inline)
                Divider()
                Toggle("Show Address Constants as Strings & Names", isOn: $model.resolvesConstants)
                    .help("Prints a constant that holds the address of a string, function or named symbol as that string literal or name, instead of a hex address.")
                Divider()
                Section("Deobfuscation (native)") {
                    ForEach(DeobfuscationMenuItem.all, id: \.title) { item in
                        Toggle(item.title, isOn: Binding(
                            get: { model.deobfuscation.contains(item.option) },
                            set: { on in
                                if on { model.deobfuscation.insert(item.option) } else { model.deobfuscation.remove(item.option) }
                            }))
                        .help(item.help)
                    }
                }
                if let r = model.decompiled?.deobfuscation {
                    Text(r.summary)
                }
            } label: {
                Text(label).font(.caption2)
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .opacity(0.7)
            .help(help)
        }
    }
}

/// Deobfuscation toggles in the decompiler menu.
private struct DeobfuscationMenuItem {
    var title: String
    var option: DeobfuscationOptions
    var help: String
    static let all: [DeobfuscationMenuItem] = [
        .init(title: "Simplify MBA Expressions", option: .mba,
              help: "Rewrites Mixed Boolean-Arithmetic expressions such as (x ^ y) + 2 * (x & y) into their simplest equivalent (x + y)."),
        .init(title: "Remove Opaque Predicates", option: .opaquePredicates,
              help: "Folds branches whose condition is always true or always false (for example x * (x + 1) is always even) and removes the dead arm."),
        .init(title: "Recover Flattened Control Flow", option: .flattening,
              help: "Finds a dispatcher loop over a state variable, recovers each case block's next state and rebuilds the original control flow."),
    ]
}

/// Occurrences of the selected name/text, published by the editor for the badge.
@Observable
final class OccurrenceState {
    var label = ""
    var index = 0
    var total = 0
    @ObservationIgnored var step: (Int) -> Void = { _ in }
    /// Every occurrence as "line: code", for the badge's menu (built when the menu opens).
    @ObservationIgnored var list: () -> [String] = { [] }
    @ObservationIgnored var jump: (Int) -> Void = { _ in }
}

private struct OccurrenceBadge: View {
    var state: OccurrenceState
    static let menuLimit = 300

    var body: some View {
        if state.total > 1 {
            HStack(spacing: 6) {
                // The name and count open a menu of every occurrence.
                Menu {
                    let items = state.list()
                    ForEach(Array(items.prefix(Self.menuLimit).enumerated()), id: \.offset) { i, text in
                        Button(text) { state.jump(i) }
                    }
                    if items.count > Self.menuLimit {
                        Text("\(items.count - Self.menuLimit) more (use the arrows)")
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "scope").foregroundStyle(.secondary)
                        Text(state.label).font(.caption.monospaced().weight(.medium)).lineLimit(1).truncationMode(.middle)
                            .frame(maxWidth: 180)
                        Text("\(state.index + 1) of \(state.total)").font(.caption).monospacedDigit().foregroundStyle(.secondary)
                    }
                }
                .menuStyle(.button)
                .menuIndicator(.hidden)
                .fixedSize()
                .help("Show all occurrences")
                Button { state.step(-1) } label: { Image(systemName: "chevron.up") }
                    .help("Previous occurrence (⌥⌘↑)")
                Button { state.step(1) } label: { Image(systemName: "chevron.down") }
                    .help("Next occurrence (⌥⌘↓)")
            }
            .buttonStyle(.borderless)
            .controlSize(.small)
            .padding(.horizontal, 10).padding(.vertical, 5)
            .background {
                Capsule().fill(.thickMaterial)
                    .overlay(Capsule().fill(Color(nsColor: .windowBackgroundColor).opacity(0.55)))
                    .overlay(Capsule().strokeBorder(Color(nsColor: .separatorColor), lineWidth: 0.5))
                    .shadow(color: .black.opacity(0.18), radius: 5, y: 2)
            }
            .transition(.scale(scale: 0.9).combined(with: .opacity))
            .animation(.snappy(duration: 0.2), value: state.total > 1)
        }
    }
}

/// The editor's root view: the scroll view plus the occurrence strip layered over its right
/// edge as a sibling.
///
/// The strip must not be a subview of the NSScrollView. NSScrollView owns its subviews (clip
/// view, scrollers, rulers, the macOS 26 scroll-edge pockets) and recomputes their layout and
/// safe-area insets in `tile()`; inside an NSHostingView under a full-size-content toolbar and
/// inspector, a foreign subview made every tile invalidate the window's constraints again,
/// and AppKit aborted with "more Update Constraints in Window passes than there are views".
final class PseudocodeEditorView: NSView {
    let scrollView = NSScrollView()
    let strip = OccurrenceStrip()
    let gutter = PseudocodeGutter()

    var showLineNumbers = false {
        didSet {
            guard showLineNumbers != oldValue else { return }
            gutter.showLineNumbers = showLineNumbers
            needsLayout = true
        }
    }

    override init(frame: NSRect) {
        super.init(frame: frame)
        addSubview(scrollView)
        // AppKit can give an unclipped sibling a dirty rectangle wider than its bounds.
        // Keep the gutter's background and markers out of the text viewport.
        gutter.clipsToBounds = true
        addSubview(gutter)
        scrollView.contentView.postsBoundsChangedNotifications = true
        NotificationCenter.default.addObserver(self, selector: #selector(scrollChanged), name: NSView.boundsDidChangeNotification,
                                               object: scrollView.contentView)
        // 6 pt wide, 1 pt from the right edge, full height.
        strip.frame = NSRect(x: bounds.width - 7, y: 0, width: 6, height: bounds.height)
        strip.autoresizingMask = [.minXMargin, .height]
        addSubview(strip)
    }

    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        let width = PseudocodeGutter.width(lineCount: gutter.controller?.shown?.lines.count ?? 0, lineNumbers: showLineNumbers)
        gutter.frame = NSRect(x: bounds.minX, y: bounds.minY, width: width, height: bounds.height)
        scrollView.frame = NSRect(x: bounds.minX + width, y: bounds.minY, width: max(0, bounds.width - width), height: bounds.height)
        gutter.needsDisplay = true
    }

    @objc private func scrollChanged() { gutter.needsDisplay = true }
}

/// The breakpoint marker shared by the code gutters: a red tag pointing right (a rectangle with
/// an arrow tip), filling its rect edge to edge.
enum BreakpointMarker {
    static func path(in r: NSRect) -> NSBezierPath {
        let tip = min(r.height / 2, r.width / 3, 7)
        let p = NSBezierPath()
        p.move(to: NSPoint(x: r.minX, y: r.minY))
        p.line(to: NSPoint(x: r.maxX - tip, y: r.minY))
        p.line(to: NSPoint(x: r.maxX, y: r.midY))
        p.line(to: NSPoint(x: r.maxX - tip, y: r.maxY))
        p.line(to: NSPoint(x: r.minX, y: r.maxY))
        p.close()
        return p
    }

    static func fill(_ r: NSRect) {
        NSColor.systemRed.setFill()
        path(in: r).fill()
    }

    /// The tag in `cell` part-way through swiping in from the left edge (`progress` 0 → 1).
    static func rect(in cell: NSRect, progress: CGFloat) -> NSRect {
        cell.offsetBy(dx: -(1 - progress) * cell.width, dy: 0)
    }

    /// The tag swiped `progress` of the way into `cell`, then the line number on top: secondary
    /// where the tag hasn't reached yet, white over the tag.
    static func draw(cell: NSRect, progress: CGFloat, number: NSString?, at point: NSPoint, attributes: [NSAttributedString.Key: Any]) {
        let tag = progress > 0 ? rect(in: cell, progress: progress) : nil
        NSGraphicsContext.saveGraphicsState()
        cell.clip()
        if let tag { fill(tag) }
        if let number {
            if progress < 1 { number.draw(at: point, withAttributes: attributes) }
            if let tag {
                path(in: tag).addClip()
                var white = attributes
                white[.foregroundColor] = NSColor.white
                number.draw(at: point, withAttributes: white)
            }
        }
        NSGraphicsContext.restoreGraphicsState()
    }
}

/// A reference jumped to within the shown function (`DocumentModel.referenceFlash`); `id`
/// changes per jump so jumping to the same reference twice flashes twice.
struct ReferenceFlash: Equatable {
    var address: Address
    var id: Int

    /// A highlight over `rect` in `view` that holds briefly, then fades out and removes itself.
    @MainActor static func show(in view: NSView, rect: NSRect) {
        let v = NSView(frame: rect.insetBy(dx: 2, dy: 0))
        v.wantsLayer = true
        v.layer?.backgroundColor = NSColor.systemYellow.withAlphaComponent(0.45).cgColor
        v.layer?.cornerRadius = 3
        view.addSubview(v)
        let fade = CABasicAnimation(keyPath: "opacity")
        fade.fromValue = 1
        fade.toValue = 0
        fade.beginTime = CACurrentMediaTime() + 0.5
        fade.duration = 0.9
        fade.timingFunction = CAMediaTimingFunction(name: .easeIn)
        fade.fillMode = .forwards
        fade.isRemovedOnCompletion = false
        v.layer?.add(fade, forKey: "fade")
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.45) { v.removeFromSuperview() }
    }
}

/// Swipes breakpoint tags in when set and out when cleared. Each gutter owns one and passes it
/// the current breakpoints as it draws; the first set seen is taken as is (nothing animates
/// when a view opens), later changes animate and redraw through `onFrame`.
@MainActor final class BreakpointAnimator {
    static let duration: CFTimeInterval = 0.2
    var onFrame: () -> Void = {}
    private var known: Set<Address>?
    private var transitions: [Address: (start: CFTimeInterval, appearing: Bool)] = [:]
    private var timer: Timer?

    /// Records `breakpoints` as current, starting a swipe for each one added or removed.
    func sync(_ breakpoints: Set<Address>) {
        guard let old = known else { known = breakpoints; return }
        guard old != breakpoints else { return }
        known = breakpoints
        guard !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion else { transitions.removeAll(); return }
        let now = CACurrentMediaTime()
        for a in breakpoints.subtracting(old) { transitions[a] = (start(a, now, appearing: true), true) }
        for a in old.subtracting(breakpoints) { transitions[a] = (start(a, now, appearing: false), false) }
        if timer == nil {
            let t = Timer(timeInterval: 1.0 / 120, repeats: true) { [weak self] t in
                guard let self else { t.invalidate(); return }
                MainActor.assumeIsolated { self.tick() }
            }
            RunLoop.main.add(t, forMode: .common)
            timer = t
        }
    }

    /// A swipe reversing one still running starts from where that one has got to.
    private func start(_ a: Address, _ now: CFTimeInterval, appearing: Bool) -> CFTimeInterval {
        guard let t = transitions[a], t.appearing != appearing else { return now }
        let done = min(1, (now - t.start) / Self.duration)
        return now - (1 - done) * Self.duration
    }

    /// How far `address`'s tag is in: 1 set, 0 clear, in between while swiping.
    func progress(_ address: Address, isSet: Bool) -> CGFloat {
        guard let t = transitions[address] else { return isSet ? 1 : 0 }
        let x = CGFloat(min(1, max(0, (CACurrentMediaTime() - t.start) / Self.duration)))
        let eased = 1 - pow(1 - x, 3)  // ease out: quick start, gentle landing
        return t.appearing ? eased : 1 - eased
    }

    var isAnimating: Bool { !transitions.isEmpty }

    private func tick() {
        let now = CACurrentMediaTime()
        transitions = transitions.filter { now - $0.value.start < Self.duration }
        onFrame()
        if transitions.isEmpty { timer?.invalidate(); timer = nil }
    }
}

/// A sibling of the scroll view so it stays fixed horizontally and doesn't enter AppKit's
/// scroll-view layout or the editable text.
final class PseudocodeGutter: NSView {
    weak var controller: PseudocodeController?
    var showLineNumbers = false
    var padLineNumbers = false {
        didSet { if padLineNumbers != oldValue { needsDisplay = true } }
    }

    /// `n` as shown in a code gutter: with `pad`, zero-filled to the width of `total` (at least 2).
    static func lineNumber(_ n: Int, of total: Int, pad: Bool) -> String {
        let s = String(n)
        guard pad else { return s }
        let width = max(2, String(max(total, 1)).count)
        return s.count >= width ? s : String(repeating: "0", count: width - s.count) + s
    }

    /// With line numbers, a breakpoint is a red capsule behind its line number (Xcode style), so
    /// the gutter is only as wide as the largest number plus padding. Without, it is a dot.
    static let numberPadding: CGFloat = 7

    static func width(lineCount: Int, lineNumbers: Bool) -> CGFloat {
        guard lineNumbers else { return 20 }
        let digits = String(max(lineCount, 1)).count
        let digit = ("0" as NSString).size(withAttributes: [.font: Theme.nsCodeFont]).width
        return ceil(CGFloat(max(digits, 2)) * digit) + 2 * numberPadding
    }

    override var isFlipped: Bool { true }

    override func draw(_ dirtyRect: NSRect) {
        NSColor.textBackgroundColor.setFill()
        dirtyRect.fill()
        NSColor.separatorColor.setFill()
        NSRect(x: bounds.maxX - 1, y: dirtyRect.minY, width: 1, height: dirtyRect.height).fill()
        guard let controller else { return }
        let attrs: [NSAttributedString.Key: Any] = [.font: Theme.nsCodeFont, .foregroundColor: NSColor.secondaryLabelColor]
        let total = controller.shown?.lines.count ?? 0
        let breakpoints = controller.model.codeBreakpoints
        animator.sync(breakpoints)
        for (line, rect) in rows() where rect.intersects(dirtyRect) {
            let progress = controller.breakpointAddress(on: line).map { animator.progress($0, isSet: breakpoints.contains($0)) } ?? 0
            let number = showLineNumbers ? Self.lineNumber(line + 1, of: total, pad: padLineNumbers) as NSString : nil
            let size = number?.size(withAttributes: attrs) ?? .zero
            // The whole gutter cell, up to the separator, full line height.
            BreakpointMarker.draw(cell: NSRect(x: 0, y: rect.minY, width: bounds.width - 1, height: rect.height), progress: progress,
                                  number: number, at: NSPoint(x: bounds.maxX - size.width - Self.numberPadding, y: rect.midY - size.height / 2),
                                  attributes: attrs)
        }
    }

    private lazy var animator: BreakpointAnimator = {
        let a = BreakpointAnimator()
        a.onFrame = { [weak self] in self?.needsDisplay = true }
        return a
    }()

    override func mouseDown(with event: NSEvent) {
        let point = convert(event.locationInWindow, from: nil)
        guard event.clickCount == 1, let controller,
              let row = rows().first(where: { $0.rect.minY <= point.y && point.y < $0.rect.maxY }),
              let address = controller.breakpointAddress(on: row.line) else { return }
        controller.onActivate()
        controller.model.toggleCodeBreakpoint(at: address)
        needsDisplay = true
    }

    private func rows() -> [(line: Int, rect: NSRect)] {
        guard let controller, let text = controller.textView, let manager = text.layoutManager,
              let container = text.textContainer else { return [] }
        let visible = convert(bounds, to: text)
        let origin = text.textContainerOrigin
        let area = NSRect(x: 0, y: visible.minY - origin.y, width: max(1, text.bounds.width), height: visible.height)
        let glyphs = manager.glyphRange(forBoundingRect: area, in: container)
        guard glyphs.length > 0 else { return [] }
        let first = manager.characterIndexForGlyph(at: glyphs.location)
        var line = controller.line(at: first) ?? 0
        if controller.session != nil {
            let string = text.string as NSString
            line = string.substring(to: first).utf16.reduce(0) { $1 == 10 ? $0 + 1 : $0 }
        }
        var result: [(Int, NSRect)] = []
        manager.enumerateLineFragments(forGlyphRange: glyphs) { [self] fragment, _, _, _, _ in
            let frame = convert(fragment.offsetBy(dx: origin.x, dy: origin.y), from: text)
            result.append((line, NSRect(x: bounds.minX, y: frame.minY, width: bounds.width, height: frame.height)))
            line += 1
        }
        return result
    }
}

/// Fixed strip on the editor's right edge showing where occurrences are in the function.
final class OccurrenceStrip: NSView {
    var marks: [CGFloat] = [] { didSet { needsDisplay = true } }
    var current: CGFloat? { didSet { needsDisplay = true } }
    override var isFlipped: Bool { true }
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
    override func draw(_ dirtyRect: NSRect) {
        guard !marks.isEmpty else { return }
        let h = bounds.height
        NSColor.controlAccentColor.withAlphaComponent(0.55).setFill()
        for m in marks { NSRect(x: 1, y: min(h - 3, m * h), width: bounds.width - 2, height: 3).fill() }
        if let c = current {
            NSColor.controlAccentColor.setFill()
            NSBezierPath(roundedRect: NSRect(x: 0, y: min(h - 4, c * h), width: bounds.width, height: 4), xRadius: 1, yRadius: 1).fill()
        }
    }
}

struct PseudocodeTextView: NSViewRepresentable {
    var model: DocumentModel
    var onActivate: () -> Void
    var occurrences: OccurrenceState
    @AppStorage("showCodeLineNumbers") private var showLineNumbers = false
    @AppStorage("padCodeLineNumbers") private var padLineNumbers = false

    func makeCoordinator() -> PseudocodeController { PseudocodeController(model: model) }

    func makeNSView(context: Context) -> PseudocodeEditorView {
        let c = context.coordinator
        let editor = PseudocodeEditorView()
        let scroll = editor.scrollView
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = true
        scroll.backgroundColor = .textBackgroundColor
        let tv = PseudoTextView(usingTextLayoutManager: false)
        tv.controller = c
        tv.isEditable = true
        tv.isSelectable = true
        tv.isRichText = false
        tv.allowsUndo = false
        tv.usesFindBar = true
        tv.isIncrementalSearchingEnabled = true
        tv.isAutomaticQuoteSubstitutionEnabled = false
        tv.isAutomaticDashSubstitutionEnabled = false
        tv.isAutomaticTextReplacementEnabled = false
        tv.isAutomaticSpellingCorrectionEnabled = false
        tv.isContinuousSpellCheckingEnabled = false
        tv.smartInsertDeleteEnabled = false
        tv.drawsBackground = true
        tv.backgroundColor = .textBackgroundColor
        tv.insertionPointColor = .controlAccentColor
        // Selected text keeps a readable colour instead of its (often blue) token colour.
        tv.selectedTextAttributes = [.backgroundColor: NSColor.selectedTextBackgroundColor,
                                     .foregroundColor: NSColor.selectedTextColor]
        tv.textContainerInset = NSSize(width: 8, height: 8)
        tv.minSize = .zero
        tv.isHorizontallyResizable = true
        tv.isVerticallyResizable = true
        tv.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        tv.autoresizingMask = [.width, .height]
        tv.textContainer?.widthTracksTextView = false
        tv.textContainer?.containerSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        tv.delegate = c
        scroll.documentView = tv
        c.strip = editor.strip
        c.gutter = editor.gutter
        editor.gutter.controller = c
        editor.showLineNumbers = showLineNumbers
        editor.gutter.padLineNumbers = padLineNumbers
        c.bindOccurrences(occurrences)
        c.textView = tv
        c.onActivate = onActivate
        c.reload()
        return editor
    }

    func updateNSView(_ editor: PseudocodeEditorView, context: Context) {
        let c = context.coordinator
        c.onActivate = onActivate
        if c.occurrenceState !== occurrences { c.bindOccurrences(occurrences) }
        _ = model.annotationRevision
        _ = model.codeBreakpoints
        editor.showLineNumbers = showLineNumbers
        editor.gutter.padLineNumbers = padLineNumbers
        editor.gutter.needsDisplay = true
        c.applyAppearance(CodeAppearance.shared.revision)
        c.update(decompiled: model.decompiled, linked: model.linkedAddresses, selection: model.selection)
        if let f = model.referenceFlash, f != c.flashShown {
            c.flashShown = f
            c.flash(f.address)
        }
        if c.sliceShown != model.sliceHighlight { c.sliceShown = model.sliceHighlight; c.textView?.needsDisplay = true }
    }
}

/// Maps between the flat text and the decompiler's lines/tokens, and runs edit sessions.
@MainActor
final class PseudocodeController: NSObject, NSTextViewDelegate {
    struct Span {
        var range: NSRange
        var line: Int
        var token: CodeToken
        /// Index of the token in its line (`CodeLine.tokens`).
        var index: Int = 0
    }

    enum Session {
        case rename(span: Span, region: NSRange)
        case comment(anchor: Address, region: NSRange, original: String, inline: Bool)
        var region: NSRange {
            switch self { case .rename(_, let r), .comment(_, let r, _, _): r }
        }
    }

    let model: DocumentModel
    weak var textView: PseudoTextView?
    var onActivate: () -> Void = {}

    private(set) var shown: DecompiledFunction?
    private(set) var lineRanges: [NSRange] = []
    private(set) var spans: [Span] = []
    /// Every meaningful token (names, constants, types, fields, strings) for occurrence search.
    private(set) var allSpans: [Span] = []
    private(set) var occurrences: [NSRange] = []
    private(set) var occurrenceIndex = 0
    /// Lines (ascending) that carry each instruction address, built once per reload so following
    /// the listing and drawing linked lines are lookups, not scans of every token.
    private var linesByAddress: [Address: [Int]] = [:]
    /// Ranges of every occurrence group (kind group + text), built once per reload.
    private var occurrenceGroups: [String: [NSRange]] = [:]
    /// Breakpoint candidates per line (executable instruction addresses, lowest first), memoised.
    private var breakpointCandidates: [Int: [Address]] = [:]
    weak var strip: OccurrenceStrip?
    weak var gutter: PseudocodeGutter?
    var occurrenceState: OccurrenceState?
    private(set) var session: Session?
    private var linked: Set<Address> = []
    /// Slice highlight last drawn (redraw when the model's changes).
    var sliceShown: SliceHighlight?
    private var lastSelection: Address?
    private var settingSelection = false

    init(model: DocumentModel) { self.model = model }

    private var appearanceRevision = CodeAppearance.shared.revision

    /// Font or colour theme changed: rebuild the attributed text and resize the gutter.
    func applyAppearance(_ revision: Int) {
        guard revision != appearanceRevision, session == nil else { return }
        appearanceRevision = revision
        reload()
        gutter?.superview?.needsLayout = true
        gutter?.needsDisplay = true
    }

    // MARK: Content

    var flashShown: ReferenceFlash?

    /// Briefly highlights the first line showing `address`, once the view has scrolled to it.
    func flash(_ address: Address) {
        DispatchQueue.main.async { [weak self] in
            guard let self, let tv = self.textView, let manager = tv.layoutManager, let container = tv.textContainer,
                  let i = self.linesByAddress[address]?.first, i < self.lineRanges.count else { return }
            let glyphs = manager.glyphRange(forCharacterRange: self.lineRanges[i], actualCharacterRange: nil)
            var r = manager.boundingRect(forGlyphRange: glyphs, in: container)
            r.origin.y += tv.textContainerOrigin.y
            r.origin.x = 0
            r.size.width = tv.bounds.width
            ReferenceFlash.show(in: tv, rect: r)
        }
    }

    func update(decompiled: DecompiledFunction?, linked: Set<Address>, selection: Address?) {
        if decompiled != shown, session == nil { reload() }
        if linked != self.linked {
            self.linked = linked
            textView?.needsDisplay = true
        }
        if selection != lastSelection {
            lastSelection = selection
            if let selection { follow(selection) }
        }
    }

    /// Rebuild the text, keeping the caret at the same line and column.
    func reload() {
        guard let tv = textView, let storage = tv.textStorage else { return }
        let d = model.decompiled
        let keep = caretLineColumn()
        let sameFunction = d?.address == shown?.address
        let digitsChanged = String(d?.lines.count ?? 0).count != String(shown?.lines.count ?? 0).count
        shown = d
        if digitsChanged { gutter?.superview?.needsLayout = true }  // the gutter fits the largest line number
        session = nil
        let text = NSMutableAttributedString()
        lineRanges = []
        spans = []
        allSpans = []
        linesByAddress = [:]
        occurrenceGroups = [:]
        breakpointCandidates = [:]
        let base: [NSAttributedString.Key: Any] = [.font: Theme.nsCodeFont, .foregroundColor: NSColor.labelColor]
        let names = model.m6.displayNames
        var archived: [String: Bool] = [:]
        for (li, line) in (d?.lines ?? []).enumerated() {
            let start = text.length
            text.append(NSAttributedString(string: String(repeating: " ", count: line.indent), attributes: base))
            for (ti, token) in line.tokens.enumerated() {
                var t = token
                // Readable Swift class names inside ObjC method and class-reference names.
                if t.kind == .function || t.kind == .global, t.originalText == nil { t.text = names.pretty(t.text) }
                var attrs = base
                if t.kind == .type, archived[t.text] ?? {
                    let known = model.archivedType(named: t.text) != nil
                    archived[t.text] = known
                    return known
                }() {
                    attrs[.toolTip] = "⌘-click to open \(t.text) in the Type Editor"
                }
                attrs[.foregroundColor] = Self.color(t.kind)
                if t.kind == .function { attrs[.font] = Theme.nsCodeFontBold }
                if t.originalText != nil {
                    attrs[.underlineStyle] = NSUnderlineStyle.single.rawValue | NSUnderlineStyle.patternDot.rawValue
                    attrs[.toolTip] = "Renamed from \(t.baseName)"
                }
                let r = NSRange(location: text.length, length: (t.text as NSString).length)
                text.append(NSAttributedString(string: t.text, attributes: attrs))
                if t.isRenamable || t.target != nil { spans.append(Span(range: r, line: li, token: t, index: ti)) }
                if ![.text, .keyword, .comment].contains(t.kind), !t.text.trimmingCharacters(in: .whitespaces).isEmpty {
                    allSpans.append(Span(range: r, line: li, token: t, index: ti))
                }
            }
            lineRanges.append(NSRange(location: start, length: text.length - start))
            text.append(NSAttributedString(string: "\n", attributes: base))
            for a in Set(line.tokens.lazy.compactMap(\.address)) { linesByAddress[a, default: []].append(li) }
        }
        for sp in allSpans { occurrenceGroups[Self.occurrenceKey(sp.token), default: []].append(sp.range) }
        storage.setAttributedString(text)
        tv.typingAttributes = base
        settingSelection = true
        if sameFunction, let keep {
            tv.setSelectedRange(NSRange(location: offset(line: keep.line, column: keep.column), length: 0))
        } else {
            tv.setSelectedRange(NSRange(location: 0, length: 0))
            tv.scroll(.zero)
        }
        settingSelection = false
        tv.needsDisplay = true
        gutter?.needsDisplay = true
        updateOccurrences()
        if d != nil, ProcessInfo.processInfo.environment["SEE_EDITOR_SELFTEST"] != nil, !Self.selfTestStarted {
            Self.selfTestStarted = true
            Task { @MainActor in await self.selfTest() }
        }
    }

    private static var selfTestStarted = false

    /// Debug: drive the editor through the text view's own key handlers and report.
    private func selfTest() async {
        func log(_ s: String) { FileHandle.standardError.write(Data("SELFTEST \(s)\n".utf8)) }
        log("binary \(model.program.url.path)")
        let dec = model.session.decompiler
        let candidates = await Background.run("selfTestCandidates") { [program = model.program] in
            Array(program.functions().filter { $0.kind == .normal }.prefix(200))
        }
        // Decompile off the main actor, once per candidate.
        var target: FunctionInfo?
        for f in candidates {
            guard let d = try? await EngineAsync.decompile(dec, f.address) else { continue }
            if d.lines.flatMap(\.tokens).filter({ $0.kind == .variable }).count >= 2, d.lines.count > 8 { target = f; break }
        }
        if let t = target { model.go(to: t.address) }
        try? await Task.sleep(for: .seconds(3))
        guard let tv = textView, let d = shown else { return log("FAIL no view") }
        log("lines=\(d.lines.count) toks=\(Dictionary(d.lines.flatMap(\.tokens).map { ($0.kind.rawValue, 1) }, uniquingKeysWith: +)) line5=\(d.lines[safe: 5]?.tokens.map { "\($0.kind.rawValue):\($0.text)" } ?? [])")
        log("function \(d.name) spans=\(spans.count) kinds=\(Set(spans.map(\.token.kind.rawValue)).sorted())")
        tv.window?.makeFirstResponder(tv)
        let before = tv.string
        // 1. Typing outside a name is rejected.
        tv.setSelectedRange(NSRange(location: lineRanges[0].location, length: 0))
        tv.insertText("Z", replacementRange: tv.selectedRange())
        log(tv.string == before ? "PASS read-only text" : "FAIL text changed")
        // 1b. Occurrences of the variable under the caret, and stepping between them.
        if let v0 = spans.first(where: { $0.token.kind == .variable || $0.token.kind == .parameter }) {
            tv.setSelectedRange(NSRange(location: v0.range.location, length: 0))
            let n = occurrences.count, label = occurrenceState?.label ?? ""
            let first = tv.selectedRange().location
            stepOccurrence(1)
            let moved = tv.selectedRange().location != first || n == 1
            log(n >= 1 && label == v0.token.text && moved ? "PASS occurrences \(label) x\(n), stepping moves caret" : "FAIL occurrences n=\(n) label=\(label) moved=\(moved)")
            tv.setSelectedRange(NSRange(location: v0.range.location, length: v0.range.length))
            log(occurrences.count == n ? "PASS selected token shows same occurrences" : "FAIL selection occurrences \(occurrences.count) vs \(n)")
            // The badge's arrow buttons: clicking one takes focus away from the text view first.
            let busiest = allSpans.max { (occurrenceGroups[Self.occurrenceKey($0.token)]?.count ?? 0) < (occurrenceGroups[Self.occurrenceKey($1.token)]?.count ?? 0) } ?? v0
            tv.setSelectedRange(NSRange(location: busiest.range.location, length: 0))
            let shownTotal = occurrenceState?.total ?? 0
            let at = tv.selectedRange().location
            tv.window?.makeFirstResponder(nil)
            occurrenceState?.step(1)
            log(shownTotal == occurrences.count && tv.selectedRange().location != at || occurrences.count < 2
                ? "PASS badge steps \(busiest.token.text) x\(occurrences.count)" : "FAIL badge step total=\(shownTotal) n=\(occurrences.count)")
            // A real click on the badge's down arrow (through AppKit hit-testing) steps too.
            try? await Task.sleep(for: .seconds(1))
            if let editor = tv.enclosingScrollView?.superview, let win = tv.window {
                let r = editor.convert(editor.bounds, to: nil)
                let before = tv.selectedRange().location
                let p = NSPoint(x: r.maxX - 36, y: r.minY + 22)
                for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
                    if let e = NSEvent.mouseEvent(with: type, location: p, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                                                  windowNumber: win.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1) {
                        win.sendEvent(e)
                    }
                }
                try? await Task.sleep(for: .milliseconds(300))
                log(tv.selectedRange().location != before ? "PASS clicking the badge arrow steps" : "FAIL clicking the badge arrow did nothing")
                let list = occurrenceState?.list() ?? []
                occurrenceState?.jump(list.count - 1)
                log(list.count == occurrences.count && occurrenceIndex == list.count - 1
                    ? "PASS badge menu lists \(list.count) (\(list.first ?? "")) and jumps" : "FAIL badge menu list=\(list.count) index=\(occurrenceIndex)")
            }
        }
        // 2. Rename a local by typing at the end of it, then Return.
        guard let v = spans.first(where: { $0.token.kind == .variable || $0.token.kind == .parameter }) else { return log("FAIL no variable") }
        tv.setSelectedRange(NSRange(location: NSMaxRange(v.range), length: 0))
        tv.insertText("_x", replacementRange: tv.selectedRange())
        tv.insertNewline(nil)
        try? await Task.sleep(for: .seconds(2))
        let renamed = model.program.localNames(function: d.address)[v.token.text]
        log(renamed == v.token.text + "_x" ? "PASS rename \(v.token.text) -> \(renamed!)" : "FAIL rename got \(renamed ?? "nil")")
        log(tv.string.contains(v.token.text + "_x") ? "PASS editor shows rename" : "FAIL editor text lacks rename")
        // 3. Comment via ';'.
        let stmt = (shown?.lines.firstIndex { $0.tokens.contains { $0.kind == .function } && $0.indent > 0 }) ?? 3
        tv.setSelectedRange(NSRange(location: lineRanges[stmt].location, length: 0))
        tv.insertText("/", replacementRange: tv.selectedRange())
        tv.insertText("selftest note", replacementRange: tv.selectedRange())
        tv.insertNewline(nil)
        try? await Task.sleep(for: .seconds(2))
        let anchor = model.commentAnchor(line: stmt).flatMap { model.program.comment(at: $0) }
        log(model.program.comments().values.contains("selftest note") ? "PASS comment saved" : "FAIL comment \(anchor ?? "nil")")
        log(tv.string.contains("selftest note") ? "PASS editor shows comment" : "FAIL editor lacks comment")
        // 3b. Inline comment via ';' at end of a statement line.
        tv.setSelectedRange(NSRange(location: lineRanges[min(stmt + 2, lineRanges.count - 1)].location, length: 0))
        tv.insertText(";", replacementRange: tv.selectedRange())
        tv.insertText("eol note", replacementRange: tv.selectedRange())
        tv.insertNewline(nil)
        try? await Task.sleep(for: .seconds(2))
        log(model.program.inlineComments().values.contains("eol note") ? "PASS inline comment saved" : "FAIL inline comment")
        let eolLine = (tv.string as NSString).components(separatedBy: "\n").first { $0.contains("// eol note") } ?? ""
        log(eolLine.trimmingCharacters(in: .whitespaces).hasPrefix("//") ? "FAIL inline comment on its own line" : "PASS inline comment at end of: \(eolLine.trimmingCharacters(in: .whitespaces))")
        // 4. Esc cancels a rename.
        if let v2 = spans.first(where: { $0.token.kind == .variable || $0.token.kind == .parameter }) {
            tv.setSelectedRange(NSRange(location: NSMaxRange(v2.range), length: 0))
            tv.insertText("Q", replacementRange: tv.selectedRange())
            tv.cancelOperation(nil)
            log(!tv.string.contains(v2.token.text + "Q") ? "PASS esc cancels" : "FAIL esc kept edit")
        }
        model.undo(); model.undo(); model.undo()
        try? await Task.sleep(for: .seconds(1))
        log("DONE")
    }

    static func color(_ kind: CodeTokenKind) -> NSColor { Theme.nsColor(kind) }

    // MARK: Geometry

    func line(at offset: Int) -> Int? {
        var lo = 0, hi = lineRanges.count - 1
        var found: Int?
        while lo <= hi {
            let mid = (lo + hi) / 2
            if lineRanges[mid].location <= offset { found = mid; lo = mid + 1 } else { hi = mid - 1 }
        }
        return found
    }

    func offset(line: Int, column: Int) -> Int {
        guard !lineRanges.isEmpty else { return 0 }
        let r = lineRanges[min(line, lineRanges.count - 1)]
        return r.location + min(column, r.length)
    }

    private func caretLineColumn() -> (line: Int, column: Int)? {
        guard let tv = textView, let l = line(at: tv.selectedRange().location) else { return nil }
        return (l, tv.selectedRange().location - lineRanges[l].location)
    }

    /// Token under or immediately before the caret.
    func span(at offset: Int) -> Span? { Self.span(at: offset, in: spans) }

    func token(at offset: Int) -> CodeToken? { tokenSpan(at: offset)?.token }

    /// Any meaningful token (names, constants, types, strings) at `offset`.
    func tokenSpan(at offset: Int) -> Span? { Self.span(at: offset, in: allSpans) }

    /// The first span containing `offset`, else the first ending at it. Spans are in text order
    /// and don't overlap, so this is a binary search (O(log n)) rather than a scan per caret move.
    static func span(at offset: Int, in spans: [Span]) -> Span? {
        var lo = 0, hi = spans.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if NSMaxRange(spans[mid].range) < offset { lo = mid + 1 } else { hi = mid }
        }
        var ending: Span?
        var i = lo
        while i < spans.count, spans[i].range.location <= offset {
            if NSLocationInRange(offset, spans[i].range) { return spans[i] }
            if ending == nil, NSMaxRange(spans[i].range) == offset { ending = spans[i] }
            i += 1
        }
        return ending
    }

    func breakpointAddress(on line: Int) -> Address? {
        guard session == nil, let codeLine = shown?.lines[safe: line] else { return nil }
        let candidates: [Address]
        if let cached = breakpointCandidates[line] {
            candidates = cached
        } else {
            let image = model.program.image
            candidates = codeLine.tokens.lazy.filter { $0.kind != .comment }.compactMap(\.address).filter(image.isExecutable).sorted()
            breakpointCandidates[line] = candidates
        }
        // Same choice as `DocumentModel.breakpointAddress(in:)`: a set breakpoint, else the lowest.
        let breakpoints = model.codeBreakpoints
        return candidates.first(where: breakpoints.contains) ?? candidates.first
    }

    func renamableSpan(at range: NSRange) -> Span? {
        guard let s = span(at: range.location), s.token.isRenamable, NSMaxRange(range) <= NSMaxRange(s.range) else { return nil }
        return s
    }

    var caretLine: Int? { textView.flatMap { line(at: $0.selectedRange().location) } }

    // MARK: Listing sync

    private func follow(_ address: Address) {
        guard session == nil, let tv = textView, let d = shown else { return }
        guard let lines = linesByAddress[address], let i = lines.first, i < lineRanges.count, i < d.lines.count else { return }
        if let l = caretLine, lines.contains(l) { return }
        settingSelection = true
        tv.setSelectedRange(NSRange(location: lineRanges[i].location + d.lines[i].indent, length: 0))
        tv.scrollRangeToVisible(lineRanges[i])
        settingSelection = false
        tv.needsDisplay = true
    }

    func textViewDidChangeSelection(_ notification: Notification) {
        guard let tv = textView else { return }
        tv.needsDisplay = true
        updateOccurrences()
        if let s = session, !NSLocationInRange(tv.selectedRange().location, NSRange(location: s.region.location, length: s.region.length + 1)) {
            commit()
            return
        }
        publishVariable()
        guard !settingSelection, session == nil, let d = shown, let l = caretLine else { return }
        if let sp = span(at: tv.selectedRange().location), sp.token.address != nil {
            model.selectPseudocode(sp.token)
        } else if let t = d.lines[safe: l]?.tokens.first(where: { $0.address != nil }) {
            model.selectPseudocode(t)
        }
        lastSelection = model.selection
    }

    // MARK: Edit sessions

    func textView(_ textView: NSTextView, shouldChangeTextIn range: NSRange, replacementString: String?) -> Bool {
        guard let s = session, let replacement = replacementString,
              range.location >= s.region.location, NSMaxRange(range) <= NSMaxRange(s.region),
              !replacement.contains("\n") else {
            NSSound.beep()
            return false
        }
        let region = NSRange(location: s.region.location, length: s.region.length - range.length + (replacement as NSString).length)
        switch s {
        case .rename(let sp, _): session = .rename(span: sp, region: region)
        case .comment(let a, _, let o, let i): session = .comment(anchor: a, region: region, original: o, inline: i)
        }
        return true
    }

    func textDidChange(_ notification: Notification) { textView?.needsDisplay = true; gutter?.needsDisplay = true }

    func beginRename(selectAll: Bool) {
        guard session == nil, let tv = textView,
              let sp = renamableSpan(at: tv.selectedRange()) ?? span(at: tv.selectedRange().location).flatMap({ $0.token.isRenamable ? $0 : nil }) else {
            NSSound.beep()
            return
        }
        // Demangled names: only the entity name is editable (`Swift.Hashable._rawHashValue` in
        // "protocol witness for Swift.Hashable._rawHashValue(…) in conformance …").
        let region = Self.editableParts(of: sp.token).map {
            NSRange(location: sp.range.location + ($0.prefix as NSString).length, length: ($0.core as NSString).length)
        } ?? sp.range
        session = .rename(span: sp, region: region)
        let caret = tv.selectedRange()
        let caretInside = caret.location >= region.location && NSMaxRange(caret) <= NSMaxRange(region)
        if selectAll || !caretInside {
            settingSelection = true
            tv.setSelectedRange(selectAll ? region : NSRange(location: NSMaxRange(region), length: 0))
            settingSelection = false
        }
        tv.needsDisplay = true
    }

    /// The fixed context and editable core of a function, global or label token whose name is
    /// a demangled name with context; nil when the whole name is editable.
    static func editableParts(of token: CodeToken) -> Demangler.EditableName? {
        guard token.kind != .variable, token.kind != .parameter else { return nil }
        let parts = Demangler.editableParts(token.text)
        return parts.isPartial ? parts : nil
    }

    /// Open a `//` line above the caret line (or edit the comment line under the caret).
    func beginComment() {
        guard session == nil, let tv = textView, let storage = tv.textStorage, let l = caretLine, let d = shown,
              let anchor = model.commentAnchor(line: l) else { return }
        let isCommentLine = d.lines[l].tokens.contains { $0.kind == .comment } &&
            d.lines[l].tokens.allSatisfy { $0.kind == .comment || $0.text.trimmingCharacters(in: .whitespaces).isEmpty }
        let existing = model.program.comment(at: anchor) ?? ""
        let prefix = String(repeating: " ", count: d.lines[l].indent) + "// "
        let attrs: [NSAttributedString.Key: Any] = [.font: Theme.nsCodeFont, .foregroundColor: NSColor.secondaryLabelColor]
        let lineStart = lineRanges[l].location
        let replaced = isCommentLine ? lineRanges[l] : NSRange(location: lineStart, length: 0)
        let inserted = prefix + existing + (isCommentLine ? "" : "\n")
        storage.replaceCharacters(in: replaced, with: NSAttributedString(string: inserted, attributes: attrs))
        let region = NSRange(location: lineStart + (prefix as NSString).length, length: (existing as NSString).length)
        session = .comment(anchor: anchor, region: region, original: existing, inline: false)
        settingSelection = true
        tv.setSelectedRange(NSRange(location: NSMaxRange(region), length: 0))
        settingSelection = false
        tv.needsDisplay = true
    }

    /// The end-of-line comment on `line`, if any: its anchor and the range of its text.
    func inlineComment(onLine l: Int) -> (anchor: Address, text: NSRange)? {
        guard let d = shown, let line = d.lines[safe: l], l < lineRanges.count else { return nil }
        var off = lineRanges[l].location + line.indent
        for t in line.tokens {
            let len = (t.text as NSString).length
            if let a = t.inlineCommentAnchor {
                let prefix = 5 // "  // "
                return (a, NSRange(location: off + prefix, length: max(0, len - prefix)))
            }
            off += len
        }
        return nil
    }

    /// Edit the end-of-line comment of the caret line, creating it when there is none. With
    /// `keepCaret` the caret stays where it is if it is already inside the comment text.
    func beginInlineComment(keepCaret: Bool = false) {
        guard session == nil, let tv = textView, let storage = tv.textStorage, let l = caretLine else { return }
        let caret = tv.selectedRange()
        let region: NSRange
        let anchor: Address
        let original: String
        if let existing = inlineComment(onLine: l) {
            anchor = existing.anchor
            region = existing.text
            original = model.program.inlineComment(at: anchor) ?? ""
        } else {
            guard let a = model.inlineCommentAnchor(line: l) else { NSSound.beep(); return }
            anchor = a
            original = model.program.inlineComment(at: a) ?? ""
            let end = NSMaxRange(lineRanges[l])
            let attrs: [NSAttributedString.Key: Any] = [.font: Theme.nsCodeFont, .foregroundColor: NSColor.secondaryLabelColor]
            storage.replaceCharacters(in: NSRange(location: end, length: 0), with: NSAttributedString(string: "  // " + original, attributes: attrs))
            region = NSRange(location: end + 5, length: (original as NSString).length)
        }
        session = .comment(anchor: anchor, region: region, original: original, inline: true)
        settingSelection = true
        let inside = keepCaret && caret.location >= region.location && NSMaxRange(caret) <= NSMaxRange(region)
        tv.setSelectedRange(inside ? caret : NSRange(location: NSMaxRange(region), length: 0))
        settingSelection = false
        tv.needsDisplay = true
    }

    func commit() {
        guard let s = session, let tv = textView else { return }
        let text = (tv.string as NSString).substring(with: s.region)
        session = nil
        switch s {
        case .rename(let sp, _):
            if let parts = Self.editableParts(of: sp.token) {
                // Only the core was edited: keep the prefix and suffix around the new name.
                let core = text.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: " ", with: "_")
                if core.isEmpty || core == parts.core || sp.token.target == nil { reload() }
                else { model.rename(sp.token.target!, to: parts.replacingCore(with: core)) }
            } else if text != sp.token.text, !text.trimmingCharacters(in: .whitespaces).isEmpty || sp.token.originalText != nil {
                model.renameToken(sp.token, to: text)
            } else {
                reload()
            }
        case .comment(let anchor, _, let original, let inline):
            let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if t == original { reload() }
            else if inline { model.setInlineComment(anchor, t) }
            else { model.setComment(anchor, t) }
        }
        // Model edits re-decompile; until then the typed text stays on screen.
        tv.needsDisplay = true
    }

    func cancel() {
        guard session != nil else { return }
        session = nil
        reload()
    }

    /// Tell the inspector which local or parameter is under the caret.
    private func publishVariable() {
        guard let tv = textView, let d = shown else { return }
        var selected: VariableSelection?
        if session == nil, let sp = span(at: tv.selectedRange().location), sp.token.kind == .variable || sp.token.kind == .parameter {
            selected = VariableSelection(function: d.address, name: sp.token.baseName, displayName: sp.token.text,
                                         isParameter: sp.token.kind == .parameter)
        }
        if model.m6.selectedVariable != selected { model.m6.selectedVariable = selected }
    }

    /// ⌘-click on a type name opens it in the Type Editor.
    func openType(at offset: Int) -> Bool {
        guard let t = token(at: offset), t.kind == .type, let name = model.archivedType(named: t.text) else { return false }
        model.inspectType(named: name)
        return true
    }

    func goToDefinition(at offset: Int) {
        if openType(at: offset) { return }
        guard let sp = span(at: offset) else { NSSound.beep(); return }
        if let a = sp.token.target { model.go(to: a); return }
        guard sp.token.kind == .function else { return }
        // A name lookup can rebuild the program's name index: resolve off the main actor.
        let program = model.program, name = sp.token.baseName
        Task { [weak self] in
            if let a = await EngineAsync.resolve(program, name) { self?.model.go(to: a) }
        }
    }

    // MARK: Drawing support

    // MARK: Occurrences

    /// Recompute occurrences of the name under the caret, or of the selected text.
    func updateOccurrences() {
        defer { publishOccurrences() }
        occurrences = []
        occurrenceIndex = 0
        guard session == nil, let tv = textView else { return }
        let sel = tv.selectedRange()
        let ns = tv.string as NSString
        if sel.length > 0 {
            let text = ns.substring(with: sel)
            // A selection that is exactly one token behaves like the caret on that token.
            if let sp = Self.span(at: sel.location, in: allSpans), sp.range == sel { return occurrences(of: sp, current: sel) }
            guard sel.length <= 200, !text.contains("\n"), !text.trimmingCharacters(in: .whitespaces).isEmpty else { return }
            let word = text.unicodeScalars.allSatisfy { CharacterSet.alphanumerics.contains($0) || $0 == "_" }
            var found: [NSRange] = []
            var from = 0
            while from < ns.length {
                let r = ns.range(of: text, options: [.literal], range: NSRange(location: from, length: ns.length - from))
                if r.location == NSNotFound { break }
                if !word || (Self.isBoundary(ns, r.location - 1) && Self.isBoundary(ns, NSMaxRange(r))) { found.append(r) }
                from = NSMaxRange(r)
            }
            occurrences = found
            occurrenceIndex = found.firstIndex(of: sel) ?? 0
            return
        }
        guard let sp = Self.span(at: sel.location, in: allSpans) else { return }
        occurrences(of: sp, current: sp.range)
    }

    private func occurrences(of sp: Span, current: NSRange) {
        occurrences = occurrenceGroups[Self.occurrenceKey(sp.token)] ?? []
        occurrenceIndex = occurrences.firstIndex(of: sp.range) ?? 0
    }

    /// Occurrences match on text within a kind group (parameters count as variables).
    private static func occurrenceKey(_ t: CodeToken) -> String {
        let k = t.kind == .parameter ? CodeTokenKind.variable : t.kind
        return k.rawValue + "\u{0}" + t.text
    }

    private static func isBoundary(_ ns: NSString, _ i: Int) -> Bool {
        guard i >= 0, i < ns.length, let u = UnicodeScalar(ns.character(at: i)) else { return true }
        return !(CharacterSet.alphanumerics.contains(u) || u == "_")
    }

    private func publishOccurrences() {
        let ns = (textView?.string ?? "") as NSString
        let text: String? = occurrences.isEmpty ? nil : ns.substring(with: occurrences[occurrenceIndex])
        if model.occurrenceText != text { model.occurrenceText = text }
        if let st = occurrenceState {
            let label = occurrences.isEmpty ? "" : ns.substring(with: occurrences[occurrenceIndex])
            if st.total != occurrences.count { st.total = occurrences.count }
            if st.index != occurrenceIndex { st.index = occurrenceIndex }
            if st.label != label { st.label = label }
        }
        if let tv = textView, let lm = tv.layoutManager { recolorOccurrenceText(lm, length: ns.length) }
        guard let strip, let tv = textView, let lm = tv.layoutManager else { return }
        let height = max(tv.bounds.height, 1)
        let ys = occurrences.map { r -> CGFloat in
            let g = lm.glyphIndexForCharacter(at: r.location)
            return (lm.lineFragmentRect(forGlyphAt: g, effectiveRange: nil).minY + tv.textContainerOrigin.y) / height
        }
        strip.marks = occurrences.count > 1 ? ys : []
        strip.current = occurrences.count > 1 ? ys[safe: occurrenceIndex] : nil
    }

    /// Ranges whose text is drawn in the label colour while highlighted.
    private var recoloredOccurrences: [NSRange] = []

    /// Occurrence boxes use the accent colour, which matches some token colours (types are
    /// blue). Draw highlighted text in the label colour so it stays readable on the tinted box.
    private func recolorOccurrenceText(_ lm: NSLayoutManager, length: Int) {
        for r in recoloredOccurrences where NSMaxRange(r) <= length {
            lm.removeTemporaryAttribute(.foregroundColor, forCharacterRange: r)
        }
        recoloredOccurrences = occurrences.filter { NSMaxRange($0) <= length }
        for r in recoloredOccurrences {
            lm.addTemporaryAttribute(.foregroundColor, value: NSColor.labelColor, forCharacterRange: r)
        }
    }

    func bindOccurrences(_ state: OccurrenceState) {
        occurrenceState = state
        state.step = { [weak self] d in self?.stepOccurrence(d) }
        state.jump = { [weak self] i in
            guard let self, !self.occurrences.isEmpty else { return }
            self.stepOccurrence(i - self.occurrenceIndex)
        }
        state.list = { [weak self] in self?.occurrenceList() ?? [] }
    }

    /// "line: code" for each occurrence (1-based line numbers, the line trimmed).
    private func occurrenceList() -> [String] {
        guard let tv = textView else { return [] }
        let ns = tv.string as NSString
        var starts = [0]
        for i in 0..<ns.length where ns.character(at: i) == 10 { starts.append(i + 1) }
        return occurrences.map { r in
            var lo = 0, hi = starts.count  // last line start <= r.location
            while hi - lo > 1 { let mid = (lo + hi) / 2; if starts[mid] <= r.location { lo = mid } else { hi = mid } }
            let line = lo + 1
            var text = ns.substring(with: ns.lineRange(for: r)).trimmingCharacters(in: .whitespacesAndNewlines)
            if text.count > 80 { text = String(text.prefix(80)) + "…" }
            return "\(line): \(text)"
        }
    }

    /// Move to the next (+1) or previous (-1) occurrence, wrapping around.
    func stepOccurrence(_ delta: Int) {
        guard let tv = textView, !occurrences.isEmpty else { NSSound.beep(); return }
        let i = (occurrenceIndex + delta + occurrences.count) % occurrences.count
        let target = occurrences[i]
        let selecting = tv.selectedRange().length > 0
        let caretOffset = selecting ? 0 : min(max(0, tv.selectedRange().location - occurrences[occurrenceIndex].location), target.length)
        tv.setSelectedRange(selecting ? target : NSRange(location: target.location + caretOffset, length: 0))
        tv.scrollRangeToVisible(target)
        tv.showFindIndicator(for: target)
        tv.window?.makeFirstResponder(tv)
    }

    /// The frame for the occurrence at the caret plus tints for the others.
    func tokenRects(in tv: NSTextView, dirty: NSRect? = nil) -> (current: NSRect?, others: [NSRect]) {
        guard session == nil, !occurrences.isEmpty, let lm = tv.layoutManager, let tc = tv.textContainer else { return (nil, []) }
        let origin = tv.textContainerOrigin
        func rect(_ r: NSRange) -> NSRect {
            lm.boundingRect(forGlyphRange: lm.glyphRange(forCharacterRange: r, actualCharacterRange: nil), in: tc).offsetBy(dx: origin.x, dy: origin.y)
        }
        // Only the occurrences in the area being drawn (a common name can occur thousands of times).
        var shownChars = NSRange(location: 0, length: Int.max)
        if let dirty {
            let glyphs = lm.glyphRange(forBoundingRect: dirty.offsetBy(dx: -origin.x, dy: -origin.y), in: tc)
            shownChars = lm.characterRange(forGlyphRange: glyphs, actualGlyphRange: nil)
        }
        let cur = occurrences[occurrenceIndex]
        let others = occurrences.enumerated()
            .filter { $0.offset != occurrenceIndex && NSIntersectionRange($0.element, shownChars).length > 0 }
            .map { rect($0.element) }
        // With a text selection the selection itself marks the current one.
        return (tv.selectedRange().length > 0 ? nil : rect(cur), others)
    }

    func highlightRects(in tv: NSTextView) -> (caret: NSRect?, linked: [NSRect], session: NSRect?) {
        guard let lm = tv.layoutManager, let tc = tv.textContainer, let d = shown, lm.numberOfGlyphs > 0 else { return (nil, [], nil) }
        let origin = tv.textContainerOrigin
        let width = max(tv.bounds.width, tv.enclosingScrollView?.contentSize.width ?? 0)
        func lineRect(_ r: NSRange) -> NSRect {
            let g = lm.glyphIndexForCharacter(at: min(r.location, max(0, (tv.string as NSString).length - 1)))
            var b = lm.lineFragmentRect(forGlyphAt: min(g, lm.numberOfGlyphs - 1), effectiveRange: nil)
            b = b.offsetBy(dx: origin.x, dy: origin.y)
            b.origin.x = 0
            b.size.width = width
            return b
        }
        var caret: NSRect?
        if let l = caretLine, tv.window?.firstResponder === tv, lineRanges.indices.contains(l) { caret = lineRect(lineRanges[l]) }
        var linkedRects: [NSRect] = []
        if !linked.isEmpty {
            let lines = Set(linked.lazy.compactMap { self.linesByAddress[$0] }.joined())
            for i in lines.sorted() where i < lineRanges.count && i < d.lines.count {
                linkedRects.append(lineRect(lineRanges[i]))
            }
        }
        var sessionRect: NSRect?
        if let s = session {
            let g = lm.glyphRange(forCharacterRange: s.region, actualCharacterRange: nil)
            var b = s.region.length == 0
                ? lm.boundingRect(forGlyphRange: NSRange(location: max(0, g.location - 1), length: 1), in: tc).offsetBy(dx: 7, dy: 0)
                : lm.boundingRect(forGlyphRange: g, in: tc)
            b.size.width = max(b.size.width, 8)
            sessionRect = b.offsetBy(dx: origin.x, dy: origin.y)
        }
        return (caret, linkedRects, sessionRect)
    }
}

/// Text view with the editor key bindings and highlight drawing.
final class PseudoTextView: NSTextView {
    weak var controller: PseudocodeController?

    override func becomeFirstResponder() -> Bool {
        needsDisplay = true
        return super.becomeFirstResponder()
    }

    override func resignFirstResponder() -> Bool {
        controller?.commit()
        needsDisplay = true
        return super.resignFirstResponder()
    }

    override func mouseDown(with event: NSEvent) {
        controller?.onActivate()
        let loc = characterIndexForInsertion(at: convert(event.locationInWindow, from: nil))
        if event.modifierFlags.contains(.command) { controller?.goToDefinition(at: loc); return }
        super.mouseDown(with: event)
        if event.clickCount == 2, controller?.session == nil, controller?.span(at: loc)?.token.isRenamable == true {
            controller?.beginRename(selectAll: true)
        }
    }

    // MARK: Force click

    private var forceStage = ForceClick.Stage()

    override func pressureChange(with event: NSEvent) {
        if forceStage.isForceClick(event) { _ = peek(event) }
        super.pressureChange(with: event)
    }

    /// Force click on a function, global, string, address literal or type previews it (see
    /// `ObjectPreview`); elsewhere the standard look-up runs.
    override func quickLook(with event: NSEvent) {
        if ForceClick.justFired { return }
        if !peek(event) { super.quickLook(with: event) }
    }

    /// Shows the peek for the token under `event`. False when the token names no address.
    private func peek(_ event: NSEvent) -> Bool {
        guard let controller, controller.session == nil, let lm = layoutManager, let tc = textContainer else { return false }
        let loc = characterIndexForInsertion(at: convert(event.locationInWindow, from: nil))
        guard let sp = controller.tokenSpan(at: loc) else { return false }
        var rect = lm.boundingRect(forGlyphRange: lm.glyphRange(forCharacterRange: sp.range, actualCharacterRange: nil), in: tc)
        rect.origin.x += textContainerOrigin.x
        rect.origin.y += textContainerOrigin.y
        let model = controller.model
        if let target = PeekClassifier.classify(token: sp.token, facts: .of(model)) {
            Peek.show(model: model, target: target, relativeTo: rect, of: self)
            return true
        }
        guard sp.token.kind == .function else { return false }
        ForceClick.fire()
        let program = model.program, name = sp.token.baseName
        Task { [weak self] in
            guard let a = await EngineAsync.resolve(program, name), let self else { return }
            Peek.show(model: model, address: a, relativeTo: rect, of: self)
        }
        return true
    }

    override func insertText(_ string: Any, replacementRange: NSRange) {
        guard let c = controller else { return }
        let s = (string as? String) ?? (string as? NSAttributedString)?.string ?? ""
        if c.session == nil {
            // Typing inside an existing end-of-line comment edits it in place.
            if let l = c.caretLine, let ic = c.inlineComment(onLine: l),
               selectedRange().location >= ic.text.location, NSMaxRange(selectedRange()) <= NSMaxRange(ic.text) {
                c.beginInlineComment(keepCaret: true)
            } else if c.renamableSpan(at: selectedRange()) != nil {
                c.beginRename(selectAll: false)
            } else if s == ";" {
                c.beginInlineComment(); return
            } else if s == "/" {
                c.beginComment(); return
            } else {
                NSSound.beep(); return
            }
        }
        super.insertText(string, replacementRange: replacementRange)
    }

    override func deleteBackward(_ sender: Any?) { startRenameIfNeeded(); super.deleteBackward(sender) }
    override func deleteForward(_ sender: Any?) { startRenameIfNeeded(); super.deleteForward(sender) }
    override func deleteWordBackward(_ sender: Any?) { startRenameIfNeeded(); super.deleteWordBackward(sender) }

    private func startRenameIfNeeded() {
        guard let c = controller, c.session == nil else { return }
        if let l = c.caretLine, let ic = c.inlineComment(onLine: l),
           selectedRange().location >= ic.text.location, NSMaxRange(selectedRange()) <= NSMaxRange(ic.text) {
            c.beginInlineComment(keepCaret: true)
        } else if c.renamableSpan(at: selectedRange()) != nil {
            c.beginRename(selectAll: false)
        }
    }

    override func insertNewline(_ sender: Any?) {
        guard let c = controller else { return }
        if c.session != nil { c.commit(); return }
        if c.renamableSpan(at: selectedRange()) != nil {
            c.beginRename(selectAll: true)
        } else if let l = c.caretLine, let ic = c.inlineComment(onLine: l), selectedRange().location >= ic.text.location - 5 {
            c.beginInlineComment(keepCaret: true)
        } else if let l = c.caretLine, c.shown?.lines[safe: l]?.tokens.contains(where: { $0.kind == .comment }) == true {
            c.beginComment()
        } else {
            NSSound.beep()
        }
    }

    override func cancelOperation(_ sender: Any?) {
        if controller?.session != nil { controller?.cancel() }
        else if controller?.model.sliceHighlight != nil { controller?.model.clearSliceHighlight() }
        else { super.cancelOperation(sender) }
    }

    override func moveToEndOfDocument(_ sender: Any?) {
        // ⌘↓ on a name jumps to its definition, matching the listing; elsewhere it's the usual end-of-document.
        if let c = controller, c.session == nil, c.span(at: selectedRange().location)?.token.target != nil {
            c.goToDefinition(at: selectedRange().location)
        } else {
            super.moveToEndOfDocument(sender)
        }
    }

    override func keyDown(with event: NSEvent) {
        let mods = event.modifierFlags.intersection([.command, .option, .control, .shift])
        if mods == [.command, .option], event.keyCode == 125 || event.keyCode == 126 {
            controller?.stepOccurrence(event.keyCode == 125 ? 1 : -1)
            return
        }
        super.keyDown(with: event)
    }

    override func insertTab(_ sender: Any?) { window?.selectNextKeyView(sender) }

    override func paste(_ sender: Any?) {
        if controller?.session != nil, let s = NSPasteboard.general.string(forType: .string) {
            insertText(s.replacingOccurrences(of: "\n", with: " "), replacementRange: selectedRange())
        } else {
            NSSound.beep()
        }
    }

    override func cut(_ sender: Any?) { copy(sender) }

    override func menu(for event: NSEvent) -> NSMenu? {
        guard let c = controller else { return nil }
        let loc = characterIndexForInsertion(at: convert(event.locationInWindow, from: nil))
        if c.session == nil, !NSLocationInRange(loc, selectedRange()) { setSelectedRange(NSRange(location: loc, length: 0)) }
        let m = NSMenu()
        if let line = c.line(at: loc), let address = c.breakpointAddress(on: line) {
            m.addItem(CodeToolsMenu.at(address, in: c.model))
        }
        if c.session == nil, let token = c.token(at: loc) {
            if let site = token.constantSite, let function = c.shown?.address {
                m.addItem(constantMenu(site: site, function: function, controller: c))
            }
            for item in c.model.pseudocodeAnnotationItems(token: token) { m.addItem(item) }
            if token.kind == .type, let name = c.model.archivedType(named: token.text) {
                m.addItem(ClosureMenuItem("Edit Type “\(name)”…") { [weak c] in c?.model.inspectType(named: name) })
            }
        }
        if let sp = c.span(at: loc) {
            if sp.token.isRenamable {
                m.addItem(ClosureMenuItem("Rename “\(sp.token.text)”") { [weak c] in c?.beginRename(selectAll: true) })
                if sp.token.originalText != nil {
                    m.addItem(ClosureMenuItem("Restore “\(sp.token.baseName)”") { [weak c] in c?.model.renameToken(sp.token, to: "") })
                }
            }
            if sp.token.target != nil { m.addItem(ClosureMenuItem("Go to Definition") { [weak c] in c?.goToDefinition(at: loc) }) }
            if (sp.token.kind == .variable || sp.token.kind == .parameter),
               let function = c.model.decompiled?.address {
                m.addItem(ClosureMenuItem("Retype “\(sp.token.text)”…") { [weak c] in
                    guard let c else { return }
                    let v = VariableSelection(function: function, name: sp.token.baseName, displayName: sp.token.text,
                                              isParameter: sp.token.kind == .parameter)
                    c.model.retypeVariable(v, current: c.model.decompiled.flatMap { VariableSelection.declaredType(of: v.name, in: $0) } ?? "")
                })
                m.addItem(ClosureMenuItem("Recover Structure…") { [weak c] in
                    c?.model.recoverStructure(function: function, variable: sp.token.baseName)
                })
            }
        }
        for item in c.sliceMenuItems(at: loc) { m.addItem(item) }
        DecompilerControlsMenu.add(to: m, token: c.span(at: loc)?.token,
                                   lineAddress: c.line(at: loc).flatMap { c.breakpointAddress(on: $0) }, model: c.model)
        if let line = c.line(at: loc), let address = c.breakpointAddress(on: line) {
            m.addItem(.separator())
            m.addItem(ClosureMenuItem("Show in Disassembly") { [weak c] in c?.model.revealInListing(address) })
            m.addItem(ClosureMenuItem("Show in Hex") { [weak c] in c?.model.revealInHex(address) })
            if let plugins = PluginsModel.shared.addressMenu(address, in: c.model) { m.addItem(plugins) }
            m.addItem(.separator())
        }
        m.addItem(ClosureMenuItem("Inline Comment  ;") { [weak c] in c?.beginInlineComment() })
        m.addItem(ClosureMenuItem("Comment Above  /") { [weak c] in c?.beginComment() })
        m.addItem(.separator())
        m.addItem(withTitle: L("Copy"), action: #selector(copy(_:)), keyEquivalent: "")
        m.addItem(ClosureMenuItem("Copy Function") { [weak self] in
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(self?.string ?? "", forType: .string)
        })
        return m
    }

    private func constantMenu(site: ConstantSite, function: Address, controller: PseudocodeController) -> NSMenuItem {
        let selected = controller.model.program.constantRepresentations(function: function)[site]
        let item = NSMenuItem(title: L("Show Constant As"), action: nil, keyEquivalent: "")
        let submenu = NSMenu()
        func add(_ title: String.LocalizationValue, format: ConstantRepresentation?) {
            let choice = ClosureMenuItem(title) { [weak controller] in
                guard let controller, controller.shown?.address == function, format != selected else { return }
                controller.model.apply(.constantRepresentation(function: function, site: site, format: format))
            }
            choice.state = format == selected ? .on : .off
            submenu.addItem(choice)
        }
        add("Default (\(site.literal))", format: nil)
        submenu.addItem(.separator())
        for format in ConstantRepresentation.allCases {
            guard let value = site.displayText(as: format) else { continue }
            let title = switch format {
            case .hexadecimal: L("Hexadecimal")
            case .binary: L("Binary")
            case .decimal: L("Decimal")
            case .signed32: L("Signed 32-bit")
            case .unsigned32: L("Unsigned 32-bit")
            case .signed64: L("Signed 64-bit")
            case .unsigned64: L("Unsigned 64-bit")
            }
            add("\(title) (\(value))", format: format)
        }
        item.submenu = submenu
        return item
    }

    override func drawBackground(in rect: NSRect) {
        super.drawBackground(in: rect)
        guard let c = controller else { return }
        let h = c.highlightRects(in: self)
        if let caret = h.caret {
            NSColor.labelColor.withAlphaComponent(0.05).setFill()
            caret.fill()
        }
        c.drawSlice(in: self)
        NSColor.controlAccentColor.withAlphaComponent(0.14).setFill()
        for r in h.linked { r.fill() }
        let t = c.tokenRects(in: self, dirty: rect)
        OccurrenceStyle.drawOthers(t.others)
        if let r = t.current { OccurrenceStyle.drawCurrent(r) }
        if let s = h.session {
            let box = NSBezierPath(roundedRect: s.insetBy(dx: -3, dy: -1), xRadius: 3, yRadius: 3)
            NSColor.controlAccentColor.withAlphaComponent(0.12).setFill()
            box.fill()
            NSColor.controlAccentColor.setStroke()
            box.lineWidth = 1.2
            box.stroke()
        }
    }
}

/// Shared look for occurrence highlights (pseudocode and listing): every match gets a solid
/// tinted box with an outline; the one under the caret is brighter with a thicker outline.
enum OccurrenceStyle {
    static func drawOthers(_ rects: [NSRect]) {
        for r in rects {
            let box = NSBezierPath(roundedRect: r.insetBy(dx: -2, dy: 0), xRadius: 3, yRadius: 3)
            NSColor.controlAccentColor.withAlphaComponent(0.30).setFill()
            box.fill()
            NSColor.controlAccentColor.withAlphaComponent(0.80).setStroke()
            box.lineWidth = 1
            box.stroke()
        }
    }

    static func drawCurrent(_ r: NSRect) {
        let box = NSBezierPath(roundedRect: r.insetBy(dx: -2, dy: 0), xRadius: 3, yRadius: 3)
        NSColor.controlAccentColor.withAlphaComponent(0.45).setFill()
        box.fill()
        NSColor.controlAccentColor.setStroke()
        box.lineWidth = 1.8
        box.stroke()
    }
}

/// Menu item that runs a closure, titled from the String Catalog (literals and interpolations
/// are localization keys, like SwiftUI titles).
@MainActor func ClosureMenuItem(_ title: String.LocalizationValue, _ handler: @escaping () -> Void) -> NSMenuItem {
    ClosureMenuItem(verbatim: String(localized: title), handler)
}

/// AppKit text from the String Catalog (menu titles, alert text and buttons built in code).
func L(_ value: String.LocalizationValue) -> String { String(localized: value) }

/// Menu item that runs a closure, with a title shown as is (names, values, already-localized
/// text). The target is kept alive via representedObject.
@MainActor func ClosureMenuItem(verbatim title: String, _ handler: @escaping () -> Void) -> NSMenuItem {
    let target = MenuAction(handler)
    let item = NSMenuItem(title: title, action: #selector(MenuAction.run), keyEquivalent: "")
    item.target = target
    item.representedObject = target
    return item
}

final class MenuAction: NSObject {
    private let handler: () -> Void
    init(_ handler: @escaping () -> Void) { self.handler = handler }
    @objc func run() { handler() }
}

extension Array {
    subscript(safe i: Int) -> Element? { indices.contains(i) ? self[i] : nil }
}
