import SwiftUI
import AppKit
import SeeCore
import SeeSleigh
import SeeAnalysis

/// Which references the "Show All References" sheet lists.
struct ReferencesRequest: Identifiable, Equatable {
    var address: Address
    /// `false`: references to `address`. `true`: references from the instruction at `address`.
    var outgoing: Bool
    var id: String { "\(address.hex)-\(outgoing)" }
}

// MARK: - Reference rows

/// One reference row: click navigates, force click (or the context menu) previews the
/// surrounding lines in a popover.
struct XRefRow: View {
    var ref: XRef
    var model: DocumentModel
    var useFrom: Bool
    var showAddress = false
    @State private var previewShown = false

    var body: some View {
        let target = useFrom ? ref.from : ref.to
        Button {
            guard !ForceClick.justFired else { return }
            model.goToReference(target)
        } label: {
            HStack {
                Image(systemName: XRefRow.icon(ref.kind)).foregroundStyle(.secondary).frame(width: 16)
                if showAddress { Text(target.hex).font(.callout.monospaced()).foregroundStyle(.secondary) }
                Text(model.prettyName(model.program.label(for: target))).lineLimit(1).truncationMode(.middle)
                Spacer()
                Text(ref.kind.rawValue).font(.caption).foregroundStyle(.tertiary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onForceClick { previewShown = true }
        .contextMenu {
            Button("Preview Lines") { previewShown = true }
            Button("Go to \(target.hex)") { model.goToReference(target) }
        }
        .popover(isPresented: $previewShown, arrowEdge: .leading) {
            ReferencePreview(model: model, address: target, showReferences: false)
        }
        .help("Click to go there · Force click to preview")
    }

    static func icon(_ k: XRefKind) -> String {
        switch k {
        case .call: "arrow.turn.down.right"
        case .jump: "arrow.right"
        case .read: "eye"
        case .write: "pencil"
        case .addressOf: "link"
        case .pointer: "arrow.up.right"
        }
    }
}

// MARK: - Line preview

/// A few disassembly lines around `address`, the referencing line highlighted.
struct ReferencePreview: View {
    var model: DocumentModel
    var address: Address
    /// Also list who references `address` (the peek); off where the row already is a reference.
    var showReferences = true
    /// Closes an AppKit-hosted popover; SwiftUI popovers use the environment's dismiss.
    var close: (() -> Void)? = nil
    @Environment(\.dismiss) private var dismiss
    @State private var lines: [Line]?

    /// References listed in the peek before "Show All".
    static let peekReferenceLimit = 8

    private func done() { if let close { close() } else { dismiss() } }

    struct Line: Identifiable, Equatable {
        var address: Address
        var text: String
        var id: Address { address }
    }

    /// Lines shown before and after the referencing one.
    static let radius = 4

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(model.prettyName(model.program.label(for: address))).font(.headline).lineLimit(1).truncationMode(.middle)
                Spacer()
                Button("Go") { model.go(to: address); done() }.controlSize(.small)
            }
            Divider()
            if let lines {
                if lines.isEmpty {
                    Text("No instructions at \(address.hex)").foregroundStyle(.secondary)
                } else {
                    VStack(alignment: .leading, spacing: 1) {
                        ForEach(lines) { l in
                            let current = l.address == lines.first(where: { $0.address >= address })?.address
                            HStack(spacing: 10) {
                                Text(l.address.hex).foregroundStyle(.secondary)
                                Text(l.text).foregroundStyle(current ? .primary : .secondary)
                            }
                            .font(.callout.monospaced())
                            .padding(.horizontal, 4)
                            .padding(.vertical, 1)
                            .background(current ? Color.accentColor.opacity(0.18) : .clear, in: RoundedRectangle(cornerRadius: 3))
                            .textSelection(.enabled)
                        }
                    }
                }
            } else {
                ProgressView().controlSize(.small).frame(maxWidth: .infinity)
            }
            if showReferences { PeekReferencesFooter(model: model, address: address, close: done) }
        }
        .padding(12)
        .frame(minWidth: 360, alignment: .leading)
        .task(id: address) { lines = await Self.load(model: model, around: address) }
    }

    static func load(model: DocumentModel, around address: Address) async -> [Line] {
        let program = model.program
        let pool = model.interactiveEngines
        if let f = program.function(containing: address) {
            let addrs = contextAddresses(around: address, in: f, radius: radius)
            let decoded = await EngineAsync.decode(pool, addresses: addrs)
            return zip(addrs, decoded).compactMap { a, i in i.map { Line(address: a, text: $0.text) } }
        }
        // Outside analysed code (data refs, undiscovered code): decode forward from the reference.
        var out: [Line] = []
        var a = address
        for _ in 0...radius {
            guard !Task.isCancelled, let i = await EngineAsync.decode(pool, at: a, program: program), i.length > 0 else { break }
            out.append(Line(address: i.address, text: i.text))
            a = i.address + UInt64(i.length)
        }
        return out
    }

    /// Instruction starts of `function` within `radius` instructions of the one containing
    /// `address`, in address order.
    nonisolated static func contextAddresses(around address: Address, in function: FunctionInfo, radius: Int) -> [Address] {
        let all = function.blocks.flatMap(\.instructionAddresses).sorted()
        guard !all.isEmpty else { return [] }
        // Last instruction starting at or before `address`.
        var lo = 0, hi = all.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if all[mid] <= address { lo = mid + 1 } else { hi = mid }
        }
        let center = max(lo - 1, 0)
        let start = max(center - radius, 0)
        let end = min(center + radius, all.count - 1)
        return Array(all[start...end])
    }
}

/// "Referenced by N" and the first few references, as shown at the bottom of a peek.
struct PeekReferencesFooter: View {
    var model: DocumentModel
    var address: Address
    var close: () -> Void

    var body: some View {
        let refs = model.program.xrefs(to: address)
        Divider()
        HStack {
            Text(refs.isEmpty ? "No references" : "Referenced by \(refs.count)").font(.subheadline.weight(.semibold))
            Spacer()
            if !refs.isEmpty {
                Button("Show All…") {
                    model.referencesTarget = ReferencesRequest(address: address, outgoing: false)
                    close()
                }
                .buttonStyle(.link).font(.caption)
            }
        }
        ForEach(Array(refs.prefix(ReferencePreview.peekReferenceLimit).enumerated()), id: \.offset) { _, r in
            Button {
                model.goToReference(r.from)
                close()
            } label: {
                HStack {
                    Image(systemName: XRefRow.icon(r.kind)).foregroundStyle(.secondary).frame(width: 16)
                    Text(model.prettyName(model.program.label(for: r.from))).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Text(r.from.hex).font(.caption.monospaced()).foregroundStyle(.tertiary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
        if refs.count > ReferencePreview.peekReferenceLimit {
            Text("\(refs.count - ReferencePreview.peekReferenceLimit) more…").font(.caption).foregroundStyle(.secondary)
        }
    }
}

// MARK: - Show All sheet

struct ReferencesSheet: View {
    var model: DocumentModel
    var request: ReferencesRequest
    @Environment(\.dismiss) private var dismiss
    @State private var filter = ""
    @State private var kinds: Set<XRefKind> = Set(XRefKind.allCases)
    @State private var texts: [Address: String] = [:]
    @State private var selection: Int?

    private struct Row: Identifiable {
        var id: Int
        var ref: XRef
        var target: Address
    }

    private var allRefs: [XRef] {
        let p = model.program
        if request.outgoing {
            return p.xrefs(from: p.instructionStart(containing: request.address) ?? request.address)
        }
        return p.xrefs(to: request.address)
    }

    var body: some View {
        let refs = allRefs
        let rows = refs.enumerated().map { Row(id: $0.offset, ref: $0.element, target: request.outgoing ? $0.element.to : $0.element.from) }
        let presentKinds = XRefKind.allCases.filter { k in refs.contains { $0.kind == k } }
        let shown = rows.filter { r in
            guard kinds.contains(r.ref.kind) else { return false }
            guard !filter.isEmpty else { return true }
            let label = model.prettyName(model.program.label(for: r.target))
            return label.localizedCaseInsensitiveContains(filter)
                || r.target.hex.localizedCaseInsensitiveContains(filter)
                || (texts[r.target]?.localizedCaseInsensitiveContains(filter) ?? false)
        }

        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(request.outgoing ? "References From" : "References To").font(.title3.bold())
                Text("\(model.prettyName(model.program.label(for: request.address))) · \(request.address.hex)")
                    .font(.callout.monospaced()).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            HStack {
                TextField("Filter", text: $filter, prompt: Text("Filter by name, address or instruction"))
                    .textFieldStyle(.roundedBorder)
                ForEach(presentKinds, id: \.self) { k in
                    Toggle(isOn: Binding(get: { kinds.contains(k) }, set: { on in if on { kinds.insert(k) } else { kinds.remove(k) } })) {
                        Label(k.rawValue, systemImage: XRefRow.icon(k))
                    }
                    .toggleStyle(.button)
                    .controlSize(.small)
                }
            }
            Table(shown, selection: $selection) {
                TableColumn("Kind") { r in
                    Label(r.ref.kind.rawValue, systemImage: XRefRow.icon(r.ref.kind)).foregroundStyle(.secondary)
                }
                .width(min: 70, ideal: 90, max: 120)
                TableColumn("Address") { r in Text(r.target.hex).font(.callout.monospaced()) }
                    .width(min: 90, ideal: 130, max: 180)
                TableColumn("Location") { r in
                    Text(model.prettyName(model.program.label(for: r.target))).lineLimit(1).truncationMode(.middle)
                }
                TableColumn("Instruction") { r in
                    ReferenceTextCell(model: model, address: r.target, text: texts[r.target])
                }
            }
            .contextMenu(forSelectionType: Int.self) { ids in
                if let id = ids.first, let r = rows.first(where: { $0.id == id }) {
                    Button("Go to \(r.target.hex)") { go(r.target) }
                }
            } primaryAction: { ids in
                if let id = ids.first, let r = rows.first(where: { $0.id == id }) { go(r.target) }
            }
            HStack {
                Text(shown.count == refs.count ? "\(refs.count) references" : "\(shown.count) of \(refs.count) references")
                    .foregroundStyle(.secondary)
                Spacer()
                Text("Double-click to go · Force click a line to preview").font(.caption).foregroundStyle(.tertiary)
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(minWidth: 720, idealWidth: 820, minHeight: 420, idealHeight: 560)
        .task(id: request) { await loadTexts(refs.map { request.outgoing ? $0.to : $0.from }) }
    }

    private func go(_ a: Address) {
        model.goToReference(a)
        dismiss()
    }

    /// Decodes each referencing instruction in batches so the column fills in while large
    /// lists are still loading.
    private func loadTexts(_ addresses: [Address]) async {
        let p = model.program
        let starts = Array(Set(addresses.map { p.instructionStart(containing: $0) ?? $0 })).sorted()
        var byStart: [Address: String] = [:]
        for chunk in stride(from: 0, to: starts.count, by: 256).map({ Array(starts[$0..<min($0 + 256, starts.count)]) }) {
            let decoded = await EngineAsync.decode(model.interactiveEngines, addresses: chunk)
            guard !Task.isCancelled else { return }
            for (a, i) in zip(chunk, decoded) { if let i { byStart[a] = i.text } }
            for a in addresses where texts[a] == nil {
                if let t = byStart[p.instructionStart(containing: a) ?? a] { texts[a] = t }
            }
        }
    }
}

private struct ReferenceTextCell: View {
    var model: DocumentModel
    var address: Address
    var text: String?

    var body: some View {
        Text(text ?? "…")
            .font(.callout.monospaced())
            .foregroundStyle(text == nil ? .tertiary : .primary)
            .lineLimit(1)
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
            .peekOnForceClick(model: model, address: address, showReferences: false)
    }
}

// MARK: - Force click

/// Shared force-click bookkeeping.
@MainActor enum ForceClick {
    /// When the last force click fired. A force click also ends in an ordinary click, which
    /// must not navigate away from the popover it just opened.
    static var lastFired = Date.distantPast
    static var justFired: Bool { Date().timeIntervalSince(lastFired) < 0.75 }
    static func fire() { lastFired = Date() }

    /// Detects the transition into the deep-press stage from a stream of pressure events.
    struct Stage {
        private var last = 0
        mutating func isForceClick(_ event: NSEvent) -> Bool { isForceClick(stage: event.stage) }

        mutating func isForceClick(stage: Int) -> Bool {
            defer { last = stage }
            return stage >= 2 && last < 2
        }
    }
}

/// Peek popover for AppKit views (listing, pseudocode, lazy tables): a preview of the object
/// (see `ObjectPreview`) and what references it.
@MainActor enum Peek {
    private(set) static weak var current: NSPopover?
    /// What the last peek previewed (for tests).
    private(set) static var lastTarget: PeekTarget?

    /// Previews `address` as what it is (function, string, data or code).
    static func show(model: DocumentModel, address: Address, relativeTo rect: NSRect, of view: NSView,
                     edge: NSRectEdge = .maxY) {
        show(model: model, target: PeekClassifier.classify(address: address, facts: .of(model)), relativeTo: rect, of: view, edge: edge)
    }

    static func show(model: DocumentModel, target: PeekTarget, relativeTo rect: NSRect, of view: NSView,
                     edge: NSRectEdge = .maxY) {
        ForceClick.fire()
        current?.close()
        lastTarget = target
        let popover = NSPopover()
        popover.behavior = .transient
        popover.animates = true
        let host = NSHostingController(rootView: ObjectPreview(model: model, target: target,
                                                               close: { [weak popover] in popover?.close() }))
        host.sizingOptions = .preferredContentSize
        popover.contentViewController = host
        popover.show(relativeTo: rect, of: view, preferredEdge: edge)
        current = popover
    }
}

private struct PeekOnForceClick: ViewModifier {
    var model: DocumentModel
    var address: Address
    var showReferences: Bool
    var edge: Edge
    @State private var shown = false

    func body(content: Content) -> some View {
        content
            .onForceClick { shown = true }
            .popover(isPresented: $shown, arrowEdge: edge) {
                ReferencePreview(model: model, address: address, showReferences: showReferences)
            }
    }
}

extension View {
    /// Force click shows the peek popover for `address`.
    func peekOnForceClick(model: DocumentModel, address: Address, showReferences: Bool = true, edge: Edge = .trailing) -> some View {
        modifier(PeekOnForceClick(model: model, address: address, showReferences: showReferences, edge: edge))
    }

    /// Runs `action` when a force click (deep press on a Force Touch trackpad) lands on this view.
    /// The view's own clicks keep working: pressure events are observed, not intercepted.
    func onForceClick(perform action: @escaping () -> Void) -> some View {
        background(ForceClickObserver(action: action))
    }
}

private struct ForceClickObserver: NSViewRepresentable {
    var action: () -> Void

    func makeNSView(context: Context) -> ObserverView {
        let v = ObserverView()
        v.action = action
        return v
    }

    func updateNSView(_ nsView: ObserverView, context: Context) { nsView.action = action }

    static func dismantleNSView(_ nsView: ObserverView, coordinator: ()) { nsView.stop() }

    final class ObserverView: NSView {
        var action: (() -> Void)?
        private var monitor: Any?
        private var lastStage = 0

        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            stop()
            guard window != nil else { return }
            monitor = NSEvent.addLocalMonitorForEvents(matching: .pressure) { [weak self] event in
                self?.handle(event)
                return event
            }
        }

        func stop() {
            if let monitor { NSEvent.removeMonitor(monitor) }
            monitor = nil
        }

        private func handle(_ event: NSEvent) {
            guard event.window === window, !isHiddenOrHasHiddenAncestor else { return }
            let stage = event.stage
            defer { lastStage = stage }
            guard stage == 2, lastStage < 2 else { return }
            let p = convert(event.locationInWindow, from: nil)
            if bounds.contains(p) { ForceClick.fire(); action?() }
        }

        isolated deinit { stop() }
    }
}
