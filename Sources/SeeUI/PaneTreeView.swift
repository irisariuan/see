import SwiftUI
import AppKit

/// Renders a window's pane tree: nested resizable splits, each leaf a document view with a
/// hidden traffic-light handle in its top-left corner.
struct PaneTreeView: View {
    @Bindable var model: DocumentModel
    @Bindable var layout: PaneLayout
    var isMainWindow: Bool
    /// Closes the hosting window (extracted windows, when their last pane closes).
    var closeWindow: () -> Void = {}
    @State private var reorder = PaneReorder()
    @State private var windowButtons: CGRect?

    var body: some View {
        PaneNodeView(model: model, layout: layout, node: layout.root, isMainWindow: isMainWindow,
                     closeWindow: closeWindow, reorder: reorder)
            .environment(\.windowButtonsFrame, windowButtons)
            .background(WindowButtonsProbe(frame: $windowButtons))
            .background(WindowReader { [model, layout, closeWindow] window in
                PaneWindowDrag.shared.register(layout, model: model, window: window, closeWindow: closeWindow)
            })
            .coordinateSpace(name: layout.id)
            .onPreferenceChange(PaneFrames.self) { reorder.frames = $0 }
            .animation(.snappy(duration: 0.28), value: layout.root.leaves.map(\.id))
            .background(Color(nsColor: .textBackgroundColor))
    }
}

private struct PaneFrames: PreferenceKey {
    static let defaultValue: [UUID: CGRect] = [:]

    static func reduce(value: inout [UUID: CGRect], nextValue: () -> [UUID: CGRect]) {
        value.merge(nextValue()) { _, newer in newer }
    }
}

@Observable
private final class PaneReorder {
    @ObservationIgnored var frames: [UUID: CGRect] = [:]
    /// The pane under the pointer and the zone of it the drop would take.
    var target: (pane: UUID, zone: PaneDropZone)?

    func destination(at point: CGPoint, excluding source: UUID) -> (pane: UUID, zone: PaneDropZone)? {
        guard let (id, frame) = frames.first(where: { $0.key != source && $0.value.contains(point) }) else { return nil }
        return (id, PaneDropZone.at(point, in: frame))
    }
}

private struct PaneNodeView: View {
    var model: DocumentModel
    var layout: PaneLayout
    var node: PaneNode
    var isMainWindow: Bool
    var closeWindow: () -> Void
    var reorder: PaneReorder

    var body: some View {
        switch node {
        case .leaf(let leaf):
            PaneContainer(model: model, layout: layout, leaf: leaf, isMainWindow: isMainWindow,
                          closeWindow: closeWindow, reorder: reorder)
                .id(leaf.id)
                .transition(.opacity.combined(with: .scale(scale: 0.98)))
        case .split(let id, let axis, let fraction, let first, let second):
            SplitNodeView(axis: axis, fraction: fraction, onChange: { layout.setFraction(id, $0) }, onEnd: layout.save) {
                PaneNodeView(model: model, layout: layout, node: first, isMainWindow: isMainWindow,
                             closeWindow: closeWindow, reorder: reorder)
            } second: {
                PaneNodeView(model: model, layout: layout, node: second, isMainWindow: isMainWindow,
                             closeWindow: closeWindow, reorder: reorder)
            }
        }
    }
}

/// Two children and a draggable hairline divider. Double-click the divider to even it out.
private struct SplitNodeView<First: View, Second: View>: View {
    var axis: PaneAxis
    var fraction: Double
    var onChange: (Double) -> Void
    var onEnd: () -> Void
    @ViewBuilder var first: First
    @ViewBuilder var second: Second
    @State private var dragStart: Double?
    @State private var hoveringDivider = false

    private let minPane: CGFloat = 120

    var body: some View {
        GeometryReader { geo in
            let total = axis == .horizontal ? geo.size.width : geo.size.height
            let a = max(0, (total - 1) * fraction)
            let layoutStack = axis == .horizontal ? AnyLayout(HStackLayout(spacing: 0)) : AnyLayout(VStackLayout(spacing: 0))
            layoutStack {
                first.frame(width: axis == .horizontal ? a : nil, height: axis == .vertical ? a : nil)
                divider(total: total)
                second.frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private func divider(total: CGFloat) -> some View {
        Rectangle()
            .fill(hoveringDivider || dragStart != nil ? Color.accentColor.opacity(0.6) : Color(nsColor: .separatorColor))
            .frame(width: axis == .horizontal ? 1 : nil, height: axis == .vertical ? 1 : nil)
            .overlay {
                // Wider invisible hit area.
                Color.clear
                    .frame(width: axis == .horizontal ? 9 : nil, height: axis == .vertical ? 9 : nil)
                    .contentShape(Rectangle())
                    .pointerStyle(axis == .horizontal ? .columnResize : .rowResize)
                    .onHover { h in withAnimation(.easeOut(duration: 0.12)) { hoveringDivider = h } }
                    .gesture(DragGesture(minimumDistance: 1, coordinateSpace: .global)
                        .onChanged { v in
                            let start = dragStart ?? fraction
                            if dragStart == nil { dragStart = fraction }
                            let delta = axis == .horizontal ? v.translation.width : v.translation.height
                            let lo = min(0.5, minPane / max(total, 1))
                            onChange(min(1 - lo, max(lo, start + delta / max(total, 1))))
                        }
                        .onEnded { _ in dragStart = nil; onEnd() })
                    .onTapGesture(count: 2) { withAnimation(.snappy) { onChange(0.5) }; onEnd() }
            }
            .zIndex(1)
    }
}

/// A leaf pane: the document view, a focus ring when several panes are open, and the
/// traffic-light handle that appears when the pointer reaches the top-left corner.
private struct PaneContainer: View {
    var model: DocumentModel
    var layout: PaneLayout
    var leaf: PaneLeaf
    var isMainWindow: Bool
    var closeWindow: () -> Void
    var reorder: PaneReorder

    private var isFocused: Bool { layout.focused == leaf.id }
    @State private var cornerHovered = false
    /// Set by the handle's hide light: the handle stays hidden until the pointer leaves its
    /// area (`handleFrame`), so it doesn't pop straight back up.
    @State private var handleSuppressed = false
    @State private var handleFrame: CGRect = .zero
    @State private var windowFrame: CGRect = .zero
    @Environment(\.windowButtonsFrame) private var windowButtons

    /// Set when this pane's corner lies under the window's traffic lights (a toolbar-less
    /// pane window): the handle then moves beside them.
    private var chromeInset: PaneHandleInset? { PaneHandleInset(pane: windowFrame, buttons: windowButtons) }
    private var paneSpace: String { "pane-\(leaf.id)" }

    var body: some View {
        content
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background {
                GeometryReader { proxy in
                    Color.clear.preference(key: PaneFrames.self, value: [leaf.id: proxy.frame(in: .named(layout.id))])
                        .onChange(of: proxy.frame(in: .global), initial: true) { _, f in
                            windowFrame = f
                            PaneWindowDrag.shared.setFrame(f, of: leaf.id, in: layout.id)
                        }
                }
            }
            .onDisappear { PaneWindowDrag.shared.setFrame(nil, of: leaf.id, in: layout.id) }
            .simultaneousGesture(TapGesture().onEnded { activate() })
            // Hover tracking doesn't take clicks, so the corner stays usable for text selection.
            .onContinuousHover(coordinateSpace: .named(paneSpace)) { phase in
                var inCorner = false, inHandle = false
                if case .active(let p) = phase {
                    inCorner = (chromeInset ?? .standard).cornerContains(p)
                    inHandle = inCorner || handleFrame.insetBy(dx: -6, dy: -6).contains(p)
                }
                if handleSuppressed && !inHandle { handleSuppressed = false }
                if inCorner != cornerHovered { cornerHovered = inCorner }
            }
            .overlay {
                if layout.leafCount > 1 && isFocused {
                    Rectangle().strokeBorder(Color.accentColor.opacity(0.35), lineWidth: 1).allowsHitTesting(false)
                }
            }
            .overlay {
                GeometryReader { geo in
                    if let zone = dropZone {
                        let r = zone.highlight(in: geo.size)
                        let dragged = PaneWindowDrag.shared.dragged
                        PaneLandingPreview(title: zone == .center ? "Swap with \(paneTitle)" : dragged?.title ?? "",
                                           symbol: zone == .center ? "arrow.left.arrow.right" : dragged?.symbol ?? "rectangle")
                            .frame(width: r.width, height: r.height)
                            .offset(x: r.minX, y: r.minY)
                            .animation(.snappy(duration: 0.16), value: zone)
                    }
                }
                .allowsHitTesting(false)
            }
            .overlay(alignment: .topLeading) {
                PaneHandle(kind: leaf.kind,
                           tool: leaf.tool,
                           inset: chromeInset ?? .standard,
                           cornerHovered: cornerHovered,
                           suppressed: handleSuppressed,
                           coordinateSpace: paneSpace,
                           onFrame: { handleFrame = $0 },
                           onHide: { handleSuppressed = true },
                           canClose: layout.leafCount > 1 || !isMainWindow,
                           canSplit: layout.canSplit(leaf.id),
                           onClose: close,
                           onSplit: { axis in activate(); withAnimation(.snappy) { _ = layout.split(leaf.id, axis: axis) } },
                           onExtract: { model.extract(leaf.id, from: layout) },
                           onKind: { k in layout.setKind(leaf.id, k); activate() },
                           onTool: { t in layout.setTool(leaf.id, t); activate() },
                           reorderSpace: layout.id,
                           onDragTo: dragPane,
                           onDropAt: dropPane,
                           onDragReset: { reorder.target = nil; PaneWindowDrag.shared.endDrag() })
            }
            // Outermost, so the hover location and the handle's frame share one origin.
            .coordinateSpace(name: paneSpace)
    }

    @ViewBuilder private var content: some View {
        if let tool = leaf.tool {
            tool.view(model)
        } else {
            view(leaf.kind)
        }
    }

    @ViewBuilder private func view(_ kind: DetailMode) -> some View {
        switch kind {
        case .listing: ListingRepresentable(model: model, onActivate: activate)
        case .pseudocode: PseudocodeView(model: model, onActivate: activate)
        case .graph: GraphView(model: model)
        case .hex: HexView(model: model)
        case .callGraph: CallGraphView(model: model)
        case .proximity: ProximityView(model: model)
        case .pcode: PcodeView(model: model)
        }
    }

    private func activate() {
        if layout.focused != leaf.id { layout.focused = leaf.id }
        if model.activeLayout !== layout { model.activeLayout = layout }
    }

    private func close() {
        withAnimation(.snappy) {
            if !layout.close(leaf.id) { closeWindow() }
        }
    }

    /// Highlighted drop zone on this pane, from a drag in this window or another.
    private var paneTitle: String { leaf.tool?.title ?? leaf.kind.title }

    private var dropZone: PaneDropZone? {
        if let t = reorder.target, t.pane == leaf.id { return t.zone }
        if let t = PaneWindowDrag.shared.target, t.layout == layout.id, t.pane == leaf.id { return t.zone }
        return nil
    }

    private func dragPane(at point: CGPoint) {
        let drag = PaneWindowDrag.shared
        if drag.dragged == nil { drag.dragged = (paneTitle, leaf.tool?.symbol ?? leaf.kind.symbol) }
        switch drag.resolve(NSEvent.mouseLocation, from: layout, model: model) {
        case .local:
            reorder.target = reorder.destination(at: point, excluding: leaf.id)
            drag.target = nil
            drag.hideGhost()
        case .pane(let entry, let pane, let zone):
            reorder.target = nil
            let t = entry.layout.map { PaneWindowDrag.Target(layout: $0.id, pane: pane, zone: zone) }
            if drag.target != t { drag.target = t }
            drag.hideGhost()
        case .newWindow(let screen):
            reorder.target = nil
            drag.target = nil
            // A lone pane of an extracted window moves its window, so preview that window's size.
            let size = movesOwnWindow ? PaneWindowDrag.shared.window(of: layout)?.frame.size ?? PaneWindowDrag.newWindowSize
                                      : PaneWindowDrag.newWindowSize
            let topLeft = PaneWindowDrag.newWindowTopLeft(screen)
            drag.showGhost(NSRect(x: topLeft.x, y: topLeft.y - size.height, width: size.width, height: size.height), movingWindow: movesOwnWindow)
        case .none:
            reorder.target = nil
            drag.target = nil
            drag.hideGhost()
        }
    }

    private var movesOwnWindow: Bool { layout.leafCount == 1 && !isMainWindow }

    private func dropPane(at point: CGPoint) {
        defer { reorder.target = nil; PaneWindowDrag.shared.endDrag() }
        switch PaneWindowDrag.shared.resolve(NSEvent.mouseLocation, from: layout, model: model) {
        case .local:
            guard let destination = reorder.destination(at: point, excluding: leaf.id) else { return }
            withAnimation(.snappy(duration: 0.28)) {
                layout.move(leaf.id, onto: destination.pane, at: destination.zone)
                activate()
            }
        case .pane(let entry, let pane, let zone):
            merge(into: entry, onto: pane, at: zone)
        case .newWindow(let screen):
            // Where the ghost outline showed it.
            let topLeft = PaneWindowDrag.newWindowTopLeft(screen)
            if movesOwnWindow, let window = PaneWindowDrag.shared.window(of: layout) {
                window.setFrameTopLeftPoint(topLeft)
            } else {
                model.extract(leaf.id, from: layout, at: topLeft)
            }
        case .none:
            break
        }
    }

    /// Move this pane into another window's tree. The centre swaps the two panes between the
    /// windows; an edge splits the destination. The main window's last pane is copied, so it is
    /// never left empty; an extracted window that loses its last pane closes.
    private func merge(into entry: PaneWindowDrag.Entry, onto pane: UUID, at zone: PaneDropZone) {
        guard let destination = entry.layout, let moving = layout.root.leaf(leaf.id) else { return }
        withAnimation(.snappy(duration: 0.28)) {
            if let axis = zone.axis {
                let canRemove = layout.leafCount > 1 || !isMainWindow
                let piece = canRemove ? moving : PaneLeaf(kind: moving.kind, tool: moving.tool)
                guard destination.insert(piece, beside: pane, axis: axis, before: zone == .top || zone == .leading) else { return }
                if canRemove, !layout.close(leaf.id) { closeWindow() }
            } else if let displaced = destination.root.leaf(pane) {
                destination.replace(pane, with: moving)
                layout.replace(leaf.id, with: displaced)
            }
        }
        model.activeLayout = destination
        entry.window?.makeKeyAndOrderFront(nil)
    }
}

/// macOS-style traffic lights for a pane, hidden until the pointer rests in the corner.
/// Red closes the pane, yellow splits it (⌥-click or right-click to split down), green moves
/// it into a new window, grey hides the lights until the pointer leaves them; the capsule
/// after them switches the pane's view or tool.
///
/// Hover is detected by the pane itself (`cornerHovered`), so while hidden nothing here takes
/// clicks and text under the corner stays selectable; once shown, only the controls do.
struct PaneHandle: View {
    var kind: DetailMode
    var tool: SeeTool? = nil
    var inset: PaneHandleInset = .standard
    var cornerHovered: Bool
    /// Hidden by the grey light; the pane clears it once the pointer leaves the handle.
    var suppressed = false
    /// The pane's coordinate space, for `onFrame`.
    var coordinateSpace: String? = nil
    /// The controls' frame in `coordinateSpace`.
    var onFrame: (CGRect) -> Void = { _ in }
    var onHide: () -> Void = {}
    var canClose: Bool
    var canSplit: Bool
    var onClose: () -> Void
    var onSplit: (PaneAxis) -> Void
    var onExtract: () -> Void
    var onKind: (DetailMode) -> Void
    var onTool: (SeeTool) -> Void = { _ in }
    var reorderSpace: UUID?
    var onDragTo: (CGPoint) -> Void
    var onDropAt: (CGPoint) -> Void
    var onDragReset: () -> Void

    /// SEE_SHOW_PANE_HANDLES=1 keeps handles visible (screenshots, debugging).
    private static let pinned = ProcessInfo.processInfo.environment["SEE_SHOW_PANE_HANDLES"] != nil
    @State private var revealed = PaneHandle.pinned
    @State private var overControls = false
    @State private var overLights = PaneHandle.pinned
    @State private var pending: Task<Void, Never>?
    @GestureState private var dragging = false

    var body: some View {
        HStack(spacing: 6) {
            HStack(spacing: 7) {
                light(0, color: .red, glyph: "xmark", enabled: canClose, help: "Close Pane (⌥⌘W)", action: onClose)
                light(1, color: .yellow, glyph: "rectangle.split.2x1",
                      enabled: canSplit, help: canSplit ? "Split Right (⌘\\) · ⌥-click: Split Down (⇧⌘\\)" : "Maximum split depth reached") {
                    onSplit(NSEvent.modifierFlags.contains(.option) ? .vertical : .horizontal)
                }
                .contextMenu {
                    Button("Split Right", systemImage: "rectangle.split.2x1") { onSplit(.horizontal) }
                    Button("Split Down", systemImage: "rectangle.split.1x2") { onSplit(.vertical) }
                }
                light(2, color: .green, glyph: "arrow.up.left.and.arrow.down.right", enabled: true,
                      help: "Move Pane to New Window (⌥⌘N)", action: onExtract)
                light(3, color: .gray, glyph: "eye.slash", enabled: true,
                      help: "Hide These Controls Until the Pointer Leaves", action: hide)
            }
            .padding(.horizontal, 7).padding(.vertical, 5)
            .background(HandleBackground())
            .contentShape(Capsule())
            .highPriorityGesture(reorderGesture, isEnabled: reorderSpace != nil)
            .onChange(of: dragging) { _, active in
                if !active { onDragReset() }
                schedule()
            }
            .onHover { h in withAnimation(.easeOut(duration: 0.12)) { overLights = h } }
            .scaleEffect(revealed ? 1 : 0.6, anchor: .leading)
            .opacity(revealed ? 1 : 0)

            Menu {
                Picker("View", selection: Binding<DetailMode?>(get: { tool == nil ? kind : nil }, set: { $0.map(onKind) })) {
                    ForEach(DetailMode.allCases) { m in Label(m.title, systemImage: m.symbol).tag(Optional(m)) }
                }
                .pickerStyle(.inline)
                Picker("Tools", selection: Binding<SeeTool?>(get: { tool }, set: { $0.map(onTool) })) {
                    ForEach(SeeTool.allCases) { t in Label(t.title, systemImage: t.symbol).tag(Optional(t)) }
                }
                .pickerStyle(.inline)
            } label: {
                Label(tool?.title ?? kind.title, systemImage: tool?.symbol ?? kind.symbol)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.primary)
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.visible)
            .fixedSize()
            .padding(.horizontal, 9).padding(.vertical, 4)
            .background(HandleBackground())
            .opacity(revealed ? 1 : 0)
            .offset(x: revealed ? 0 : -12)
            .animation(.spring(response: 0.34, dampingFraction: 0.72).delay(revealed ? 0.1 : 0), value: revealed)
        }
        .onHover { h in overControls = h; schedule() }
        .frame(height: PaneHandleInset.height)
        .onGeometryChange(for: CGRect.self) { proxy in
            proxy.frame(in: coordinateSpace.map { .named($0) } ?? .local)
        } action: { onFrame($0) }
        .padding(.leading, inset.leading).padding(.top, inset.top)
        .animation(.spring(response: 0.3, dampingFraction: 0.7), value: revealed)
        .allowsHitTesting(revealed || dragging)
        .onChange(of: cornerHovered) { schedule() }
        .onChange(of: suppressed) { schedule() }
    }

    /// Hide now; the pane keeps the handle down until the pointer has left it.
    private func hide() {
        guard !Self.pinned else { return }
        pending?.cancel()
        onHide()
        // Hit testing goes off with the reveal, so no hover exit will arrive to clear these.
        overControls = false
        overLights = false
        revealed = false
    }

    private var reorderGesture: some Gesture {
        DragGesture(minimumDistance: 6, coordinateSpace: reorderSpace.map { .named($0) } ?? .local)
            .updating($dragging) { _, active, _ in active = true }
            .onChanged { onDragTo($0.location) }
            .onEnded { onDropAt($0.location) }
    }

    /// Reveal after a short dwell in the corner (so passing pointers and text selection near
    /// the corner don't trigger it); hide after a grace period once the pointer leaves.
    private func schedule() {
        guard !Self.pinned else { return }
        pending?.cancel()
        let want = wanted
        guard want != revealed else { return }
        pending = Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(want ? 220 : 420))
            guard !Task.isCancelled, wanted == want else { return }
            revealed = want
            if !want { overLights = false }
        }
    }

    private var wanted: Bool { dragging || (!suppressed && (cornerHovered || overControls)) }

    private func light(_ index: Int, color: Color, glyph: String, enabled: Bool, help: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            ZStack {
                Circle().fill(enabled ? color.gradient : Color.gray.opacity(0.35).gradient)
                Circle().strokeBorder(.black.opacity(0.18), lineWidth: 0.5)
                Image(systemName: glyph)
                    .font(.system(size: 6.5, weight: .heavy))
                    .foregroundStyle(.black.opacity(0.6))
                    .opacity(overLights && enabled ? 1 : 0)
                    .scaleEffect(overLights ? 1 : 0.4)
            }
            .frame(width: 12, height: 12)
            .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .disabled(!enabled)
        .help(help)
        .scaleEffect(revealed ? 1 : 0.2)
        .opacity(revealed ? 1 : 0)
        .animation(.spring(response: 0.32, dampingFraction: 0.6).delay(revealed ? Double(index) * 0.045 : Double(3 - index) * 0.025), value: revealed)
        .animation(.easeOut(duration: 0.12), value: overLights)
    }
}

/// Opaque-enough capsule so the handle stays legible over code (plain glass let the text
/// behind it bleed through).
private struct HandleBackground: View {
    var body: some View {
        Capsule()
            .fill(.thickMaterial)
            .overlay(Capsule().fill(Color(nsColor: .windowBackgroundColor).opacity(0.55)))
            .overlay(Capsule().strokeBorder(Color(nsColor: .separatorColor), lineWidth: 0.5))
            .shadow(color: .black.opacity(0.22), radius: 6, y: 2)
    }
}

/// Content of an extracted pane window.
struct PaneWindowRoot: View {
    var model: DocumentModel
    var layout: PaneLayout
    var closeWindow: () -> Void
    @Environment(\.appearsActive) private var appearsActive

    var body: some View {
        PaneTreeView(model: model, layout: layout, isMainWindow: false, closeWindow: closeWindow)
            .frame(minWidth: 320, minHeight: 220)
            .ignoresSafeArea(.container, edges: .top)
            .focusedSceneValue(\.documentModel, model)
            .onChange(of: appearsActive, initial: true) { _, active in
                if active { AppModel.shared.activeDocument = model; model.activeLayout = layout }
            }
            .onDisappear { model.layoutClosed(layout) }
    }
}
