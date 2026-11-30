import SwiftUI
import AppKit

/// Where a pane's corner handle sits. Normally a fixed spot in the pane's top-left corner; in a
/// pane that reaches under the window's traffic lights (a toolbar-less pane window, whose
/// content runs under the titlebar) it moves beside them, centred on their row, so neither
/// covers the other.
struct PaneHandleInset: Equatable {
    /// Handle height: the taller of its capsules (the view menu).
    static let height: CGFloat = 24
    /// Space between the traffic lights and the handle.
    static let gap: CGFloat = 12

    static let standard = PaneHandleInset(leading: 8, top: 6, isBesideButtons: false)

    var leading: CGFloat
    var top: CGFloat
    var isBesideButtons: Bool

    init(leading: CGFloat, top: CGFloat, isBesideButtons: Bool) {
        self.leading = leading
        self.top = top
        self.isBesideButtons = isBesideButtons
    }

    /// `pane` and `buttons` in window coordinates (top-left origin). Nil when the buttons are
    /// absent (full screen) or don't overlap the pane, as in the main window, where they sit
    /// in the toolbar above the panes.
    init?(pane: CGRect, buttons: CGRect?) {
        guard let buttons, !buttons.isEmpty, !pane.isEmpty, pane.intersects(buttons) else { return nil }
        leading = buttons.maxX - pane.minX + Self.gap
        top = max(0, buttons.midY - pane.minY - Self.height / 2)
        isBesideButtons = true
    }

    /// The hover zone that reveals the handle, in pane coordinates.
    func cornerContains(_ p: CGPoint) -> Bool {
        guard isBesideButtons else { return p.x < 30 && p.y < 22 }
        return p.x >= leading - 4 && p.x < leading + 30 && p.y < top + Self.height
    }

    /// Union of the visible standard window buttons in `window`, in window coordinates with a
    /// top-left origin; nil in native full screen, where the buttons leave the window.
    @MainActor static func buttonsFrame(in window: NSWindow) -> CGRect? {
        guard !window.styleMask.contains(.fullScreen) else { return nil }
        let frames: [CGRect] = [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton].compactMap { type in
            guard let b = window.standardWindowButton(type), b.window === window, !b.isHiddenOrHasHiddenAncestor else { return nil }
            let r = b.convert(b.bounds, to: nil)
            return CGRect(x: r.minX, y: window.frame.height - r.maxY, width: r.width, height: r.height)
        }
        return frames.dropFirst().reduce(frames.first) { $0?.union($1) }
    }
}

extension EnvironmentValues {
    /// The window's traffic-light area (see `PaneHandleInset.buttonsFrame(in:)`).
    @Entry var windowButtonsFrame: CGRect?
}

/// Reports the hosting window's traffic-light frame, and again whenever the window resizes or
/// enters or leaves full screen.
struct WindowButtonsProbe: NSViewRepresentable {
    @Binding var frame: CGRect?

    func makeNSView(context: Context) -> ProbeView {
        let v = ProbeView()
        v.onChange = { f in if frame != f { frame = f } }
        return v
    }

    func updateNSView(_ nsView: ProbeView, context: Context) {
        nsView.onChange = { f in if frame != f { frame = f } }
    }

    final class ProbeView: NSView {
        var onChange: (CGRect?) -> Void = { _ in }

        override func viewWillMove(toWindow newWindow: NSWindow?) {
            NotificationCenter.default.removeObserver(self)
            super.viewWillMove(toWindow: newWindow)
        }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let window else { return }
            // Selector-based, so they go away with the view.
            for name in [NSWindow.didResizeNotification, NSWindow.didEnterFullScreenNotification, NSWindow.didExitFullScreenNotification] {
                NotificationCenter.default.addObserver(self, selector: #selector(windowChanged), name: name, object: window)
            }
            // Entering full screen: drop the inset now, before the buttons move out.
            NotificationCenter.default.addObserver(self, selector: #selector(enteringFullScreen), name: NSWindow.willEnterFullScreenNotification, object: window)
            // After the titlebar has laid out its buttons.
            DispatchQueue.main.async { [weak self] in self?.windowChanged() }
        }

        @objc private func windowChanged() {
            guard let window else { return }
            onChange(PaneHandleInset.buttonsFrame(in: window))
        }

        @objc private func enteringFullScreen() { onChange(nil) }

        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }
}
