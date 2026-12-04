import SwiftUI
import AppKit
import UniformTypeIdentifiers

/// The window shown when See has no windows and the user clicks its Dock icon: open a binary,
/// pick a recent one, or drop a file on it. It closes itself once a document opens.
@MainActor
final class StartWindowController: NSWindowController, NSWindowDelegate {
    static let shared = StartWindowController()

    private var observer: NSObjectProtocol?

    private init() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 640, height: 400),
            styleMask: [.titled, .closable, .fullSizeContentView],
            backing: .buffered, defer: false)
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.isMovableByWindowBackground = true
        window.isReleasedWhenClosed = false
        window.title = "See"  // hidden; named for the Window menu and UI scripts
        super.init(window: window)
        window.delegate = self
        let hosting = NSHostingController(rootView: StartView(close: { [weak self] in self?.close() }))
        hosting.sizingOptions = []  // the view fills the full-size content area; don't add the title bar inset
        window.contentViewController = hosting
        window.setContentSize(NSSize(width: 640, height: 400))
    }

    required init?(coder: NSCoder) { fatalError("not used") }

    func present() {
        guard let window else { return }
        if !window.isVisible { window.center() }
        showWindow(nil)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate()
        if observer == nil {
            // A document window becoming key (opened from here, the menu or Finder) dismisses the start page.
            observer = NotificationCenter.default.addObserver(
                forName: NSWindow.didBecomeKeyNotification, object: nil, queue: .main
            ) { [weak self] note in
                let key = ObjectIdentifier(note.object as AnyObject)
                MainActor.assumeIsolated {
                    guard let self, let w = NSApp.windows.first(where: { ObjectIdentifier($0) == key }), w !== self.window,
                          w.windowController?.document != nil else { return }
                    self.close()
                }
            }
        }
    }

    func windowWillClose(_ notification: Notification) {
        if let observer { NotificationCenter.default.removeObserver(observer) }
        observer = nil
    }
}

private struct StartView: View {
    let close: () -> Void
    @State private var recents: [URL] = NSDocumentController.shared.recentDocumentURLs
    @State private var targeted = false

    var body: some View {
        HStack(spacing: 0) {
            VStack(spacing: 14) {
                Spacer()
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable().frame(width: 112, height: 112)
                Text("See").font(.largeTitle.weight(.semibold))
                Text(verbatim: Self.revision)
                    .textSelection(.enabled)
                    .font(.callout).foregroundStyle(.secondary)
                Spacer()
                Button {
                    NSDocumentController.shared.openDocument(nil)
                } label: {
                    Label("Open Binary…", systemImage: "folder").frame(maxWidth: .infinity)
                }
                .controlSize(.large)
                .buttonStyle(.borderedProminent)
                .keyboardShortcut("o")
                Text("or drop a file here").font(.caption).foregroundStyle(.secondary)
            }
            .padding(28)
            .frame(width: 280)
            .frame(maxHeight: .infinity)
            .background(targeted ? Color.accentColor.opacity(0.12) : .clear)

            Divider()

            recentList
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .ignoresSafeArea()
        .dropDestination(for: URL.self) { urls, _ in
            for url in urls where url.isFileURL { open(url) }
            return !urls.isEmpty
        } isTargeted: { targeted = $0 }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            recents = NSDocumentController.shared.recentDocumentURLs
        }
    }

    /// `main(70038c9f, release)`: branch and commit stamped into Info.plist at build time
    /// (a trailing `+` marks uncommitted changes), then the build configuration.
    static var revision: String {
        let info = Bundle.main.infoDictionary ?? [:]
        let branch = info["SeeGitBranch"] as? String ?? "unknown"
        let commit = info["SeeGitCommit"] as? String ?? "unknown"
        #if DEBUG
        let config = "debug"
        #else
        let config = "release"
        #endif
        return "\(branch)(\(commit), \(config))"
    }

    @ViewBuilder private var recentList: some View {
        if recents.isEmpty {
            ContentUnavailableView("No Recent Binaries", systemImage: "clock",
                                   description: Text("Binaries you open appear here."))
        } else {
            VStack(alignment: .leading, spacing: 0) {
                Text("Recent").font(.headline).foregroundStyle(.secondary)
                    .padding(.horizontal, 16).padding(.top, 36).padding(.bottom, 6)
                List(recents, id: \.self) { url in
                    Button { open(url) } label: { RecentRow(url: url) }
                        .buttonStyle(.plain)
                        .contextMenu {
                            Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([url]) }
                        }
                }
                .listStyle(.sidebar)
                .scrollContentBackground(.hidden)
            }
        }
    }

    private func open(_ url: URL) {
        NSDocumentController.shared.openDocument(withContentsOf: url, display: true) { doc, _, error in
            if let error { NSApp.presentError(error) } else if doc != nil { close() }
        }
    }
}

private struct RecentRow: View {
    let url: URL

    var body: some View {
        HStack(spacing: 10) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: url.path))
                .resizable().frame(width: 28, height: 28)
            VStack(alignment: .leading, spacing: 1) {
                Text(url.lastPathComponent).lineLimit(1)
                Text(url.deletingLastPathComponent().path.replacingOccurrences(of: NSHomeDirectory(), with: "~"))
                    .font(.caption).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle)
            }
        }
        .padding(.vertical, 3)
        .contentShape(Rectangle())
    }
}
