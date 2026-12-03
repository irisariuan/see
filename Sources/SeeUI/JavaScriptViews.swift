import SwiftUI
import AppKit
import SeeJS
import SeeDecompiler

/// The JavaScript window: module navigator (files and recovered bundle modules, symbols, IPC),
/// highlighted code (beautified by default) with clickable identifiers, and an xref panel.
struct JavaScriptWindowRoot: View {
    @State var model: JSWindowModel

    var body: some View {
        NavigationSplitView {
            JSNavigator(model: model)
                .navigationSplitViewColumnWidth(min: 220, ideal: 300, max: 520)
        } detail: {
            VSplitView {
                ZStack(alignment: .topTrailing) {
                    JSCodeView(model: model)
                    if model.loading { ProgressView().controlSize(.small).padding(8) }
                }
                .frame(minHeight: 200)
                if let x = model.xrefs { JSXRefPanel(model: model, xrefs: x).frame(minHeight: 90, idealHeight: 180) }
            }
            .navigationTitle(model.title)
            .navigationSubtitle(model.display?.title ?? model.status)
            .toolbar {
                ToolbarItem {
                    Toggle(isOn: $model.beautify) { Label("Beautify", systemImage: "text.alignleft") }
                        .help("Reformat minified code")
                }
            }
        }
    }
}

// MARK: Navigator

struct JSNavigator: View {
    @Bindable var model: JSWindowModel

    var body: some View {
        VStack(spacing: 0) {
            Picker("", selection: $model.mode) {
                ForEach(JSWindowModel.NavigatorMode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(8)
            TextField("Filter", text: $model.filter)
                .textFieldStyle(.roundedBorder)
                .padding(.horizontal, 8)
                .padding(.bottom, 6)
            switch model.mode {
            case .modules: modules
            case .symbols: symbols
            case .ipc: ipc
            }
            Text(model.status).font(.caption).foregroundStyle(.secondary).lineLimit(2).padding(6)
        }
    }

    func matches(_ s: String) -> Bool { model.filter.isEmpty || s.localizedCaseInsensitiveContains(model.filter) }

    var modules: some View {
        List(selection: Binding(get: { model.selection }, set: { if let s = $0 { model.select(s) } })) {
            ForEach(model.project.files, id: \.path) { f in
                let subs = f.modules.dropFirst().filter { matches($0.name) || matches($0.id) }
                if matches(f.path) || !subs.isEmpty {
                    if subs.isEmpty {
                        fileRow(f).tag(JSWindowModel.Selection.file(f.path))
                    } else {
                        DisclosureGroup {
                            ForEach(subs, id: \.id) { m in
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(m.name).lineLimit(1).truncationMode(.middle)
                                    Text("\(m.key ?? "") · \(m.dependencies.count) deps · \(m.exports.count) exports").font(.caption2).foregroundStyle(.secondary)
                                }
                                .tag(JSWindowModel.Selection.module(m.id))
                            }
                        } label: {
                            fileRow(f).tag(JSWindowModel.Selection.file(f.path))
                        }
                    }
                }
            }
        }
        .listStyle(.sidebar)
    }

    func fileRow(_ f: JSFile) -> some View {
        HStack {
            Image(systemName: f.format.isBundle ? "shippingbox" : "doc.text")
            VStack(alignment: .leading, spacing: 1) {
                Text(f.path).lineLimit(1).truncationMode(.head)
                Text("\(f.format.rawValue) · \(ByteCountFormatter.string(fromByteCount: Int64(f.size), countStyle: .file))\(f.sourceMap != nil ? " · source map" : "")\(f.parse.errors.isEmpty ? "" : " · \(f.parse.errors.count) errors")")
                    .font(.caption2).foregroundStyle(.secondary)
            }
        }
    }

    var symbols: some View {
        List(model.symbols.filter { matches($0.name) }, id: \.offset) { s in
            Button {
                model.show(file: s.file, offset: s.offset)
            } label: {
                HStack {
                    Image(systemName: s.kind == .class ? "c.square" : s.kind == .method ? "m.square" : "f.square")
                    VStack(alignment: .leading, spacing: 1) {
                        Text(s.name).lineLimit(1)
                        Text("line \(s.line)\(s.originalName.map { " · was \($0)" } ?? "")\(s.detail.map { " · \($0)" } ?? "")")
                            .font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
            }
            .buttonStyle(.plain)
        }
        .listStyle(.sidebar)
    }

    var ipc: some View {
        let map = model.ipc
        return List {
            Section("Channels") {
                ForEach(map.channels.filter { matches($0.channel) }, id: \.channel) { c in
                    DisclosureGroup {
                        ForEach(Array((c.handlers + c.callers).enumerated()), id: \.offset) { _, e in endpointRow(e) }
                    } label: {
                        HStack {
                            Image(systemName: c.linked ? "link" : "exclamationmark.triangle").foregroundStyle(c.linked ? Color.secondary : Color.orange)
                            Text(c.channel).lineLimit(1)
                            Spacer()
                            Text(c.directions.joined(separator: " ")).font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            if !map.exposed.isEmpty {
                Section("Exposed APIs") {
                    ForEach(Array(map.exposed.enumerated()), id: \.offset) { _, x in
                        Button { model.show(file: x.location.file, offset: x.location.offset) } label: {
                            VStack(alignment: .leading) {
                                Text("window.\(x.key)")
                                Text(x.members.map(\.name).joined(separator: ", ")).font(.caption2).foregroundStyle(.secondary).lineLimit(2)
                            }
                        }.buttonStyle(.plain)
                    }
                }
            }
            Section("Sinks") {
                ForEach(Array(map.sinks.filter { matches($0.kind) || matches($0.message) }.enumerated()), id: \.offset) { _, s in
                    Button { model.show(file: s.location.file, offset: s.location.offset, end: s.location.end) } label: {
                        HStack(alignment: .top) {
                            Circle().fill(s.severity == "high" ? Color.red : s.severity == "medium" ? Color.orange : Color.yellow).frame(width: 8, height: 8).padding(.top, 4)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(s.message).lineLimit(2)
                                Text("\(s.location.file):\(s.location.line)").font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                    }.buttonStyle(.plain)
                }
            }
        }
        .listStyle(.sidebar)
    }

    func endpointRow(_ e: JSIPCEndpoint) -> some View {
        Button { model.show(file: e.location.file, offset: e.location.offset, end: e.location.end) } label: {
            VStack(alignment: .leading, spacing: 1) {
                Text("\(e.api)  (\(e.process))").lineLimit(1)
                Text("\(e.location.file):\(e.location.line)\(e.target.map { " → \($0)" } ?? "")").font(.caption2).foregroundStyle(.secondary).lineLimit(1)
            }
        }
        .buttonStyle(.plain)
    }
}

// MARK: Xref panel

struct JSXRefPanel: View {
    let model: JSWindowModel
    let xrefs: JSXRefResult

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(xrefs.kind).foregroundStyle(.secondary)
                Text(xrefs.name).bold()
                Text("— \(xrefs.definitions.count) definitions, \(xrefs.references.count) uses").foregroundStyle(.secondary)
                Spacer()
                Button { model.xrefs = nil } label: { Image(systemName: "xmark") }.buttonStyle(.borderless)
            }
            .padding(6)
            Divider()
            List(Array((xrefs.definitions + xrefs.references).enumerated()), id: \.offset) { _, l in
                Button { model.show(file: l.file, offset: l.offset, end: l.end) } label: {
                    HStack {
                        Text(l.access).font(.caption).foregroundStyle(l.access == "definition" ? Color.accentColor : .secondary).frame(width: 70, alignment: .leading)
                        Text("\(l.file):\(l.line):\(l.column)").font(.caption).frame(minWidth: 140, alignment: .leading)
                        Text(l.context).font(.caption).foregroundStyle(.secondary).frame(width: 140, alignment: .leading).lineLimit(1)
                        Text(l.snippet).font(Theme.codeFont).lineLimit(1)
                    }
                }
                .buttonStyle(.plain)
            }
            .listStyle(.plain)
        }
    }
}

// MARK: Code view

struct JSCodeView: NSViewRepresentable {
    let model: JSWindowModel

    final class Coordinator {
        var shownText: String?
        var revision = -1
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        let tv = JSClickTextView(frame: .zero)
        tv.isEditable = false
        tv.isSelectable = true
        tv.isRichText = true
        tv.usesFindBar = true
        tv.isIncrementalSearchingEnabled = true
        tv.textContainerInset = NSSize(width: 6, height: 6)
        tv.isHorizontallyResizable = true
        tv.isVerticallyResizable = true
        tv.autoresizingMask = [.width]
        tv.textContainer?.widthTracksTextView = false
        tv.textContainer?.containerSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        tv.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        tv.layoutManager?.allowsNonContiguousLayout = true
        scroll.documentView = tv
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let tv = scroll.documentView as? JSClickTextView else { return }
        let rev = CodeAppearance.shared.revision
        tv.onClick = { [model] offset, jump in model.clicked(displayedOffset: offset, jump: jump) }
        if let d = model.display, context.coordinator.shownText != d.text || context.coordinator.revision != rev {
            context.coordinator.shownText = d.text
            context.coordinator.revision = rev
            tv.textStorage?.setAttributedString(JSHighlighter.attributed(d.text))
            tv.scrollToBeginningOfDocument(nil)
        }
        if let r = model.reveal, let len = tv.textStorage?.length, r.location <= len {
            let range = NSRange(location: r.location, length: min(r.length, len - r.location))
            tv.setSelectedRange(range)
            tv.scrollRangeToVisible(range)
            tv.showFindIndicator(for: range)
            DispatchQueue.main.async { model.reveal = nil }
        }
    }
}

final class JSClickTextView: NSTextView {
    var onClick: ((Int, Bool) -> Void)?

    override func mouseDown(with event: NSEvent) {
        super.mouseDown(with: event)
        guard event.clickCount == 1 else { return }
        let p = convert(event.locationInWindow, from: nil)
        let i = characterIndexForInsertion(at: p)
        guard i >= 0, i < (textStorage?.length ?? 0) else { return }
        onClick?(i, event.modifierFlags.contains(.command))
    }
}

/// Syntax colours from the shared code palette.
enum JSHighlighter {
    static let keywords: Set<String> = ["break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete", "do", "else",
                                        "export", "extends", "finally", "for", "function", "if", "import", "in", "instanceof", "new", "return",
                                        "super", "switch", "this", "throw", "try", "typeof", "var", "void", "while", "with", "yield", "let",
                                        "static", "async", "await", "of", "null", "true", "false", "undefined", "get", "set", "from", "as"]

    static func attributed(_ text: String) -> NSAttributedString {
        let s = NSMutableAttributedString(string: text, attributes: [.font: Theme.nsCodeFont, .foregroundColor: Theme.nsColor(.text)])
        let bytes = Array(text.utf8)
        // Highlighting cost grows with size; very large texts stay plain beyond this.
        guard bytes.count <= 8 << 20 else { return s }
        let (tokens, comments) = JSLexer.tokenize(bytes)
        let ascii = !bytes.contains { $0 >= 0x80 }
        var u16Of: [Int32] = []
        if !ascii {
            u16Of = [Int32](repeating: 0, count: bytes.count + 1)
            var u: Int32 = 0, i = 0
            while i < bytes.count {
                let c = bytes[i]
                let len = c < 0x80 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4
                for k in 0..<len where i + k <= bytes.count { u16Of[i + k] = u }
                u += len == 4 ? 2 : 1
                i += len
            }
            u16Of[bytes.count] = u
        }
        func range(_ a: Int, _ b: Int) -> NSRange {
            if ascii { return NSRange(location: a, length: b - a) }
            let x = Int(u16Of[min(a, bytes.count)]), y = Int(u16Of[min(b, bytes.count)])
            return NSRange(location: x, length: y - x)
        }
        s.beginEditing()
        for (i, t) in tokens.enumerated() {
            let kind: CodeTokenKind?
            switch t.kind {
            case .string, .template, .regex: kind = .constant
            case .number, .bigint: kind = .constant
            case .privateName: kind = .field
            case .name:
                let prev = i > 0 ? tokens[i - 1] : nil
                let next = i + 1 < tokens.count ? tokens[i + 1] : nil
                if keywords.contains(t.value), !(prev?.isPunct(".") ?? false) { kind = .keyword }
                else if next?.isPunct("(") == true { kind = .function }
                else if prev?.isPunct(".") == true || prev?.isPunct("?.") == true { kind = .field }
                else if let f = t.value.unicodeScalars.first, CharacterSet.uppercaseLetters.contains(f) { kind = .type }
                else { kind = nil }
            default: kind = nil
            }
            if let k = kind { s.addAttribute(.foregroundColor, value: Theme.nsColor(k), range: range(t.start, t.end)) }
        }
        for c in comments { s.addAttribute(.foregroundColor, value: Theme.nsColor(.comment), range: range(c.start, c.end)) }
        s.endEditing()
        return s
    }
}

/// Windows for JavaScript projects opened from the File menu (folders) or as documents (files).
enum JavaScriptWindows {
    static var open: [NSWindowController] = []

    static func controller(_ project: JSProject, title: String) -> NSWindowController {
        let model = JSWindowModel(project: project, title: title)
        let host = NSHostingController(rootView: JavaScriptWindowRoot(model: model))
        let window = NSWindow(contentViewController: host)
        window.setContentSize(NSSize(width: 1280, height: 820))
        window.styleMask.insert(.fullSizeContentView)
        window.toolbarStyle = .unified
        window.title = title
        window.subtitle = "JavaScript"
        window.tabbingMode = .preferred
        return NSWindowController(window: window)
    }

    /// Choose a JavaScript file or folder (an unpacked Electron app) and open it.
    static func choose() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        panel.message = "Choose a JavaScript file or a folder (for example an Electron app's resources/app)."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        openPath(url.path)
    }

    static func openPath(_ path: String) {
        Task {
            let provider: any JSFileProvider
            do { provider = try JSProviderRegistry.provider(for: path) } catch {
                NSAlert(error: error).runModal()
                return
            }
            let p = await JSProject.load(provider)
            guard !p.files.isEmpty else {
                let a = NSAlert()
                a.messageText = "No JavaScript files in “\((path as NSString).lastPathComponent)”."
                a.runModal()
                return
            }
            let wc = controller(p, title: (path as NSString).lastPathComponent)
            open.append(wc)
            NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: wc.window, queue: .main) { _ in
                MainActor.assumeIsolated { open.removeAll { $0 === wc } }
            }
            wc.showWindow(nil)
        }
    }

    /// Files a JavaScript window opens instead of the binary loader.
    nonisolated static func handles(_ url: URL) -> Bool {
        ["js", "mjs", "cjs", "jsx"].contains(url.pathExtension.lowercased())
    }
}
