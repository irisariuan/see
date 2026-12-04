import AppKit
import SwiftUI
import SeeLoaders
import SeeSimilarity
import SeeTools


/// Developer hook: SEE_UI_SCRIPT=<file> runs a small line script against the running app, so
/// UI can be exercised and captured without Screen Recording or Accessibility permission (the
/// accessibility tree is walked in-process). One command per line, `#` starts a comment:
///
///     wait 3                       sleep
///     open /bin/ls                 open a document
///     goto _main                   resolve and go to a symbol or address in the front document
///     tool scanners                open a tool window (SeeTool raw value)
///     pane scanners                open a tool as a pane in the front document
///     about [egg]                  open the About window (egg: with its easter egg out)
///     panes                        print every pane window's panes in screen points (top-left origin)
///     menu File/Export Analysis…   perform a main-menu item by its title path
///     press Run                    press the first button whose title/label contains the text
///     type Pattern=foo             set the value of the text field whose label/placeholder contains "Pattern"
///     appearance dark|light        switch the app appearance
///     snap <name>                  write <SEE_UI_SNAPDIR>/<name>.png for the key window, plus one per sheet
///     dump                         print the key window's accessibility texts to stderr
///     quit
@MainActor
public enum UIScript {
    public static func startIfRequested() {
        guard let path = ProcessInfo.processInfo.environment["SEE_UI_SCRIPT"],
              let text = try? String(contentsOfFile: path, encoding: .utf8) else { return }
        let lines = text.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
        Task { @MainActor in
            NSApp.activate(ignoringOtherApps: true)
            for line in lines {
                log("> \(line)")
                await run(line)
            }
        }
    }

    private static func log(_ s: String) { FileHandle.standardError.write(Data("UISCRIPT \(s)\n".utf8)) }

    private static var frontModel: DocumentModel? {
        (NSDocumentController.shared.currentDocument as? SeeDocument)?.model
            ?? NSApp.orderedWindows.lazy.compactMap { w in
                NSDocumentController.shared.documents.first { $0.windowControllers.contains { $0.window === w } } as? SeeDocument
            }.first?.model
            ?? NSDocumentController.shared.documents.compactMap { ($0 as? SeeDocument)?.model }.first
    }

    private static var pinnedTitle: String?
    private static var teamServer: TeamServer?

    private static var targetWindow: NSWindow? {
        // `win =title` matches the whole title; `win title` any window whose title contains it.
        if let t = pinnedTitle, let w = NSApp.windows.first(where: { w in
            w.isVisible && (t.hasPrefix("=") ? w.title == t.dropFirst() : w.title.localizedCaseInsensitiveContains(t))
        }) { return w }
        return NSApp.orderedWindows.first { $0.isVisible && !$0.title.isEmpty && $0.sheetParent == nil } ?? NSApp.keyWindow
    }

    private static func run(_ line: String) async {
        let (cmd, arg) = line.firstIndex(of: " ").map { (String(line[..<$0]), String(line[line.index(after: $0)...])) } ?? (line, "")
        switch cmd {
        case "wait":
            try? await Task.sleep(for: .seconds(Double(arg) ?? 1))
        case "open":
            NSDocumentController.shared.openDocument(withContentsOf: URL(fileURLWithPath: arg), display: true) { _, _, e in
                if let e { log("open failed: \(e.localizedDescription)") }
            }
        case "openas":
            LanguagePicker.present(for: URL(fileURLWithPath: arg))
        case "exportanalysis":
            // exportanalysis PATH — what File ▸ Export Analysis… runs after its save panel.
            let url = URL(fileURLWithPath: arg)
            guard let m = frontModel, let f = InteropFormat.exportFormat(forExtension: url.pathExtension) else { return log("export: bad \(arg)") }
            do { log("EXPORT \(try Interop.exportAnalysis(m.program, to: url, format: f))") } catch { log("EXPORT failed \(error)") }
        case "importanalysis":
            frontModel?.importAnalysis(from: URL(fileURLWithPath: arg))
        case "goto":
            guard let m = frontModel else { return log("no document") }
            if !(await m.goTo(text: arg)) { log("goto: no match for \(arg)") }
        case "tool":
            guard let m = frontModel, let t = SeeTool(rawValue: arg) else { return log("tool: bad \(arg)") }
            ToolWindows.show(t, for: m)
        case "pane":
            guard let m = frontModel, let t = SeeTool(rawValue: arg) else { return log("pane: bad \(arg)") }
            ToolWindows.showInDocument(t, for: m)
        case "inspector":
            // inspector — the front document's inspector in a window of its own, for `snap`
            // (the inspector column itself doesn't draw into window snapshots).
            guard let m = frontModel else { return log("inspector: no document") }
            let w = NSWindow(contentViewController: NSHostingController(rootView: InspectorView(model: m).frame(width: 340, height: 1100)))
            w.title = "Inspector Snapshot"
            w.isReleasedWhenClosed = false
            w.makeKeyAndOrderFront(nil)
        case "settool":
            // settool <tool> — show the tool in the focused pane instead of splitting.
            guard let m = frontModel, let t = SeeTool(rawValue: arg) else { return log("settool: bad \(arg)") }
            m.activeLayout.setTool(m.activeLayout.focused, t)
        case "about":
            AboutWindow.show(egg: arg == "egg")
        case "panes":
            PaneWindowDrag.shared.paneScreenRects().forEach { log($0) }
        case "menu":
            if AppModel.shared.activeDocument == nil { AppModel.shared.activeDocument = frontModel }
            if !performMenu(arg.split(separator: "/").map(String.init)) { log("menu: not found \(arg)") }
        case "press":
            visited = 0; guard let w = sheetOrKey, let e = find(in: w, role: .button, matching: arg) else { return log("press: no button \(arg)") }
            (e as? NSObject)?.accessibilityPerformAction(.press)
        case "type":
            let parts = arg.split(separator: "=", maxSplits: 1).map(String.init)
            visited = 0; guard parts.count == 2, let w = sheetOrKey,
                  let e = find(in: w, role: .textField, matching: parts[0]) as? NSObject else { return log("type: no field \(arg)") }
            e.accessibilitySetValue(parts[1], forAttribute: .value)
        case "pane":
            guard let m = frontModel, let k = DetailMode(rawValue: arg) else { return log("pane: bad \(arg)") }
            m.activeLayout.setKind(m.activeLayout.focused, k)
        case "split":
            guard let m = frontModel, let k = DetailMode(rawValue: arg) else { return log("split: bad \(arg)") }
            _ = m.activeLayout.split(m.activeLayout.focused, axis: .horizontal, kind: k)
        case "nav":
            guard let m = frontModel, let t = NavigatorTab(rawValue: arg) else { return log("nav: bad \(arg)") }
            m.showNavigator(t)
        case "symbolic":
            guard let m = frontModel, let a = m.selection else { return log("symbolic: no selection") }
            SymbolicSheet.present(arg == "values" ? .values : .findPath, at: a, model: m)
        case "win":
            pinnedTitle = arg.isEmpty ? nil : arg
            targetWindow?.makeKeyAndOrderFront(nil)
        case "winsize":
            // winsize WIDTHxHEIGHT — resize the target window, keeping its top-left corner.
            let d = arg.split(separator: "x").compactMap { Double($0) }
            guard d.count == 2, let w = targetWindow else { return log("winsize: bad \(arg)") }
            var f = w.frame
            f.origin.y += f.height - d[1]
            f.size = NSSize(width: d[0], height: d[1])
            w.setFrame(f, display: true)
        case "appearance":
            NSApp.appearance = NSAppearance(named: arg == "dark" ? .darkAqua : .aqua)
        case "snap":
            snap(arg)
        case "dump":
            // `dump TEXT` prints 300 lines from the first one containing TEXT, past long lists.
            visited = 0; if let w = sheetOrKey {
                var out: [String] = []
                collect(w, depth: 0, into: &out, limit: arg.isEmpty ? 1500 : 100_000)
                if !arg.isEmpty, let i = out.firstIndex(where: { $0.contains(arg) }) { out = Array(out[i...].prefix(300)) }
                log("DUMP \(w.title)\n" + out.joined(separator: "\n"))
            }
        case "click", "dclick":
            // click X Y — points from the window's top-left corner (title bar included).
            let n = arg.split(separator: " ").compactMap { Double($0) }
            guard n.count == 2, let w = sheetOrKey, let frameView = w.contentView?.superview else { return log("click: bad \(arg)") }
            let p = frameView.convert(NSPoint(x: n[0], y: frameView.bounds.height - n[1]), to: nil)
            for count in 1...(cmd == "dclick" ? 2 : 1) {
                for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
                    if let e = NSEvent.mouseEvent(with: type, location: p, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                                                  windowNumber: w.windowNumber, context: nil, eventNumber: 0, clickCount: count, pressure: 1) {
                        w.sendEvent(e)
                    }
                }
            }
        case "key":
            // The app may not be active when launched from a shell; menus follow the active document.
            if AppModel.shared.activeDocument == nil { AppModel.shared.activeDocument = frontModel }
            // key x cmd,opt — a key equivalent through the main menu, else to the key window.
            let parts = arg.split(separator: " ").map(String.init)
            guard let ch = parts.first else { return }
            let mods = parts.count > 1 ? parts[1] : ""
            var flags: NSEvent.ModifierFlags = []
            if mods.contains("cmd") { flags.insert(.command) }
            if mods.contains("opt") { flags.insert(.option) }
            if mods.contains("shift") { flags.insert(.shift) }
            if mods.contains("ctrl") { flags.insert(.control) }
            let chars = ch == "return" ? "\r" : ch == "esc" ? "\u{1b}" : ch
            guard let e = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: flags, timestamp: ProcessInfo.processInfo.systemUptime,
                                           windowNumber: sheetOrKey?.windowNumber ?? 0, context: nil, characters: chars,
                                           charactersIgnoringModifiers: chars, isARepeat: false, keyCode: 0) else { return }
            if NSApp.mainMenu?.performKeyEquivalent(with: e) != true { sheetOrKey?.sendEvent(e) }
        case "seg":
            func findSeg(_ v: NSView) -> (NSSegmentedControl, Int)? {
                if let s = v as? NSSegmentedControl, let i = (0..<s.segmentCount).first(where: { s.label(forSegment: $0) == arg }) { return (s, i) }
                for c in v.subviews { if let r = findSeg(c) { return r } }
                return nil
            }
            guard let v = sheetOrKey?.contentView, let (s, i) = findSeg(v) else { return log("seg: no segment \(arg)") }
            s.selectedSegment = i
            s.sendAction(s.action, to: s.target)
        case "caret", "select":
            // caret WORD / select WORD — in the first text view of the window containing WORD.
            func findText(_ v: NSView) -> NSTextView? {
                if let t = v as? NSTextView, t.string.contains(arg) { return t }
                for c in v.subviews { if let r = findText(c) { return r } }
                return nil
            }
            guard let v = sheetOrKey?.contentView, let tv = findText(v) else { return log("\(cmd): no text view with \(arg)") }
            let r = (tv.string as NSString).range(of: arg)
            tv.window?.makeFirstResponder(tv)
            tv.setSelectedRange(cmd == "caret" ? NSRange(location: r.location + 1, length: 0) : r)
            tv.scrollRangeToVisible(r)
        case "method":
            // method NAME — go to the first .NET method with that name (as the .NET navigator does).
            guard let m = frontModel, let md = m.program.image.clr,
                  let meth = md.typeDefs.lazy.flatMap({ $0.methods.compactMap { md.method($0) } }).first(where: { $0.name == arg }),
                  let a = m.program.image.managedAddress(meth) else { return log("method: no \(arg)") }
            m.go(to: a)
        case "teamserver":
            // teamserver PORT — a throwaway in-process team server; this process's clients use it.
            do {
                let store = try TeamStore(url: URL(fileURLWithPath: NSTemporaryDirectory()).appending(path: "uiscript-\(UUID().uuidString).seeteam"))
                let token = try store.addUser("uiscript")
                let server = TeamServer(store: store) { _ in }
                try await server.start(host: "127.0.0.1", port: UInt16(arg) ?? 47_123)
                teamServer = server
                setenv("SEE_TEAM_SERVER", "http://127.0.0.1:\(server.port)", 1)
                setenv("SEE_TEAM_TOKEN", token, 1)
                setenv("SEE_TEAM_ALLOW_INSECURE", "1", 1)
            } catch { log("teamserver: \(error)") }
        case "push":
            guard let m = frontModel else { return }
            m.team.push(m)
        case "pull":
            guard let m = frontModel else { return }
            m.team.pull(m)
        case "teamstate":
            guard let t = frontModel?.team else { return }
            log("TEAM busy=\(t.busy) alert=\(t.alert ?? "-") rows=\(t.rows.count) sheet=\(t.showPullSheet) configured=\(TeamState.configured)")
        case "settings":
            NSApp.sendAction(Selector(("showSettingsWindow:")), to: nil, from: nil)
        case "snapall":
            // Every visible window (SwiftUI sheets and panels are separate windows).
            let dir = ProcessInfo.processInfo.environment["SEE_UI_SNAPDIR"] ?? NSTemporaryDirectory()
            for (i, w) in NSApp.windows.filter({ $0.isVisible && $0.contentView != nil }).enumerated() { write(w, to: "\(dir)/\(arg)-\(i).png") }
        case "field":
            // field PLACEHOLDER=TEXT — type into the AppKit text/search field with that placeholder.
            let kv = arg.split(separator: "=", maxSplits: 1).map(String.init)
            func findField(_ v: NSView) -> NSTextField? {
                if let f = v as? NSTextField, f.isEditable, (f.placeholderString ?? "").localizedCaseInsensitiveContains(kv[0]) { return f }
                for c in v.subviews { if let r = findField(c) { return r } }
                return nil
            }
            guard kv.count == 2, let v = sheetOrKey?.contentView?.superview, let f = findField(v) else { return log("field: none \(arg)") }
            f.stringValue = kv[1]
            NotificationCenter.default.post(name: NSControl.textDidChangeNotification, object: f)
            f.sendAction(f.action, to: f.target)
        case "default":
            // default KEY=true|false|text — set a user default (AppStorage toggles such as hexShowTemplates).
            let kv = arg.split(separator: "=", maxSplits: 1).map(String.init)
            guard kv.count == 2 else { return log("default: bad \(arg)") }
            if let b = Bool(kv[1]) { UserDefaults.standard.set(b, forKey: kv[0]) } else { UserDefaults.standard.set(kv[1], forKey: kv[0]) }
        case "tagsheet":
            guard let m = frontModel, let f = m.selection.flatMap({ m.taggableFunction($0) }) else { return log("tagsheet: no function") }
            m.functionTagsTarget = f
        case "settags":
            guard let m = frontModel, let f = m.selection.flatMap({ m.taggableFunction($0) }) else { return log("settags: no function") }
            m.setFunctionTags(f, arg.split(separator: ",").map(String.init))
        case "deobf":
            // deobf all|none — what the pseudocode pane's Deobfuscation toggles set.
            frontModel?.deobfuscation = arg == "all" ? [.mba, .opaquePredicates, .flattening] : []
        case "backend":
            frontModel?.decompilerBackend = arg
        case "tokens":
            // tokens TEXT — the decompiler tokens of every pseudocode line containing TEXT.
            guard let d = frontModel?.decompiled else { return log("tokens: no decompilation") }
            for l in d.lines where l.tokens.map(\.text).joined().contains(arg) {
                log("TOKENS " + l.tokens.map { "\($0.kind.rawValue):\($0.text)" }.joined(separator: " "))
            }
        case "views":
            func walk(_ v: NSView, _ d: Int) {
                var t = String(describing: type(of: v))
                if let b = v as? NSButton { t += " title=\(b.title)" }
                if let s = v as? NSSegmentedControl { t += " segs=\((0..<s.segmentCount).map { s.label(forSegment: $0) ?? "" })" }
                if let f = v as? NSTextField { t += " text=\(f.stringValue.prefix(60)) ph=\(f.placeholderString ?? "")" }
                log(String(repeating: " ", count: min(d, 40)) + t)
                for s in v.subviews { walk(s, d + 1) }
            }
            if let v = sheetOrKey?.contentView { walk(v, 0) }
        case "quit":
            NSApp.terminate(nil)
        default:
            log("unknown command \(cmd)")
        }
    }

    private static var sheetOrKey: NSWindow? { targetWindow.map { $0.attachedSheet ?? $0 } }

    private static func performMenu(_ path: [String]) -> Bool {
        var menu = NSApp.mainMenu
        for (i, title) in path.enumerated() {
            guard let items = menu?.items,
                  let item = items.first(where: { $0.title == title }) ?? items.first(where: { $0.title.hasPrefix(title) }) else { return false }
            if i == path.count - 1 {
                guard let parent = item.menu, let idx = parent.items.firstIndex(of: item) else { return false }
                parent.update()
                parent.performActionForItem(at: idx)
                return true
            }
            menu = item.submenu
            menu?.update()
            if let m = menu { m.delegate?.menuNeedsUpdate?(m) }
        }
        return false
    }

    private static var visited = 0

    private static func attr(_ e: Any, _ name: NSAccessibility.Attribute) -> Any? {
        (e as? NSObject)?.accessibilityAttributeValue(name)
    }

    private static func role(_ e: Any) -> String? { attr(e, .role) as? String }

    private static func children(_ e: Any) -> [Any] {
        if let w = e as? NSWindow { return w.contentView.map { [$0] } ?? [] }
        if let v = e as? NSView { let c = v.accessibilityChildren() ?? []; return c.isEmpty ? v.subviews : c }
        if let c = attr(e, .children) as? [Any] { return c }
        return []
    }

    private static func texts(_ e: Any) -> [String] {
        let names: [NSAccessibility.Attribute] = [.title, .description, .placeholderValue, .value, .help]
        return names.compactMap { attr(e, $0) as? String }.filter { !$0.isEmpty }
    }

    private static func find(in root: Any, role want: NSAccessibility.Role, matching text: String, depth: Int = 0) -> Any? {
        visited += 1; if depth > 40 || visited > 20000 { return nil }
        if role(root) == want.rawValue,
           texts(root).contains(where: { $0.localizedCaseInsensitiveContains(text) }) { return root }
        for c in children(root) { if let f = find(in: c, role: want, matching: text, depth: depth + 1) { return f } }
        return nil
    }

    private static func collect(_ e: Any, depth: Int, into out: inout [String], limit: Int = 1500) {
        visited += 1; if depth > 40 || out.count > limit || visited > limit * 14 { return }
        let t = texts(e)
        if !t.isEmpty {
            out.append(String(repeating: " ", count: min(depth, 30)) + "[\(role(e) ?? "?")] " + t.joined(separator: " | ").prefix(200))
        }
        for c in children(e) { collect(c, depth: depth + 1, into: &out, limit: limit) }
    }

    private static func snap(_ name: String) {
        let dir = ProcessInfo.processInfo.environment["SEE_UI_SNAPDIR"] ?? NSTemporaryDirectory()
        guard let w = targetWindow else { return log("snap: no window") }
        write(w, to: "\(dir)/\(name).png")
        if let s = w.attachedSheet { write(s, to: "\(dir)/\(name)-sheet.png") }
    }

    private static func write(_ w: NSWindow, to path: String) {
        guard let view = w.contentView?.superview ?? w.contentView,
              let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return log("snap: no view") }
        view.cacheDisplay(in: view.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
        log("wrote \(path)")
    }
}
