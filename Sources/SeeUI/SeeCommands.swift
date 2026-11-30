public import SwiftUI
import AppKit

extension AppModel {
    /// The key window's document (set by DocumentRootView when its window becomes active).
    public var activeDocument: DocumentModel? {
        get { activeDocumentBox.model }
        set { activeDocumentBox.model = newValue }
    }
}

final class ActiveDocumentBox {
    weak var model: DocumentModel?
}

/// Menu bar commands. Undo/redo go to the program's edit stack, which is shared with agents
/// attached over MCP.
public struct SeeCommands: Commands {
    @FocusedValue(\.documentModel) private var focused
    @AppStorage("showCodeLineNumbers") private var showCodeLineNumbers = false
    private var doc: DocumentModel? { focused ?? AppModel.shared.activeDocument }

    public init() {}

    public var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("Open…") { NSDocumentController.shared.openDocument(nil) }
                .keyboardShortcut("o")
        }
        CommandGroup(replacing: .undoRedo) {
            Button("Undo") { doc?.undo() }.keyboardShortcut("z").disabled(doc?.canUndo != true)
            Button("Redo") { doc?.redo() }.keyboardShortcut("z", modifiers: [.command, .shift]).disabled(doc?.canRedo != true)
        }
        CommandGroup(after: .toolbar) {
            ForEach(Array(DetailMode.allCases.enumerated()), id: \.offset) { i, m in
                Button(m.title) { doc?.mode = m }
                    .keyboardShortcut(KeyEquivalent(Character("\(i + 1)")))
            }
            Toggle("Show Line Numbers", isOn: $showCodeLineNumbers)
            Divider()
            Button("Split Right") { if let l = doc?.activeLayout { l.split(l.focused, axis: .horizontal) } }
                .keyboardShortcut("\\")
            Button("Split Down") { if let l = doc?.activeLayout { l.split(l.focused, axis: .vertical) } }
                .keyboardShortcut("\\", modifiers: [.command, .shift])
            Button("Close Pane") { if let l = doc?.activeLayout { l.close(l.focused) } }
                .keyboardShortcut("w", modifiers: [.command, .option])
            Button("Move Pane to New Window") { if let d = doc { d.extract(d.activeLayout.focused, from: d.activeLayout) } }
                .keyboardShortcut("n", modifiers: [.command, .option])
            Divider()
            Button("Toggle Inspector") { doc?.showInspector.toggle() }.keyboardShortcut("i", modifiers: [.command, .option])
        }
        CommandMenu("Navigate") {
            Button("Back") { doc?.goBack() }.keyboardShortcut("[").disabled(doc?.canGoBack != true)
            Button("Forward") { doc?.goForward() }.keyboardShortcut("]").disabled(doc?.canGoForward != true)
            Divider()
            Button("Go to Address or Symbol…") { doc?.showGoTo = true }.keyboardShortcut("l")
            Button("Go to Entry Point") { doc?.goToEntry() }.keyboardShortcut("e", modifiers: [.command, .shift])
        }
        CommandMenu("Tools") {
            ForEach(SeeTool.allCases) { t in
                Button(t.title, systemImage: t.symbol) { if let d = doc { ToolWindows.showInDocument(t, for: d) } }
                    .keyboardShortcut(t.key, modifiers: [.command, .option])
                    .disabled(doc == nil)
            }
        }
        CommandMenu("Annotate") {
            Button("Rename…") { if let a = doc?.selection { doc?.renameTarget = doc?.program.function(at: a) != nil ? a : (doc?.program.function(containing: a)?.address ?? a) } }
                .keyboardShortcut("r", modifiers: [.command, .shift])
            Button("Comment…") { doc?.commentTarget = doc?.selection }.keyboardShortcut(";")
            Button("Toggle Bookmark") { if let a = doc?.selection { doc?.toggleBookmark(a) } }.keyboardShortcut("d")
            Button("Edit Bookmark…") { doc?.bookmarkTarget = doc?.selection }.keyboardShortcut("d", modifiers: [.command, .shift])
        }
    }
}
