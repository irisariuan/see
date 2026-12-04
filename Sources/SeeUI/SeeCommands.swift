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
    @AppStorage("showSourceLines") private var showSourceLines = false
    @AppStorage(NavigationBand.visibilityKey) private var showNavigationBand = true
    @AppStorage("graph.showOverview") private var showGraphOverview = false
    private var doc: DocumentModel? { focused ?? AppModel.shared.activeDocument }

    public init() {}

    public var body: some Commands {
        CommandGroup(replacing: .appInfo) {
            Button("About See") { AboutWindow.show() }
        }
        CommandGroup(replacing: .newItem) {
            Button("Open…") { NSDocumentController.shared.openDocument(nil) }
                .keyboardShortcut("o")
            Button("Open As…") { LanguagePicker.openAs() }
                .keyboardShortcut("o", modifiers: [.command, .shift])
            Button("Open JavaScript…") { JavaScriptWindows.choose() }
        }
        CommandGroup(replacing: .saveItem) {
            Button("Save Project As…") { doc?.saveProjectAs() }
                .keyboardShortcut("s", modifiers: [.command, .shift])
                .disabled(doc?.session.store == nil)
        }
        CommandGroup(after: .newItem) {
            Divider()
            // Load Symbols… takes a dSYM or DWARF file today; PDB files and C headers are routed
            // to their importers (DocumentModel.loadPDB / importCHeader).
            Button("Load Symbols…") { doc?.loadSymbols() }
                .keyboardShortcut("o", modifiers: [.command, .option])
                .disabled(doc == nil)
            Button("Apply Debug Info") { doc?.applyDebugInfo() }
                .disabled(doc?.m6.hasDebugInfo != true || doc?.m6.applyingDebugInfo == true)
            Button("Fetch Symbols from Servers") { doc?.fetchSymbols() }
                .disabled(doc == nil || doc?.m6.symbolFetch != nil)
            Button("Import C Header…") { doc?.chooseCHeader() }
                .disabled(doc == nil)
            Button("Open Core File…") { if let d = doc { PendingCoreFiles.choose(for: d) } }
                .disabled(doc == nil)
            Divider()
            Button("Import Analysis…") { doc?.chooseAnalysisImport() }
                .disabled(doc == nil)
            Button("Export Analysis…") { doc?.chooseAnalysisExport() }
                .disabled(doc == nil)
            Divider()
            Button("Export Graph…") { doc?.exportGraph() }
                .keyboardShortcut("e", modifiers: [.command, .option, .shift])
                .disabled(doc == nil)
            Menu("Export") {
                Button("C Source…") { doc?.exportCSource() }
            }
            .disabled(doc == nil)
        }
        CommandGroup(replacing: .undoRedo) {
            Button("Undo") { doc?.undo() }.keyboardShortcut("z").disabled(doc?.canUndo != true)
            Button("Redo") { doc?.redo() }.keyboardShortcut("z", modifiers: [.command, .shift]).disabled(doc?.canRedo != true)
        }
        CommandGroup(after: .pasteboard) { TeamCommands(doc: doc) }
        CommandGroup(after: .toolbar) {
            ForEach(Array(DetailMode.allCases.enumerated()), id: \.offset) { i, m in
                Button(m.title) { doc?.mode = m }
                    .keyboardShortcut(KeyEquivalent(Character("\(i + 1)")))
            }
            Toggle("Show Line Numbers", isOn: $showCodeLineNumbers)
            Toggle("Show Source Lines", isOn: $showSourceLines)
            Toggle("Show Navigation Band", isOn: $showNavigationBand)
            Toggle("Show Graph Overview", isOn: $showGraphOverview)
            Menu("Navigator") {
                ForEach(NavigatorTab.allCases) { t in
                    Button(t.title) { doc?.showNavigator(t) }
                        .keyboardShortcut(t.shortcutKey, modifiers: [.command, .control])
                }
            }
            Button("Swift Types") { doc?.showNavigator(.swift) }
                .keyboardShortcut("s", modifiers: [.command, .option])
                .disabled(doc == nil)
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
            Button("Command Palette…") { doc?.showPalette = true }.keyboardShortcut("k").disabled(doc == nil)
        }
        CommandMenu("Navigate") {
            Button("Back") { doc?.goBack() }.keyboardShortcut("[").disabled(doc?.canGoBack != true)
            Button("Forward") { doc?.goForward() }.keyboardShortcut("]").disabled(doc?.canGoForward != true)
            Divider()
            Button("Go to Address or Symbol…") { doc?.showGoTo = true }.keyboardShortcut("l")
            Button("Go to Entry Point") { doc?.goToEntry() }.keyboardShortcut("e", modifiers: [.command, .shift])
            Divider()
            Button("Show in Disassembly") { if let a = doc?.selection { doc?.revealInListing(a) } }
                .keyboardShortcut("l", modifiers: [.command, .shift])
                .disabled(doc?.selection == nil)
            Button("Show in Hex") { if let a = doc?.selection { doc?.revealInHex(a) } }
                .keyboardShortcut("h", modifiers: [.command, .shift])
                .disabled(doc?.selection == nil)
            Button("Show All References") { if let a = doc?.selection { doc?.referencesTarget = ReferencesRequest(address: a, outgoing: false) } }
                .keyboardShortcut("x", modifiers: [.command, .shift])
                .disabled(doc?.selection == nil)
            Button("Show Call Graph") { doc?.showCallGraph() }
                .keyboardShortcut("g", modifiers: [.command, .shift])
                .disabled(doc?.currentFunctionAddress == nil)
            Button("Show Proximity Browser") { doc?.showProximity() }
                .keyboardShortcut("p", modifiers: [.command, .option, .shift])
                .disabled(doc?.selection == nil)
        }
        CommandMenu("Analysis") { AnalysisCommands(doc: doc) }
        CommandMenu("Tools") {
            ForEach(SeeTool.allCases) { t in
                Button(t.title, systemImage: t.symbol) { if let d = doc { ToolWindows.showInDocument(t, for: d) } }
                    .keyboardShortcut(t.key, modifiers: [.command, .option])
                    .disabled(doc == nil)
            }
        }
        CommandMenu("Plugins") { PluginCommands(doc: doc) }
        CommandMenu("Annotate") {
            Button("Rename…") { if let a = doc?.selection { doc?.renameTarget = doc?.program.function(at: a) != nil ? a : (doc?.program.function(containing: a)?.address ?? a) } }
                .keyboardShortcut("r", modifiers: [.command, .shift])
            Button("Comment…") { doc?.commentTarget = doc?.selection }.keyboardShortcut(";")
            Button("Toggle Bookmark") { if let a = doc?.selection { doc?.toggleBookmark(a) } }.keyboardShortcut("d")
            Button("Edit Bookmark…") { doc?.bookmarkTarget = doc?.selection }.keyboardShortcut("d", modifiers: [.command, .shift])
            Divider()
            Button("Edit Type…") { if let a = doc?.selection { doc?.editDataType(at: a) } }
                .disabled(doc?.selection == nil)
            Menu("Code and Data") {
                // The listing handles the bare keys (C, D, A, U, *); these are for discoverability.
                Button("Define Code (C)") { if let a = doc?.selection { doc?.defineCode(at: a) } }
                Button("Define Function") { if let a = doc?.selection { doc?.defineCode(at: a, createFunction: true) } }
                Button("Cycle Data Size (D)") { if let a = doc?.selection { doc?.cycleDataSize(at: a) } }
                Button("Make String (A)") { if let a = doc?.selection { doc?.makeString(at: a) } }
                Button("Make Array… (*)") { if let a = doc?.selection { doc?.promptArray(at: a) } }
                Button("Set Type at Address…") { if let a = doc?.selection { doc?.setTypeAtAddress(a) } }
                Button("Undefine (U)") { if let a = doc?.selection { doc?.undefine(at: a) } }
            }
            .disabled(doc?.selection == nil)
            Button("Edit Stack Frame…") { if let d = doc, let f = d.frameFunction { d.editStackFrame(of: f) } }
                .keyboardShortcut("k", modifiers: [.control])
                .disabled(doc?.frameFunction == nil)
            Menu("Operand and Line") {
                // The listing handles the bare keys (M, T, H, R, O, -, ~); these are for discoverability.
                Button("Set Equate… (M)") { if let a = doc?.selection { doc?.promptEquate(at: a) } }
                Button("Struct Offset… (T)") { if let a = doc?.selection { doc?.promptStructOffset(at: a) } }
                Button("Show Operand as Character (R)") { if let a = doc?.selection { doc?.setOperandFormat(.char, at: a) } }
                Button("Show Operand as Offset (O)") { if let a = doc?.selection { doc?.setOperandFormat(.offset, at: a) } }
                Button("Negate Operand (-)") { if let a = doc?.selection { doc?.setOperandFormat(.negate, at: a) } }
                Button("Invert Operand (~)") { if let a = doc?.selection { doc?.setOperandFormat(.invert, at: a) } }
                Button("Default Operand Format") { if let a = doc?.selection { doc?.setOperandFormat(nil, at: a) } }
                Divider()
                Button("Repeatable Comment…") { if let a = doc?.selection { doc?.promptComment(.repeatable, at: a) } }
                Button("Pre Comment…") { if let a = doc?.selection { doc?.promptComment(.pre, at: a) } }
                Button("Post Comment…") { if let a = doc?.selection { doc?.promptComment(.post, at: a) } }
                Button("Plate Comment…") { if let a = doc?.selection { doc?.promptComment(.plate, at: a) } }
            }
            .disabled(doc?.selection == nil)
            Button("Retype Variable…") {
                guard let d = doc, let v = d.m6.selectedVariable else { return }
                d.retypeVariable(v, current: d.decompiled.flatMap { VariableSelection.declaredType(of: v.name, in: $0) } ?? "")
            }
            .keyboardShortcut("y", modifiers: [.command, .shift])
            .disabled(doc?.m6.selectedVariable == nil)
            Button("Recover Structure") {
                guard let d = doc, let v = d.m6.selectedVariable else { return }
                d.recoverStructure(function: v.function, variable: v.name)
            }
            .disabled(doc?.m6.selectedVariable == nil)
        }
    }
}
