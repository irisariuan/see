import AppKit
import SeeCore

enum CodeToolsMenu {
    static func at(_ address: Address, in model: DocumentModel) -> NSMenuItem {
        let item = NSMenuItem(title: L("Code Tools"), action: nil, keyEquivalent: "")
        let submenu = NSMenu()
        let title: String.LocalizationValue = model.codeBreakpoints.contains(address) ? "Remove Breakpoint" : "Set Breakpoint"
        submenu.addItem(ClosureMenuItem(title) { [weak model] in model?.toggleCodeBreakpoint(at: address) })
        submenu.addItem(.separator())
        submenu.addItem(ClosureMenuItem("Emulate From Here") { [weak model] in model?.showEmulator(from: address) })
        submenu.addItem(ClosureMenuItem("Open Debugger at Address") { [weak model] in
            model?.debugBreakText = address.hex
            open(.debugger, at: address, in: model)
        })
        submenu.addItem(ClosureMenuItem("Patch at Address") { [weak model] in
            model?.patchAddressText = address.hex
            open(.patches, at: address, in: model)
        })
        submenu.addItem(ClosureMenuItem("Show Debug Info") { [weak model] in open(.debugInfo, at: address, in: model) })
        item.submenu = submenu
        return item
    }

    private static func open(_ tool: SeeTool, at address: Address, in model: DocumentModel?) {
        guard let model else { return }
        model.go(to: address)
        ToolWindows.showInDocument(tool, for: model)
    }
}
