import SwiftUI
import AppKit
import SeeCore
import SeeAnalysis
import SeeTypes

// Manual code/data definition from the listing (IDA's C/D/A/U/*), the command palette and the
// context menu. Every action is one undoable edit on the document's edit queue; errors (a type
// that does not fit, no instruction to decode) are shown in an alert.

extension DocumentModel {
    /// Run a data-item edit on the edit queue; a thrown error is shown as an alert.
    private func dataEdit(_ title: String, _ body: @escaping @Sendable (DataItems) throws(SeeError) -> Void) {
        let program = self.program
        Task { [weak self] in
            let error = await self?.edits.perform("dataDefinition") { () -> String? in
                do throws(SeeError) { try body(DataItems.forProgram(program)) } catch { return error.message }
                return nil
            }
            if let error { self?.presentError(title, error) }
        }
    }

    /// C: disassemble from `address` (a function when `createFunction`, else a code flow).
    func defineCode(at address: Address, createFunction: Bool = false) {
        dataEdit("Cannot Define Code") { d throws(SeeError) in _ = try d.defineCode(at: address, createFunction: createFunction) }
    }

    /// D: byte → word → dword → qword → byte.
    func cycleDataSize(at address: Address) {
        dataEdit("Cannot Define Data") { d throws(SeeError) in try d.cycleSize(at: d.item(containing: address)?.address ?? address) }
    }

    /// A: a string at the address (encoding guessed from the bytes).
    func makeString(at address: Address, encoding: DataStringEncoding? = nil) {
        dataEdit("Cannot Make String") { d throws(SeeError) in try d.makeString(at: address, encoding: encoding) }
    }

    /// U: the item, function or code flow at the address becomes raw bytes again.
    func undefine(at address: Address) {
        let program = self.program
        dataEdit("Cannot Undefine") { d throws(SeeError) in
            let range: Range<Address>
            if let it = d.item(containing: address) { range = it.range }
            else if let f = program.userCodeFlow(containing: address) { range = f.entry..<(f.entry + 1) }
            else if let f = program.function(containing: address) { range = f.address..<(f.address + 1) }
            else { range = address..<(address + 1) }
            guard d.undefine(range) > 0 else { throw .notFound("nothing is defined at \(address.hex)") }
        }
    }

    /// *: ask for an element count, then make an array of the item at the address.
    func promptArray(at address: Address) {
        let program = self.program
        Task { [weak self] in
            let (current, max, element) = await Background.run("arrayDefaults") { () -> (Int, Int, String) in
                let d = DataItems.forProgram(program)
                var current = 1
                if case .value(let t)? = d.item(at: address)?.type, case .array(_, let n) = t.unqualified { current = n }
                return (current, d.maxArrayCount(at: address), d.elementType(at: address).cName(d.archive))
            }
            guard let self else { return }
            let alert = NSAlert()
            alert.messageText = L("Make Array at \(address.hex)")
            alert.informativeText = L("Array of \(element). Up to \(max) elements fit before the next item or the end of the section.")
            let field = NSTextField(string: String(current))
            field.frame = NSRect(x: 0, y: 0, width: 200, height: 24)
            alert.accessoryView = field
            alert.addButton(withTitle: L("Make Array"))
            alert.addButton(withTitle: L("Cancel"))
            alert.window.initialFirstResponder = field
            guard alert.runModal() == .alertFirstButtonReturn else { return }
            guard let count = Int(field.stringValue.trimmingCharacters(in: .whitespaces)), count >= 1 else {
                self.presentError("Cannot Make Array", "Enter a whole number of elements (1 or more).")
                return
            }
            self.dataEdit("Cannot Make Array") { d throws(SeeError) in try d.makeArray(at: address, count: count) }
        }
    }

    /// Set Type at Address: the inspector's Set Type sheet for the global at the address; the
    /// chosen C type defines a data item there (see `applyRetype`).
    func setTypeAtAddress(_ address: Address) {
        let program = self.program
        Task { [weak self] in
            let (start, current) = await Background.run("dataType") { () -> (Address, String) in
                let d = DataItems.forProgram(program)
                guard let it = d.item(containing: address) else {
                    return (address, d.archive.globalType(at: address).map { $0.type.cName(d.archive) } ?? "")
                }
                return (it.address, it.type.cType?.cName(d.archive) ?? "")
            }
            self?.m6.retypeTarget = .global(address: start, current: current)
        }
    }

    /// The archive's global type at `address` becomes a data item (one undoable edit); types
    /// that cannot be data (incomplete, no size) only type the global, as before.
    nonisolated static func applyGlobalType(_ type: TypeRef?, at address: Address, program: Program) {
        let d = DataItems.forProgram(program)
        guard let type else {
            if d.item(at: address) != nil { d.undefine(address..<(address + 1)) }
            else { d.archive.perform([.setGlobal(address, nil)], anchor: address) }
            return
        }
        do throws(SeeError) { try d.define(.value(type), at: address) } catch {
            d.archive.perform([.setGlobal(address, GlobalVariableType(type: type))], anchor: address)
        }
    }

    // MARK: Menus

    /// The "Data" submenu of the listing's context menu. `item` is the start of the data item
    /// the row belongs to, when it is one.
    func dataDefinitionMenu(at address: Address, row item: Address?) -> NSMenuItem {
        let top = NSMenuItem(title: L("Code and Data"), action: nil, keyEquivalent: "")
        let m = NSMenu(title: top.title)
        let target = item ?? address
        func add(_ title: String.LocalizationValue, _ key: String, _ run: @escaping () -> Void) {
            let i = ClosureMenuItem(title, run)
            i.keyEquivalent = key
            i.keyEquivalentModifierMask = []
            m.addItem(i)
        }
        add("Define Code", "c") { [weak self] in self?.defineCode(at: address) }
        add("Define Function", "") { [weak self] in self?.defineCode(at: address, createFunction: true) }
        m.addItem(.separator())
        add("Cycle Data Size", "d") { [weak self] in self?.cycleDataSize(at: target) }
        add("Make String", "a") { [weak self] in self?.makeString(at: address) }
        add("Make UTF-16 String", "") { [weak self] in self?.makeString(at: address, encoding: .utf16) }
        add("Make Array…", "*") { [weak self] in self?.promptArray(at: target) }
        add("Set Type at Address…", "") { [weak self] in self?.setTypeAtAddress(target) }
        m.addItem(.separator())
        add("Undefine", "u") { [weak self] in self?.undefine(at: address) }
        top.submenu = m
        return top
    }

    /// Command palette entries (appended by `paletteCommands()`).
    func dataDefinitionCommands() -> [PaletteCommand] {
        let a = selection
        func cmd(_ title: String, _ shortcut: String?, _ run: @escaping (Address) -> Void) -> PaletteCommand {
            PaletteCommand(title: title, category: "Code and Data", shortcut: shortcut, isEnabled: a != nil) { if let a { run(a) } }
        }
        return [
            cmd("Define Code", "C") { [weak self] in self?.defineCode(at: $0) },
            cmd("Define Function", nil) { [weak self] in self?.defineCode(at: $0, createFunction: true) },
            cmd("Cycle Data Size", "D") { [weak self] in self?.cycleDataSize(at: $0) },
            cmd("Make String", "A") { [weak self] in self?.makeString(at: $0) },
            cmd("Make UTF-16 String", nil) { [weak self] in self?.makeString(at: $0, encoding: .utf16) },
            cmd("Make Array…", "*") { [weak self] in self?.promptArray(at: $0) },
            cmd("Set Type at Address…", nil) { [weak self] in self?.setTypeAtAddress($0) },
            cmd("Undefine", "U") { [weak self] in self?.undefine(at: $0) },
        ]
    }
}
