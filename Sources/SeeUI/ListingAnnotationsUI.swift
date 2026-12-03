import SwiftUI
import AppKit
import SeeCore
import SeeAnalysis
import SeeSleigh
import SeeDecompiler
import SeeTypes
import SeeTools

// Operand and listing annotations in the app: Set Equate (M), Struct Offset (T), operand
// formats (H, R, O, -, ~), line and function colours, and the repeatable / pre / post / plate
// comment kinds. Edits go through ListingAnnotationEditor on the edit queue (one undo step each).
// See docs/annotations.md.

// MARK: Listing rows

/// One line of a plate, pre or post comment in the listing.
nonisolated struct ListingNote: Sendable, Hashable {
    var kind: CommentKind
    var text: String
}

/// Comment lines the listing shows above and below addresses.
nonisolated struct ListingNotes: Sendable {
    var plate: [Address: [ListingNote]] = [:]
    var pre: [Address: [ListingNote]] = [:]
    var post: [Address: [ListingNote]] = [:]

    init() {}

    /// `exceptions`: exception-handling lines (try starts/ends, landing pads; ExceptionAnnotations),
    /// shown as pre comments before the user's own.
    init(_ store: ListingAnnotations?, exceptions: [Address: [String]] = [:]) {
        for (a, lines) in exceptions { pre[a] = lines.map { ListingNote(kind: .pre, text: $0) } }
        guard let store else { return }
        func lines(_ text: String, _ kind: CommentKind) -> [ListingNote] {
            text.split(separator: "\n", omittingEmptySubsequences: false).map { ListingNote(kind: kind, text: String($0)) }
        }
        for (a, t) in store.comments(kind: .plate) {
            let body = lines(t, .plate)
            let width = min(72, max(24, body.map(\.text.count).max() ?? 0))
            let rule = ListingNote(kind: .plate, text: String(repeating: "=", count: width))
            plate[a] = [rule] + body + [rule]
        }
        for (a, t) in store.comments(kind: .pre) { pre[a, default: []] += lines(t, .pre) }
        for (a, t) in store.comments(kind: .post) { post[a] = lines(t, .post) }
    }

    var isEmpty: Bool { plate.isEmpty && pre.isEmpty && post.isEmpty }

    /// Lines above `address`: the plate (unless it was drawn above the function header) and the
    /// pre comment.
    func above(_ address: Address, plateShown: Bool) -> [ListingNote]? {
        let lines = (plateShown ? [] : plate[address] ?? []) + (pre[address] ?? [])
        return lines.isEmpty ? nil : lines
    }
}

/// Row tints from line and function colours (read once per draw).
struct ListingHighlights {
    private let colors: [Address: String]
    private let functionColors: [Address: String]
    private let program: Program

    init(program: Program) {
        self.program = program
        let store = ListingAnnotations.existing(for: program)
        colors = store?.colors() ?? [:]
        functionColors = store?.functionColors() ?? [:]
    }

    func color(for r: ListingRow) -> NSColor? {
        if let c = colors[r.address], r.kind == .instruction || r.kind == .item || r.kind == .data {
            return HighlightColors.nsColor(c)?.withAlphaComponent(0.22)
        }
        guard !functionColors.isEmpty else { return nil }
        switch r.kind {
        case .header:
            return functionColors[r.address].flatMap { HighlightColors.nsColor($0)?.withAlphaComponent(0.3) }
        case .instruction, .comment:
            guard let f = program.function(containing: r.address), let c = functionColors[f.address] else { return nil }
            return HighlightColors.nsColor(c)?.withAlphaComponent(0.08)
        default:
            return nil
        }
    }
}

/// The highlight palette (the graph's block colour tags).
enum HighlightColors {
    static func nsColor(_ name: String) -> NSColor? {
        guard let c = BlockColor(rawValue: name)?.rgb else { return nil }
        return NSColor(srgbRed: c.r, green: c.g, blue: c.b, alpha: 1)
    }

    static func swatch(_ name: String) -> NSImage? {
        guard let color = nsColor(name) else { return nil }
        return NSImage(size: NSSize(width: 12, height: 12), flipped: false) { r in
            color.setFill()
            NSBezierPath(ovalIn: r.insetBy(dx: 1, dy: 1)).fill()
            return true
        }
    }
}

// MARK: Actions

extension DocumentModel {
    /// Run an annotation edit on the edit queue; a thrown error is shown as an alert.
    private func annotationEdit(_ title: String, _ body: @escaping @Sendable (Program) throws(SeeError) -> Void) {
        let program = self.program
        Task { [weak self] in
            let error = await self?.edits.perform("annotation") { () -> String? in
                do throws(SeeError) { try body(program) } catch { return error.message }
                return nil
            }
            if let error { self?.presentError(title, error) }
        }
    }

    /// The constants of the instruction at `address`: (operand, value, operand text).
    nonisolated static func constants(_ program: Program, at address: Address) -> [(operand: Int, value: UInt64, text: String)] {
        guard let insn = program.instruction(at: address) else { return [] }
        let text = insn.operands
        let u = Array(text.utf16)
        var out: [(Int, UInt64, String)] = []
        for (i, r) in OperandText.operandRanges(text).enumerated() {
            for n in OperandText.numbers(in: text, range: r) {
                out.append((i, n.value, String(decoding: u[n.range], as: UTF16.self)))
            }
        }
        return out
    }

    /// M: name a constant of the instruction at `address`, picking from enum members and
    /// library constants with its value. `value` preselects a constant (pseudocode).
    func promptEquate(at address: Address, value preferred: UInt64? = nil) {
        let program = self.program
        Task { [weak self] in
            struct Prep: Sendable {
                var constants: [(operand: Int, value: UInt64, text: String)]
                var candidates: [[String]]
                var current: [String?]
                var insn: String
            }
            let prep = await Background.run("equateCandidates") { () -> Prep in
                let consts = DocumentModel.constants(program, at: address)
                let archive = TypeArchive.forProgram(program)
                let store = ListingAnnotations.forProgram(program)
                let inUse = store.equates().map(\.1)
                let cands = consts.map { c in archive.equateCandidates(for: c.value, limit: 300, inUse: inUse).map { "\($0.name)  (\($0.source))" } }
                let current = consts.map { store.equate(OperandRef(address: address, operand: $0.operand))?.name }
                return Prep(constants: consts, candidates: cands, current: current, insn: program.instruction(at: address)?.text ?? "")
            }
            guard let self else { return }
            guard !prep.constants.isEmpty else {
                self.presentError("Cannot Set Equate", "'\(prep.insn)' at \(address.hex) has no constant operand.")
                return
            }
            var index = preferred.flatMap { v in prep.constants.firstIndex { OperandText.sameValue($0.value, v) } } ?? 0
            let alert = NSAlert()
            alert.messageText = L("Set Equate at \(address.hex)")
            alert.informativeText = prep.insn + "\n\n" + L("Choose a name for the constant, or type one. Leave empty to remove the equate.")
            let stack = NSStackView()
            stack.orientation = .vertical
            stack.alignment = .leading
            stack.spacing = 8
            let picker = NSPopUpButton(frame: .zero, pullsDown: false)
            for c in prep.constants { picker.addItem(withTitle: L("Operand \(c.operand): \(c.text)") + "  (\(Int64(bitPattern: c.value)))") }
            picker.selectItem(at: index)
            let combo = NSComboBox(frame: NSRect(x: 0, y: 0, width: 360, height: 26))
            combo.completes = true
            combo.numberOfVisibleItems = 14
            @MainActor func load(_ i: Int) {
                combo.removeAllItems()
                combo.addItems(withObjectValues: prep.candidates[i])
                combo.stringValue = prep.current[i] ?? ""
                combo.placeholderString = prep.candidates[i].isEmpty ? "No enum or #define has this value" : "\(prep.candidates[i].count) candidate(s)"
            }
            load(index)
            let picked = ClosureTarget { index = picker.indexOfSelectedItem; load(index) }
            picker.target = picked
            picker.action = #selector(ClosureTarget.fire)
            let all = NSButton(checkboxWithTitle: "Apply to all uses of this value in the function", target: nil, action: nil)
            if prep.constants.count > 1 { stack.addArrangedSubview(picker) }
            stack.addArrangedSubview(combo)
            stack.addArrangedSubview(all)
            stack.frame = NSRect(x: 0, y: 0, width: 380, height: prep.constants.count > 1 ? 96 : 60)
            alert.accessoryView = stack
            alert.addButton(withTitle: L("Set Equate"))
            alert.addButton(withTitle: L("Cancel"))
            alert.window.initialFirstResponder = combo
            let response = alert.runModal()
            withExtendedLifetime(picked) {}
            guard response == .alertFirstButtonReturn else { return }
            let raw = combo.stringValue.trimmingCharacters(in: .whitespaces)
            let name = raw.split(separator: " ").first.map(String.init)
            let c = prep.constants[index]
            let applyAll = all.state == .on
            self.annotationEdit("Cannot Set Equate") { p throws(SeeError) in
                try ListingAnnotationEditor.setEquate(p, at: address, operand: c.operand, value: c.value, name: name, allInFunction: applyAll)
            }
        }
    }

    /// T: show a constant of the instruction at `address` as a struct member path.
    func promptStructOffset(at address: Address) {
        let program = self.program
        Task { [weak self] in
            let (consts, records, current, insn) = await Background.run("structOffsets") { () -> ([(operand: Int, value: UInt64, text: String)], [String], StructOffset?, String) in
                let consts = DocumentModel.constants(program, at: address)
                let archive = TypeArchive.forProgram(program)
                let records = archive.allTypes().filter { $0.kind == .struct || $0.kind == .union }.filter { !($0.layout?.isOpaque ?? true) }.map(\.name)
                let store = ListingAnnotations.forProgram(program)
                let current = consts.lazy.compactMap { store.structOffset(OperandRef(address: address, operand: $0.operand)) }.first
                return (consts, records, current, program.instruction(at: address)?.text ?? "")
            }
            guard let self else { return }
            guard !consts.isEmpty else {
                self.presentError("Cannot Set Struct Offset", "'\(insn)' at \(address.hex) has no constant operand.")
                return
            }
            let alert = NSAlert()
            alert.messageText = L("Struct Offset at \(address.hex)")
            alert.informativeText = insn + "\n\n" + L("Show the constant as a member of a struct or union. Leave the type empty to remove.")
            let stack = NSStackView()
            stack.orientation = .vertical
            stack.alignment = .leading
            stack.spacing = 8
            let picker = NSPopUpButton(frame: .zero, pullsDown: false)
            for c in consts { picker.addItem(withTitle: L("Operand \(c.operand): \(c.text)")) }
            if let current, let i = consts.firstIndex(where: { $0.value == UInt64(bitPattern: current.value) }) { picker.selectItem(at: i) }
            let combo = NSComboBox(frame: NSRect(x: 0, y: 0, width: 360, height: 26))
            combo.completes = true
            combo.numberOfVisibleItems = 14
            combo.addItems(withObjectValues: records)
            combo.stringValue = current?.type ?? ""
            combo.placeholderString = "struct name, e.g. stat"
            let delta = NSTextField(string: current.map { String($0.delta) } ?? "0")
            delta.placeholderString = "Delta (offset of the base register into the record)"
            delta.frame = NSRect(x: 0, y: 0, width: 200, height: 24)
            if consts.count > 1 { stack.addArrangedSubview(picker) }
            stack.addArrangedSubview(combo)
            let deltaRow = NSStackView(views: [NSTextField(labelWithString: L("Delta:")), delta])
            stack.addArrangedSubview(deltaRow)
            stack.frame = NSRect(x: 0, y: 0, width: 380, height: consts.count > 1 ? 96 : 62)
            alert.accessoryView = stack
            alert.addButton(withTitle: L("Apply"))
            alert.addButton(withTitle: L("Cancel"))
            alert.window.initialFirstResponder = combo
            guard alert.runModal() == .alertFirstButtonReturn else { return }
            let c = consts[max(0, picker.indexOfSelectedItem)]
            let type = combo.stringValue.trimmingCharacters(in: .whitespaces)
            let d = Int64(delta.stringValue.trimmingCharacters(in: .whitespaces)) ?? 0
            self.annotationEdit("Cannot Set Struct Offset") { p throws(SeeError) in
                try ListingAnnotationEditor.setStructOffset(p, at: address, operand: c.operand, value: c.value, type: type.isEmpty ? nil : type, delta: d)
            }
        }
    }

    /// Show the first constant of the instruction at `address` in `format` (nil: default).
    func setOperandFormat(_ format: OperandFormat?, at address: Address, operand: Int? = nil) {
        annotationEdit("Cannot Change Operand") { p throws(SeeError) in
            try ListingAnnotationEditor.setFormat(p, at: address, operand: operand, format: format)
        }
    }

    /// H: decimal ↔ hexadecimal for the instruction's first constant.
    func toggleOperandDecimal(at address: Address) {
        annotationEdit("Cannot Change Operand") { p throws(SeeError) in
            let t = try ListingAnnotationEditor.target(p, at: address, operand: nil, value: nil)
            let now = ListingAnnotations.forProgram(p).format(t.ref)
            try ListingAnnotationEditor.setFormat(p, at: address, operand: t.ref.operand, format: now == .decimal ? .hex : .decimal)
        }
    }

    /// Colour an address, its function or its graph block (nil clears).
    func setHighlight(_ color: String?, at address: Address, scope: ListingAnnotationEditor.ColorScope) {
        annotationEdit("Cannot Set Colour") { p throws(SeeError) in
            try ListingAnnotationEditor.setColor(p, at: address, scope: scope, color: color)
        }
    }

    /// Edit a comment of any kind at `address` (empty text removes it).
    func promptComment(_ kind: CommentKind, at address: Address) {
        let current = ListingAnnotationEditor.comment(program, at: address, kind: kind) ?? ""
        let alert = NSAlert()
        alert.messageText = L("\(L(String.LocalizationValue(kind.title))) at \(address.hex)")
        alert.informativeText = switch kind {
        case .repeatable: L("Shown here and at every instruction that references this address.")
        case .pre: L("Shown on lines above the instruction (and in pseudocode).")
        case .post: L("Shown on lines below the instruction.")
        case .plate: L("A framed block above the line; at a function entry, above the function header.")
        case .regular: L("Shown at the end of the line, and as a // line in pseudocode.")
        case .inline: L("Shown at the end of the pseudocode statement.")
        }
        let scroll = NSTextView.scrollableTextView()
        scroll.frame = NSRect(x: 0, y: 0, width: 380, height: 96)
        scroll.borderType = .bezelBorder
        let text = scroll.documentView as! NSTextView
        text.string = current
        text.font = Theme.nsCodeFont
        text.isRichText = false
        alert.accessoryView = scroll
        alert.addButton(withTitle: L("Save"))
        alert.addButton(withTitle: L("Cancel"))
        alert.window.initialFirstResponder = text
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let value = text.string.trimmingCharacters(in: .whitespacesAndNewlines)
        let p = program
        edits.async("comment") { ListingAnnotationEditor.setComment(p, at: address, kind: kind, text: value) }
    }

    // MARK: Menus

    /// "Operand", "Comments" and "Colour" submenus for the listing's context menu.
    func listingAnnotationMenus(at address: Address, isInstruction: Bool) -> [NSMenuItem] {
        var out: [NSMenuItem] = []
        func menu(_ title: String.LocalizationValue, _ build: (NSMenu) -> Void) -> NSMenuItem {
            let top = NSMenuItem(title: L(title), action: nil, keyEquivalent: "")
            let m = NSMenu(title: top.title)
            build(m)
            top.submenu = m
            return top
        }
        func item(_ title: String.LocalizationValue, _ key: String = "", _ run: @escaping () -> Void) -> NSMenuItem {
            let i = ClosureMenuItem(title, run)
            i.keyEquivalent = key
            i.keyEquivalentModifierMask = []
            return i
        }
        if isInstruction {
            let current = ListingAnnotations.existing(for: program)?.operands(at: address).values.first?.format
            out.append(menu("Operand") { m in
                m.addItem(item("Set Equate…", "m") { [weak self] in self?.promptEquate(at: address) })
                m.addItem(item("Struct Offset…", "t") { [weak self] in self?.promptStructOffset(at: address) })
                m.addItem(.separator())
                let keys: [OperandFormat: String] = [.char: "r", .offset: "o", .negate: "-", .invert: "~", .decimal: "h"]
                for f in OperandFormat.allCases {
                    let i = item(String.LocalizationValue(f.title), keys[f] ?? "") { [weak self] in self?.setOperandFormat(f, at: address) }
                    i.state = current == f ? .on : .off
                    m.addItem(i)
                }
                m.addItem(item("Default Format") { [weak self] in self?.setOperandFormat(nil, at: address) })
            })
        }
        out.append(menu("Comments") { m in
            for k in [CommentKind.repeatable, .pre, .post, .plate] {
                m.addItem(item(String.LocalizationValue(k.title + "…")) { [weak self] in self?.promptComment(k, at: address) })
            }
        })
        out.append(colorMenu(at: address))
        return out
    }

    /// Colour submenu: line, function and (in a function) graph block.
    func colorMenu(at address: Address) -> NSMenuItem {
        let top = NSMenuItem(title: L("Colour"), action: nil, keyEquivalent: "")
        let m = NSMenu(title: top.title)
        let store = ListingAnnotations.existing(for: program)
        func section(_ title: String.LocalizationValue, _ scope: ListingAnnotationEditor.ColorScope, current: String?) {
            let header = NSMenuItem(title: L(title), action: nil, keyEquivalent: "")
            header.isEnabled = false
            m.addItem(header)
            for name in HighlightPalette.names {
                let i = ClosureMenuItem(verbatim: "  " + L(String.LocalizationValue(name.capitalized))) { [weak self] in self?.setHighlight(name, at: address, scope: scope) }
                i.image = HighlightColors.swatch(name)
                i.state = current == name ? .on : .off
                m.addItem(i)
            }
            m.addItem(ClosureMenuItem(verbatim: "  " + L("None")) { [weak self] in self?.setHighlight(nil, at: address, scope: scope) })
        }
        section("Line", .address, current: store?.color(at: address))
        if let f = program.function(containing: address) ?? program.function(at: address) {
            m.addItem(.separator())
            section("Function", .function, current: store?.functionColor(f.address))
        }
        top.submenu = m
        return top
    }

    /// Pseudocode context menu items for a token: Set Equate… on an integer literal (or a
    /// literal already shown as an equate) produced by an instruction.
    func pseudocodeAnnotationItems(token: CodeToken) -> [NSMenuItem] {
        guard token.kind == .constant || token.originalText != nil, let a = token.address else { return [] }
        let literal = token.originalText ?? token.text
        let value = OperandText.numbers(in: literal).first?.value
        guard value != nil || token.originalText != nil || token.kind == .constant else { return [] }
        var items: [NSMenuItem] = [ClosureMenuItem("Set Equate…") { [weak self] in self?.promptEquate(at: a, value: value) }]
        if value != nil { items.append(ClosureMenuItem("Struct Offset…") { [weak self] in self?.promptStructOffset(at: a) }) }
        return items
    }

    /// Command palette entries.
    func listingAnnotationCommands() -> [PaletteCommand] {
        let a = selection
        let isInsn = a.map { program.function(containing: $0) != nil } ?? false
        func cmd(_ title: String, _ shortcut: String?, enabled: Bool = true, _ run: @escaping (Address) -> Void) -> PaletteCommand {
            PaletteCommand(title: title, category: "Annotate", shortcut: shortcut, isEnabled: a != nil && enabled) { if let a { run(a) } }
        }
        var out = [
            cmd("Set Equate…", "M", enabled: isInsn) { [weak self] in self?.promptEquate(at: $0) },
            cmd("Struct Offset…", "T", enabled: isInsn) { [weak self] in self?.promptStructOffset(at: $0) },
        ]
        for f in OperandFormat.allCases {
            out.append(cmd("Show Operand as \(f.title)", nil, enabled: isInsn) { [weak self] in self?.setOperandFormat(f, at: $0) })
        }
        out.append(cmd("Show Operand in Default Format", nil, enabled: isInsn) { [weak self] in self?.setOperandFormat(nil, at: $0) })
        for k in [CommentKind.repeatable, .pre, .post, .plate] {
            out.append(cmd(k.title + "…", nil) { [weak self] in self?.promptComment(k, at: $0) })
        }
        for name in HighlightPalette.names {
            out.append(cmd("Colour Line \(name.capitalized)", nil) { [weak self] in self?.setHighlight(name, at: $0, scope: .address) })
            out.append(cmd("Colour Function \(name.capitalized)", nil, enabled: isInsn) { [weak self] in self?.setHighlight(name, at: $0, scope: .function) })
        }
        out.append(cmd("Clear Line Colour", nil) { [weak self] in self?.setHighlight(nil, at: $0, scope: .address) })
        out.append(cmd("Clear Function Colour", nil, enabled: isInsn) { [weak self] in self?.setHighlight(nil, at: $0, scope: .function) })
        return out
    }
}

/// Target/action bridge for AppKit controls inside alerts.
final class ClosureTarget: NSObject {
    let body: () -> Void
    init(_ body: @escaping () -> Void) { self.body = body }
    @objc func fire() { body() }
}
