import SwiftUI
import AppKit
import UniformTypeIdentifiers
import SeeCore
import SeeAnalysis
import SeeDecompiler
import SeeTypes
import SeeTools

// Decompiler controls in the app: split/merge variables, union field choice, call-site
// overrides and the function signature editor. Every action goes through DecompilerOverrides
// or the type archive, so it is undoable, persisted and shared with agents (the same paths as
// the split_variable, merge_variables, set_union_field, override_call, set_function_flags and
// set_function_signature tools).

extension DocumentModel {
    var decompilerOverrides: DecompilerOverrides { DecompilerOverrides.forProgram(program) }

    /// Run an override edit on the document's edit queue. A returned string is logged; an error
    /// is logged and shown.
    func overrideEdit(_ title: String, _ work: @escaping @Sendable (DecompilerOverrides, Decompiler, TypeArchive) throws(SeeError) -> String?) {
        let o = decompilerOverrides, d = session.decompiler, a = TypeArchive.forProgram(program)
        Task {
            let r: Result<String?, SeeError> = await edits.perform("override") {
                do throws(SeeError) { return .success(try work(o, d, a)) } catch { return .failure(error) }
            }
            switch r {
            case .success(let message): if let message { log(message) }
            case .failure(let e):
                log("\(title): \(e.message)", isError: true)
                DecompilerControlsUI.alert(title, e.message)
            }
        }
    }

    func splitVariable(function: Address, name: String, at: Address?) {
        overrideEdit("Split Variable") { o, d, _ throws(SeeError) in
            let r = try o.split(function: function, variable: name, at: at, using: d)
            return "Split \(name) into \(r.created.map(\.name).joined(separator: ", "))"
        }
    }

    func clearVariableOverride(function: Address, name: String) {
        overrideEdit("Undo Split/Merge") { o, _, _ throws(SeeError) in
            try o.removeSymbol(function: function, name: name)
            return nil
        }
    }

    func mergeVariable(function: Address, name: String) {
        guard let text = DecompilerControlsUI.prompt("Merge “\(name)” With…",
                                                     message: "Other variables to merge into \(name), separated by commas. They must have the same size.",
                                                     value: "") else { return }
        let others = text.split(whereSeparator: { $0 == "," || $0 == " " }).map(String.init).filter { !$0.isEmpty && $0 != name }
        guard !others.isEmpty else { return }
        overrideEdit("Merge Variables") { o, d, _ throws(SeeError) in
            let s = try o.merge(function: function, variables: [name] + others, newName: name, using: d)
            return "Merged \(s.sources.joined(separator: ", ")) into \(s.name)"
        }
    }

    /// List the union accesses at `address` off the main actor, then let the user pick a member.
    func selectUnionField(function: Address, at address: Address) {
        let o = decompilerOverrides, d = session.decompiler
        Task {
            let r: Result<[UnionAccess], SeeError> = await Background.run("unionAccesses") {
                do throws(SeeError) { return .success(try o.unionAccesses(function: function, at: address, using: d)) } catch { return .failure(error) }
            }
            let accesses: [UnionAccess]
            switch r {
            case .success(let a): accesses = a
            case .failure(let e): DecompilerControlsUI.alert("Select Union Field", e.message); return
            }
            guard !accesses.isEmpty else {
                DecompilerControlsUI.alert("Select Union Field", L("No union is accessed at \(address.hex)."))
                return
            }
            var choices: [(title: String, access: Int, field: String?)] = []
            for (i, a) in accesses.enumerated() {
                let place = accesses.count > 1 ? " (access \(i): \(a.op) \(a.slot < 0 ? "output" : "input \(a.slot)"))" : ""
                choices.append(("\(a.union): decompiler's choice\(place)", i, nil))
                for f in a.fields { choices.append(("\(a.union).\(f)\(place)", i, f)) }
            }
            let current = o.unionFields(function: function).first { $0.instruction == address }
            let selected = choices.firstIndex { $0.field != nil && $0.field == current?.fieldName } ?? 0
            guard let pick = DecompilerControlsUI.choose("Select Union Field at \(address.hex)",
                                                         message: "Member the decompiler uses for this access.",
                                                         options: choices.map(\.title), selected: selected) else { return }
            let c = choices[pick]
            overrideEdit("Select Union Field") { o, d, _ throws(SeeError) in
                _ = try o.setUnionField(function: function, at: address, field: c.field, access: c.access, using: d)
                return nil
            }
        }
    }

    func overrideCallPrototype(at site: Address) {
        let o = decompilerOverrides, a = TypeArchive.forProgram(program)
        let current = (try? o.callingFunction(of: site)).flatMap { o.callOverride(function: $0, site: site) }
        let shown = current?.prototype.map { CRender.prototype($0, name: "f", resolver: a) } ?? ""
        guard let text = DecompilerControlsUI.prompt("Override Call at \(site.hex)",
                                                     message: "C prototype for this call only, e.g. “int f(char *s, int n)”. Leave empty to use the callee's.",
                                                     value: shown) else { return }
        overrideEdit("Override Call") { o, _, a throws(SeeError) in
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            var c = current ?? CallSiteOverride()
            c.prototype = trimmed.isEmpty ? nil : try a.parsePrototype(trimmed)
            try o.setCallOverride(c.prototype == nil && c.callingConvention == nil && !c.noReturn ? nil : c, at: site)
            return nil
        }
    }

    func toggleCallNoReturn(at site: Address) {
        overrideEdit("Call Does Not Return") { o, _, _ throws(SeeError) in
            let f = try o.callingFunction(of: site)
            var c = o.callOverride(function: f, site: site) ?? CallSiteOverride()
            c.noReturn.toggle()
            try o.setCallOverride(c.prototype == nil && c.callingConvention == nil && !c.noReturn ? nil : c, at: site)
            return nil
        }
    }

    func editSignature(of function: Address) {
        let a = TypeArchive.forProgram(program)
        var proto = a.signature(at: function)
        if proto == nil, decompiled?.address == function, let d = decompiled,
           let line = CExport.signatureLine(d.text) {
            proto = try? a.parsePrototype(line)
        }
        let draft = SignatureDraft(proto: proto, flags: decompilerOverrides.flags(function: function), archive: a)
        let conventions = a.callingConventions(using: session.decompiler)
        let name = program.label(for: function)
        DecompilerControlsUI.presentSheet { dismiss in
            SignatureEditorView(name: name, draft: draft, conventions: conventions, onCancel: dismiss) { [weak self] d in
                guard let self else { return "closed" }
                let result = d.prototype(archive: a)
                guard case .success(let proto) = result else {
                    if case .failure(let e) = result { return e.message }
                    return nil
                }
                let flags = FunctionFlags(callingConvention: nil, noReturn: d.noReturn ? true : nil, inline: d.inline ? true : nil)
                self.overrideEdit("Edit Signature") { o, _, a throws(SeeError) in
                    try a.setSignature(proto, at: function)
                    o.setFlags(flags.isEmpty ? nil : flags, function: function)
                    return nil
                }
                dismiss()
                return nil
            }
        }
    }

    /// File ▸ Export ▸ C Source…
    func exportCSource() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.cSource]
        panel.nameFieldStringValue = program.url.deletingPathExtension().lastPathComponent + ".c"
        panel.message = "Writes every function with its types and globals; the header is saved next to it."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let session = self.session
        log("Exporting C source to \(url.lastPathComponent)…")
        Task {
            let r = await CExport.export(session: session, headerName: CExport.headerName(for: url))
            do throws(SeeError) {
                try CExport.write(r, to: url)
                log("Exported \(r.functions) functions (\(r.failed.count) failed), \(r.types) types, \(r.globals) globals to \(url.path)")
            } catch {
                log("Export failed: \(error.message)", isError: true)
                DecompilerControlsUI.alert("Export C Source", error.message)
            }
        }
    }
}

/// Context-menu items for the pseudocode pane.
enum DecompilerControlsMenu {
    static func add(to menu: NSMenu, token: CodeToken?, lineAddress: Address?, model: DocumentModel) {
        guard let function = model.decompiled?.address else { return }
        var items: [NSMenuItem] = []
        let o = model.decompilerOverrides
        if let t = token, t.kind == .variable || t.kind == .parameter {
            let name = t.baseName
            let isOverride = o.symbols(function: function).contains { $0.name == name }
            if t.kind == .variable {
                items.append(ClosureMenuItem("Split “\(t.text)”") { [weak model] in model?.splitVariable(function: function, name: name, at: nil) })
                if let at = t.address ?? lineAddress {
                    items.append(ClosureMenuItem("Split “\(t.text)” at This Definition") { [weak model] in
                        model?.splitVariable(function: function, name: name, at: at)
                    })
                }
            }
            items.append(ClosureMenuItem("Merge “\(t.text)” With…") { [weak model] in model?.mergeVariable(function: function, name: name) })
            if isOverride {
                items.append(ClosureMenuItem("Remove Split/Merge of “\(t.text)”") { [weak model] in model?.clearVariableOverride(function: function, name: name) })
            }
        }
        if let at = token?.address ?? lineAddress {
            items.append(ClosureMenuItem("Select Union Field…") { [weak model] in model?.selectUnionField(function: function, at: at) })
        }
        if let site = lineAddress, isCall(site, model: model) {
            items.append(ClosureMenuItem("Override Call Prototype…") { [weak model] in model?.overrideCallPrototype(at: site) })
            let nr = ClosureMenuItem("Call Does Not Return") { [weak model] in model?.toggleCallNoReturn(at: site) }
            nr.state = o.callOverride(function: function, site: site)?.noReturn == true ? .on : .off
            items.append(nr)
        }
        let target = token.flatMap { $0.kind == .function ? $0.target : nil } ?? function
        if model.program.function(at: target) != nil {
            items.append(ClosureMenuItem("Edit Signature of “\(model.program.label(for: target))”…") { [weak model] in model?.editSignature(of: target) })
        }
        guard !items.isEmpty else { return }
        menu.addItem(.separator())
        items.forEach(menu.addItem)
    }

    private static func isCall(_ a: Address, model: DocumentModel) -> Bool {
        (try? model.decompilerOverrides.callingFunction(of: a)) != nil
    }
}

/// Small AppKit prompts (one text field, one popup) and a sheet presenter.
enum DecompilerControlsUI {
    /// `title` is a fixed string from See's code, looked up in the catalog (extract-strings.py
    /// collects the literals passed to overrideEdit/frameEdit/alert); `message` is shown as is.
    static func alert(_ title: String, _ message: String) {
        let a = NSAlert()
        a.messageText = Bundle.main.localizedString(forKey: title, value: title, table: nil)
        a.informativeText = message
        a.alertStyle = .warning
        a.runModal()
    }

    static func prompt(_ title: String.LocalizationValue, message: String.LocalizationValue, value: String) -> String? {
        let a = NSAlert()
        a.messageText = L(title)
        a.informativeText = L(message)
        let field = NSTextField(string: value)
        field.frame = NSRect(x: 0, y: 0, width: 360, height: 24)
        a.accessoryView = field
        a.addButton(withTitle: L("OK"))
        a.addButton(withTitle: L("Cancel"))
        a.window.initialFirstResponder = field
        return a.runModal() == .alertFirstButtonReturn ? field.stringValue : nil
    }

    static func choose(_ title: String.LocalizationValue, message: String.LocalizationValue, options: [String], selected: Int) -> Int? {
        let a = NSAlert()
        a.messageText = L(title)
        a.informativeText = L(message)
        let popup = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 360, height: 26), pullsDown: false)
        popup.addItems(withTitles: options)
        popup.selectItem(at: selected)
        a.accessoryView = popup
        a.addButton(withTitle: L("Apply"))
        a.addButton(withTitle: L("Cancel"))
        return a.runModal() == .alertFirstButtonReturn ? popup.indexOfSelectedItem : nil
    }

    /// Present a SwiftUI view as a sheet on the key window; the builder gets a dismiss action.
    static func presentSheet<V: View>(_ build: (@escaping () -> Void) -> V) {
        // Without a key window (the app in the background) use the front document window, so
        // the request is not silently dropped.
        guard let parent = NSApp.keyWindow ?? NSApp.mainWindow
            ?? NSApp.orderedWindows.first(where: { $0.isVisible && $0.sheetParent == nil && $0.contentView != nil }) else { return }
        let sheet = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 560, height: 420), styleMask: [.titled, .resizable],
                             backing: .buffered, defer: false)
        let dismiss = { [weak parent, weak sheet] in
            guard let sheet else { return }
            parent?.endSheet(sheet)
        }
        sheet.contentViewController = NSHostingController(rootView: build(dismiss))
        parent.beginSheet(sheet)
    }
}

// MARK: Signature editor

@Observable
final class SignatureDraft {
    struct Param: Identifiable {
        let id = UUID()
        var name: String
        var type: String
    }
    var returnType: String
    var params: [Param]
    var variadic: Bool
    var callingConvention: String
    var noReturn: Bool
    var inline: Bool

    init(proto: FunctionPrototype?, flags: FunctionFlags?, archive: TypeArchive) {
        returnType = proto.map { CRender.declaration($0.returnType, name: "", resolver: archive).trimmingCharacters(in: .whitespaces) } ?? "void"
        params = (proto?.parameters ?? []).enumerated().map { i, p in
            Param(name: p.name ?? "param_\(i + 1)", type: CRender.declaration(p.type, name: "", resolver: archive).trimmingCharacters(in: .whitespaces))
        }
        variadic = proto?.variadic ?? false
        callingConvention = proto?.callingConvention ?? flags?.callingConvention ?? ""
        noReturn = flags?.noReturn ?? false
        inline = flags?.inline ?? false
    }

    /// The prototype as C text (`void f(int a, ...)`), parsed with the archive.
    func prototype(archive: TypeArchive) -> Result<FunctionPrototype, SeeError> {
        var list = params.map { "\($0.type) \($0.name)" }
        if variadic { list.append("...") }
        let text = "\(returnType) see_signature(\(list.isEmpty ? "void" : list.joined(separator: ", ")))"
        do throws(SeeError) {
            var p = try archive.parsePrototype(text)
            p.name = nil
            p.callingConvention = callingConvention.isEmpty ? nil : callingConvention
            return .success(p)
        } catch { return .failure(error) }
    }
}

struct SignatureEditorView: View {
    let name: String
    @Bindable var draft: SignatureDraft
    let conventions: [String]
    let onCancel: () -> Void
    /// Returns an error message to show, or nil when applied.
    let onApply: (SignatureDraft) -> String?
    @State private var error: String?

    init(name: String, draft: SignatureDraft, conventions: [String], onCancel: @escaping () -> Void,
         onApply: @escaping (SignatureDraft) -> String?) {
        self.name = name
        self.draft = draft
        self.conventions = conventions
        self.onCancel = onCancel
        self.onApply = onApply
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Signature of \(name)").font(.headline)
            Form {
                TextField("Return type", text: $draft.returnType)
                Picker("Calling convention", selection: $draft.callingConvention) {
                    Text("Default").tag("")
                    ForEach(conventions, id: \.self) { Text($0).tag($0) }
                }
            }
            Text("Parameters").font(.subheadline.weight(.semibold))
            Table($draft.params) {
                TableColumn("Name") { $p in TextField("name", text: $p.name).textFieldStyle(.plain) }
                TableColumn("Type") { $p in TextField("type", text: $p.type).textFieldStyle(.plain) }
                TableColumn("Storage") { _ in Text("by convention").foregroundStyle(.secondary) }.width(110)
            }
            .frame(minHeight: 140)
            HStack {
                Button("Add Parameter") { draft.params.append(.init(name: "param_\(draft.params.count + 1)", type: "int")) }
                Button("Remove Last") { _ = draft.params.popLast() }.disabled(draft.params.isEmpty)
                Spacer()
            }
            HStack(spacing: 16) {
                Toggle("Variadic (…)", isOn: $draft.variadic)
                Toggle("No return", isOn: $draft.noReturn)
                Toggle("Inline", isOn: $draft.inline)
            }
            if let error { Text(error).foregroundStyle(.red).font(.callout) }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel, action: onCancel).keyboardShortcut(.cancelAction)
                Button("Apply") { error = onApply(draft) }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(minWidth: 520, minHeight: 400)
    }
}
