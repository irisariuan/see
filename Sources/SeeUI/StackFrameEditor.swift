import SwiftUI
import AppKit
import SeeCore
import SeeSleigh
import SeeAnalysis
import SeeDecompiler
import SeeTypes
import SeeTools

// Stack frame editor (IDA's Ctrl-K, Ghidra's frame editor): a sheet listing a function's frame
// members by entry-relative offset, with gaps, accesses, and edits that go through
// `StackFrames` — the same path as the set_stack_variable / delete_stack_variable tools, so
// they are undoable, persisted and shared with agents. See docs/stack-frames.md.

extension DocumentModel {
    var stackFrames: StackFrames { StackFrames.forProgram(program) }

    /// The function for frame commands: the selection's function.
    var frameFunction: Address? { currentFunction?.address }

    /// Open the frame editor for `function` (⌃K).
    func editStackFrame(of function: Address, select offset: Int64? = nil) {
        let model = StackFrameEditorModel(document: self, function: function, select: offset)
        DecompilerControlsUI.presentSheet { dismiss in
            StackFrameEditorView(model: model, onClose: dismiss)
        }
        model.reload()
    }

    /// Run a frame edit on the document's edit queue; errors are logged and shown.
    func frameEdit(_ title: String, _ work: @escaping @Sendable (StackFrames) throws(SeeError) -> Void, then: (@MainActor () -> Void)? = nil) {
        let st = stackFrames
        Task {
            let r: Result<Void, SeeError> = await edits.perform("frame") {
                do throws(SeeError) { try work(st); return .success(()) } catch { return .failure(error) }
            }
            if case .failure(let e) = r {
                log("\(title): \(e.message)", isError: true)
                DecompilerControlsUI.alert(title, e.message)
            }
            then?()
        }
    }

    func stackFrameCommands() -> [PaletteCommand] {
        let fn = frameFunction
        return [PaletteCommand(title: "Edit Stack Frame…", category: "Annotate", shortcut: "⌃K", isEnabled: fn != nil) { [weak self] in
            if let fn { self?.editStackFrame(of: fn) }
        }]
    }

    /// "Edit Stack Frame…" for context menus.
    func stackFrameMenuItem(at address: Address) -> NSMenuItem? {
        guard let f = program.function(containing: address) ?? program.function(at: address), f.kind == .normal else { return nil }
        return ClosureMenuItem("Edit Stack Frame…") { [weak self] in self?.editStackFrame(of: f.address) }
    }
}

/// Listing support: operand text with frame member names, computed off the main actor.
enum StackFrameListing {
    static func rewrite(_ program: Program, _ decoded: [Instruction?]) async -> [Instruction?] {
        await Background.run("stackOperands") {
            let st = StackFrames.forProgram(program)
            return decoded.map { insn in
                guard var i = insn, let text = st.displayOperands(i) else { return insn }
                i.operands = text
                return i
            }
        }
    }
}

// MARK: Editor model

struct FrameRow: Identifiable, Hashable {
    var id: Int64 { offset }
    var offset: Int64
    var size: Int
    var member: StackFrameMember?

    var offsetText: String { StackFrames.hexOffset(offset) }
    var name: String { member?.name ?? "" }
    var type: String { member?.typeName ?? "" }
    var role: String {
        guard let m = member else { return "gap" }
        switch m.role {
        case .local: return "local"
        case .argument: return "argument"
        case .savedRegister: return "saved " + (m.register ?? "")
        case .returnAddress: return "return address"
        }
    }
    var refs: String {
        guard let m = member else { return "" }
        let r = m.accesses.filter { $0.kind == .read }.count, w = m.accesses.filter { $0.kind == .write }.count
        let a = m.accesses.contains { $0.kind == .addressOf }
        return "r\(r) w\(w)" + (a ? " &" : "")
    }
}

extension StackFrames {
    static func hexOffset(_ o: Int64) -> String { o < 0 ? "-0x" + String(UInt64(-o), radix: 16) : "0x" + String(UInt64(o), radix: 16) }
}

@MainActor @Observable
final class StackFrameEditorModel {
    let document: DocumentModel
    let function: Address
    var frame: StackFrameInfo?
    var rows: [FrameRow] = []
    var selection: Int64?
    var loading = false
    var error: String?
    // Draft for the selected row.
    var draftName = ""
    var draftType = ""
    var draftCount = ""
    var draftSize = ""
    var draftArgument = false
    var draftComment = ""

    init(document: DocumentModel, function: Address, select: Int64?) {
        self.document = document
        self.function = function
        selection = select
    }

    var title: String { document.prettyName(document.program.label(for: function)) }
    var selectedRow: FrameRow? { rows.first { $0.offset == selection } }

    func reload(useDecompiler: Bool = false) {
        loading = true
        let st = document.stackFrames, f = function, d = document.session.decompiler
        Task {
            let r: Result<StackFrameInfo?, SeeError> = await Background.run("stackFrame") {
                do throws(SeeError) {
                    if useDecompiler { try st.loadDecompilerVariables(function: f, using: d) }
                    return .success(st.frame(function: f))
                } catch { return .failure(error) }
            }
            loading = false
            switch r {
            case .success(let fr):
                frame = fr
                rows = Self.rows(fr)
                if selection == nil || !rows.contains(where: { $0.offset == selection }) { selection = rows.first(where: { $0.member != nil })?.offset }
                loadDraft()
            case .failure(let e): error = e.message
            }
        }
    }

    static func rows(_ fr: StackFrameInfo?) -> [FrameRow] {
        guard let fr else { return [] }
        var out = fr.members.map { FrameRow(offset: $0.offset, size: $0.size, member: $0) }
        out += fr.gaps.map { FrameRow(offset: $0.lowerBound, size: Int($0.upperBound - $0.lowerBound), member: nil) }
        return out.sorted { $0.offset < $1.offset }
    }

    func loadDraft() {
        error = nil
        guard let r = selectedRow else { return }
        let ov = document.stackFrames.overrides(function: function)[r.offset]
        draftName = r.member?.name ?? ""
        draftType = ov?.type != nil || r.member?.type != nil ? (r.member?.typeName ?? "") : ""
        draftCount = ""
        draftSize = r.member == nil ? String(r.size) : ""
        draftArgument = r.member?.role == .argument
        draftComment = r.member?.comment ?? ""
    }

    /// Apply the draft to the selected row (a gap becomes a new member).
    func apply() {
        guard let r = selectedRow else { return }
        let f = function, o = r.offset
        let archive = TypeArchive.forProgram(document.program)
        var type: TypeRef?
        let t = draftType.trimmingCharacters(in: .whitespaces)
        if !t.isEmpty, t != r.member?.typeName {
            do throws(SeeError) {
                type = try archive.parseType(t)
                if let c = Int(draftCount.trimmingCharacters(in: .whitespaces)), c > 0, let base = type { type = .array(base, count: c) }
            } catch { self.error = error.message; return }
        }
        let size = type == nil ? Int(draftSize.trimmingCharacters(in: .whitespaces)) : nil
        let name = draftName.trimmingCharacters(in: .whitespaces)
        let wasArgument = r.member?.role == .argument
        let argument: Bool? = draftArgument != wasArgument ? draftArgument : nil
        let comment = draftComment != (r.member?.comment ?? "") ? draftComment : nil
        let newName: String? = name != r.member?.name ? name : (r.member == nil ? name : nil)
        let clearType = t.isEmpty && document.stackFrames.overrides(function: f)[o]?.type != nil
        let newType = type
        document.frameEdit("Edit Stack Variable", { st throws(SeeError) in
            try st.setMember(function: f, offset: o, name: newName, type: newType, clearType: clearType, size: size,
                             isArgument: argument, comment: comment)
        }, then: { [weak self] in self?.reload() })
    }

    func delete(reset: Bool) {
        guard let r = selectedRow, r.member != nil || reset else { return }
        let f = function, o = r.offset
        document.frameEdit(reset ? "Reset Stack Variable" : "Delete Stack Variable", { st throws(SeeError) in
            try st.deleteMember(function: f, offset: o, reset: reset)
        }, then: { [weak self] in self?.reload() })
    }
}

// MARK: Editor view

struct StackFrameEditorView: View {
    @Bindable var model: StackFrameEditorModel
    let onClose: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            header
            Table(model.rows, selection: Binding(get: { model.selection }, set: { model.selection = $0; model.loadDraft() })) {
                TableColumn("Offset") { r in Text(r.offsetText).font(.body.monospaced()).foregroundStyle(r.member == nil ? .secondary : .primary) }
                    .width(min: 60, ideal: 70)
                TableColumn("Size") { r in Text("\(r.size)").font(.body.monospaced()) }.width(min: 36, ideal: 44)
                TableColumn("Name") { r in
                    Text(r.member == nil ? "(gap)" : r.name).font(.body.monospaced())
                        .foregroundStyle(r.member == nil ? .tertiary : r.member?.isUser == true ? .primary : .secondary)
                }
                TableColumn("Type") { r in Text(r.type).font(.body.monospaced()) }
                TableColumn("Role") { r in Text(r.role).foregroundStyle(.secondary) }.width(min: 70, ideal: 90)
                TableColumn("Xrefs") { r in Text(r.refs).font(.caption.monospaced()).foregroundStyle(.secondary) }.width(min: 50, ideal: 60)
            }
            .frame(minHeight: 220)
            editor
            footer
        }
        .padding(16)
        .frame(minWidth: 720, minHeight: 600)
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline) {
            Text("Stack Frame of \(model.title)").font(.headline)
            if let f = model.frame {
                Text("frame size \(f.frameSize)" + (f.frameRegister.map { " · \($0) = entry\(StackFrames.hexOffset(f.frameRegisterOffset ?? 0))" } ?? "")
                     + (f.incomplete ? " · stack pointer lost in places" : ""))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if model.loading { ProgressView().controlSize(.small) }
            Button("Merge Decompiler Variables") { model.reload(useDecompiler: true) }
                .help("Decompile with Ghidra and add the stack variables it places")
        }
    }

    @ViewBuilder private var editor: some View {
        if let r = model.selectedRow {
            GroupBox(r.member == nil ? "New member at \(r.offsetText)" : "\(r.name) at \(r.offsetText)") {
                VStack(alignment: .leading, spacing: 6) {
                    Form {
                        TextField("Name", text: $model.draftName, prompt: Text(r.member?.defaultName ?? StackFrames.defaultName(
                            offset: r.offset, role: r.offset >= (model.frame?.argumentBase ?? 0) ? .argument : .local,
                            argumentBase: model.frame?.argumentBase ?? 0, register: nil)))
                        HStack {
                            TextField("Type (C)", text: $model.draftType, prompt: Text("int, char[32], struct stat …"))
                            TextField("Count", text: $model.draftCount, prompt: Text("array"))
                                .frame(width: 70)
                            TextField("Size", text: $model.draftSize, prompt: Text("bytes"))
                                .frame(width: 70)
                        }
                        Toggle("Incoming argument", isOn: $model.draftArgument)
                        TextField("Comment", text: $model.draftComment)
                    }
                    if let e = model.error { Text(e).foregroundStyle(.red).font(.callout) }
                    HStack {
                        Button(r.member == nil ? "Create" : "Apply") { model.apply() }.keyboardShortcut(.defaultAction)
                        Button("Delete") { model.delete(reset: false) }.disabled(r.member == nil)
                        Button("Reset to Analysis") { model.delete(reset: true) }
                            .disabled(model.document.stackFrames.overrides(function: model.function)[r.offset] == nil)
                        Spacer()
                    }
                    if let m = r.member, !m.accesses.isEmpty {
                        Text("References (\(m.accesses.count))").font(.subheadline.weight(.semibold))
                        ScrollView {
                            VStack(alignment: .leading, spacing: 2) {
                                ForEach(Array(m.accesses.enumerated()), id: \.offset) { _, a in
                                    Button {
                                        model.document.go(to: a.instruction)
                                    } label: {
                                        Text("\(a.instruction.hex)  \(a.kind.rawValue)\(a.offset != m.offset ? "  +\(a.offset - m.offset)" : "")")
                                            .font(.caption.monospaced())
                                    }
                                    .buttonStyle(.link)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(maxHeight: 110)
                    }
                }
            }
        }
    }

    private var footer: some View {
        HStack {
            Text("Offsets are relative to the stack pointer at entry. Edits are undoable (⌘Z) and reach both decompilers.")
                .font(.caption).foregroundStyle(.secondary)
            Spacer()
            Button("Close", action: onClose).keyboardShortcut(.cancelAction)
        }
    }
}

// MARK: Inspector

/// Stack variables the selected instruction reads, writes or takes the address of.
struct StackFrameInspectorSection: View {
    var model: DocumentModel
    var address: Address
    @State private var rows: [Row] = []
    @State private var function: Address?

    struct Row: Hashable {
        var name: String
        var offset: Int64
        var kind: String
        var references: Int
    }

    private struct Request: Equatable {
        var address: Address
        var revision: Int
    }

    var body: some View {
        Group {
            if let function {
                Section("Stack Frame") {
                    ForEach(rows, id: \.self) { r in
                        LabeledContent {
                            Text("\(r.kind) · \(r.references) refs").foregroundStyle(.secondary)
                        } label: {
                            Text("\(r.name)  \(StackFrames.hexOffset(r.offset))").font(.callout.monospaced())
                        }
                    }
                    Button("Edit Stack Frame…") { model.editStackFrame(of: function, select: rows.first?.offset) }.buttonStyle(.link)
                }
            }
        }
        .task(id: Request(address: address, revision: model.annotationRevision)) {
            let p = model.program, a = address
            let r: (Address?, [Row]) = await Background.run("stackInspector") {
                guard let f = p.function(containing: a) ?? p.function(at: a), f.kind == .normal else { return (nil, []) }
                let hits = StackFrames.forProgram(p).accesses(at: a)
                return (f.address, hits.map { Row(name: $0.member.name, offset: $0.member.offset, kind: $0.access.kind.rawValue,
                                                   references: $0.member.accesses.count) })
            }
            guard !Task.isCancelled else { return }
            function = r.0
            rows = r.1
        }
    }
}
