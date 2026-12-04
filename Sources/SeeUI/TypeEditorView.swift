import SwiftUI
import SeeCore
import SeeAnalysis
import SeeTypes
import SeeTools

/// Type editor: the archive's types on the left; for a
/// structure or union, a layout table (offset, size, name, type) with add / insert / delete /
/// clear / rename / retype and resize; a C declaration pane with parse errors; Apply commits
/// through the program's undo stack.
struct TypeEditorView: View {
    let model: DocumentModel
    @State private var types: [TypeDefinition] = []
    @State private var selection: String?
    @State private var filter = ""
    @State private var showBuiltins = false
    @State private var draft: TypeDefinition?
    @State private var dirty = false
    @State private var selectedRow: LayoutRow.ID?
    @State private var typeTexts: [Int: String] = [:]
    @State private var sizeText = ""
    @State private var cText = ""
    @State private var cError: String?
    /// Resolve `#include <…>` in the C pane against the macOS SDK.
    @State private var useSDK = false
    @State private var message: String?
    /// Type-list reloads run off the main actor; the latest one wins.
    @State private var listJob = LatestTask()
    /// An edit or C parse is in flight.
    @State private var busy = false

    init(model: DocumentModel) {
        self.model = model
    }

    private var archive: TypeArchive { TypeArchive.forProgram(model.session.program) }

    var body: some View {
        AdaptiveSplit(minFirst: CGSize(width: 180, height: 140), minSecond: CGSize(width: 360, height: 240),
                      across: 0.28, down: 0.32) {
            typeList.frame(maxWidth: .infinity, maxHeight: .infinity)
        } second: {
            VStack(alignment: .leading, spacing: 8) {
                if let d = draft {
                    header(d)
                    if d.layout != nil { layoutTable(d) } else { summary(d) }
                } else {
                    Text("Select a type, or define one in C below.").foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                Divider()
                cPane
            }
            .padding(10)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear {
            reload()
            inspectRequestedType()
        }
        .onChange(of: model.inspectedType) { inspectRequestedType() }
        .onChange(of: model.annotationRevision) { reload() }
        .onChange(of: showBuiltins) { reload() }
        .onChange(of: selection) { select(selection) }
    }

    // MARK: Type list

    private var typeList: some View {
        VStack(spacing: 6) {
            TextField("Filter", text: $filter).textFieldStyle(.roundedBorder)
            List(filtered, id: \.name, selection: $selection) { t in
                HStack {
                    Image(systemName: icon(t.kind)).foregroundStyle(.secondary)
                    Text(t.name).lineLimit(1)
                    Spacer()
                    if let s = archive.sizeIfKnown(.named(t.name)) { Text("\(s)").foregroundStyle(.secondary).monospacedDigit() }
                }
                .opacity(t.origin == .builtin ? 0.7 : 1)
            }
            HStack {
                Toggle("Builtins", isOn: $showBuiltins).toggleStyle(.checkbox)
                Spacer()
                Button { newStruct() } label: { Image(systemName: "plus") }.help("New structure")
                Button { deleteSelected() } label: { Image(systemName: "minus") }
                    .help("Delete type").disabled(selection.map { archive.definition(named: $0)?.origin == .builtin } ?? true)
            }
        }
        .padding(8)
    }

    private var filtered: [TypeDefinition] {
        filter.isEmpty ? types : types.filter { $0.name.localizedCaseInsensitiveContains(filter) }
    }

    private func icon(_ k: TypeDefinition.Kind) -> String {
        switch k {
        case .struct: "square.stack.3d.up"
        case .union: "square.on.square"
        case .enum: "list.number"
        case .typedef: "arrow.right.square"
        case .function: "function"
        }
    }

    // MARK: Header and summary

    private func header(_ d: TypeDefinition) -> some View {
        ToolbarRow {
            Text("\(d.kind.rawValue) \(d.name)").font(.headline)
            if d.origin != .user { Text(d.origin.rawValue).font(.caption).foregroundStyle(.secondary) }
            Spacer()
            if d.layout != nil {
                Text("Size")
                TextField("size", text: $sizeText).frame(width: 60).onSubmit(resize)
            }
            Button("Revert") { select(selection) }.disabled(!dirty)
            Button("Apply") { applyDraft() }.keyboardShortcut(.return, modifiers: .command).disabled(!dirty || d.origin == .builtin)
        }
    }

    private func summary(_ d: TypeDefinition) -> some View {
        ScrollView {
            Text(CRender.definition(d, resolver: archive)).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: Layout table

    struct LayoutRow: Identifiable, Hashable {
        var id: String
        var offset: Int
        var size: Int
        var name: String
        var type: String
        /// Index into the draft's members; nil for an undefined hole.
        var member: Int?
    }

    private func rows(_ d: TypeDefinition) -> [LayoutRow] {
        guard let l = d.layout else { return [] }
        var out: [LayoutRow] = []
        var cursor = 0
        let isUnion = d.kind == .union
        for (i, m) in l.members.enumerated() {
            let size = archive.sizeIfKnown(m.type) ?? 0
            if !isUnion, !m.isBitfield, m.offset > cursor {
                out.append(LayoutRow(id: "hole\(cursor)", offset: cursor, size: m.offset - cursor, name: "", type: "undefined", member: nil))
            }
            let bits = m.bitSize.map { " : \($0)" } ?? ""
            out.append(LayoutRow(id: "m\(i)", offset: m.offset, size: size, name: m.name, type: archive.describe(m.type) + bits, member: i))
            if !m.isBitfield { cursor = max(cursor, m.offset + size) }
        }
        if !isUnion, l.size > cursor {
            out.append(LayoutRow(id: "hole\(cursor)", offset: cursor, size: l.size - cursor, name: "", type: "undefined", member: nil))
        }
        return out
    }

    private func layoutTable(_ d: TypeDefinition) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Table(rows(d), selection: $selectedRow) {
                TableColumn("Offset") { r in Text("0x" + String(r.offset, radix: 16)).monospacedDigit() }.width(70)
                TableColumn("Size") { r in Text("\(r.size)").monospacedDigit() }.width(50)
                TableColumn("Name") { r in
                    if let i = r.member {
                        TextField("name", text: nameBinding(i)).textFieldStyle(.plain)
                    } else {
                        Text("—").foregroundStyle(.tertiary)
                    }
                }
                TableColumn("Type") { r in
                    if let i = r.member {
                        TextField("type", text: typeBinding(i, current: r.type)).textFieldStyle(.plain)
                            .font(.system(.body, design: .monospaced))
                            .onSubmit { retype(i) }
                    } else {
                        Text("undefined[\(r.size)]").foregroundStyle(.tertiary).font(.system(.body, design: .monospaced))
                    }
                }
            }
            HStack {
                Button("Add Field") { addField(insertBefore: nil) }
                Button("Insert") { addField(insertBefore: selectedMemberIndex) }.disabled(selectedMemberIndex == nil || d.kind == .union)
                Button("Delete") { deleteField(shift: true) }.disabled(selectedMemberIndex == nil)
                Button("Clear") { deleteField(shift: false) }.disabled(selectedMemberIndex == nil || d.kind == .union)
                Spacer()
                if let message { Text(message).font(.caption).foregroundStyle(.secondary).lineLimit(2) }
            }
        }
    }

    private var selectedMemberIndex: Int? {
        guard let id = selectedRow, id.hasPrefix("m") else { return nil }
        return Int(id.dropFirst())
    }

    private func nameBinding(_ i: Int) -> Binding<String> {
        Binding(get: { draft?.layout?.members[safe: i]?.name ?? "" }, set: { newValue in
            mutateLayout { l in if l.members.indices.contains(i) { l.members[i].name = newValue } }
        })
    }

    private func typeBinding(_ i: Int, current: String) -> Binding<String> {
        Binding(get: { typeTexts[i] ?? current }, set: { typeTexts[i] = $0 })
    }

    // MARK: C pane

    private var cPane: some View {
        VStack(alignment: .leading, spacing: 4) {
            ToolbarRow {
                Text("C declarations").font(.subheadline)
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                Toggle("SDK headers", isOn: $useSDK).toggleStyle(.checkbox)
                    .help("Resolve #include <…> against the active macOS SDK")
                Button("Check") { checkC() }.disabled(busy)
                Button("Apply C") { applyC() }.disabled(busy || cText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            TextEditor(text: $cText)
                .font(.system(.body, design: .monospaced))
                .frame(minHeight: 60, idealHeight: 160)
                .onChange(of: cText) { cError = nil }
            if let cError { Text(cError).font(.caption).foregroundStyle(.red).textSelection(.enabled) }
        }
    }

    // MARK: Actions

    private func inspectRequestedType() {
        guard let name = model.inspectedType else { return }
        model.inspectedType = nil
        filter = ""
        reload()
        selection = name
    }

    private func reload() {
        let archive = self.archive
        let builtins = showBuiltins
        listJob.start(priority: .userInitiated) { isCurrent in
            let all = await Background.run("typeList") { archive.allTypes(includeBuiltins: builtins) }
            guard isCurrent() else { return }
            types = all
            if !dirty { select(selection) }
        }
    }

    private func select(_ name: String?) {
        draft = name.flatMap { archive.definition(named: $0) }
        dirty = false
        typeTexts = [:]
        selectedRow = nil
        message = nil
        sizeText = draft?.layout.map { String($0.size) } ?? ""
        if let d = draft { cText = CRender.definition(d, resolver: archive) }
    }

    private func mutateLayout(_ body: (inout StructLayout) -> Void) {
        guard var d = draft else { return }
        switch d.body {
        case .structure(var l): body(&l); d.body = .structure(l)
        case .union(var l): body(&l); d.body = .union(l)
        default: return
        }
        draft = d
        dirty = true
        sizeText = d.layout.map { String($0.size) } ?? sizeText
    }

    private func newStruct() {
        var n = "new_struct", k = 1
        while archive.definition(named: n) != nil { k += 1; n = "new_struct_\(k)" }
        draft = TypeDefinition(name: n, body: .structure(StructLayout(size: 0, alignment: 1, members: [])))
        dirty = true
        sizeText = "0"
        cText = "struct \(n) {\n    int field_0x0;\n};"
    }

    /// Type edits go through the document's edit queue (same undo stack, same order) because
    /// each one re-serialises the archive for the project store.
    private func performEdit<T: Sendable>(_ name: StaticString, _ edit: @escaping @Sendable (TypeArchive) throws(SeeError) -> T,
                                          then: @escaping @MainActor (Result<T, SeeError>) -> Void) {
        let archive = self.archive
        busy = true
        Task {
            let result = await model.edits.perform(name) { () -> Result<T, SeeError> in
                do throws(SeeError) { return .success(try edit(archive)) } catch { return .failure(error) }
            }
            busy = false
            then(result)
        }
    }

    private func deleteSelected() {
        guard let name = selection else { return }
        performEdit("deleteType", { archive throws(SeeError) in try archive.deleteType(name) }) { result in
            switch result {
            case .success:
                selection = nil
                message = "Deleted \(name)"
            case .failure(let error): message = error.message
            }
        }
    }

    private func memberSize(_ m: Member) -> Int { archive.sizeIfKnown(m.type) ?? 1 }

    private func addField(insertBefore index: Int?) {
        guard let d = draft else { return }
        let isUnion = d.kind == .union
        mutateLayout { l in
            let used = Set(l.members.map(\.name))
            var name = "field_new", k = 1
            while used.contains(name) { k += 1; name = "field_new_\(k)" }
            if let index, !isUnion {
                // Insert one undefined byte before the selected member; later members move down.
                let at = l.members[index].offset
                for j in index..<l.members.count { l.members[j].offset += 1 }
                l.members.insert(Member(name: name, offset: at, type: .undefined(size: 1)), at: index)
                l.size += 1
            } else {
                let end = isUnion ? 0 : l.members.map { $0.offset + memberSize($0) }.max() ?? 0
                l.members.append(Member(name: name, offset: end, type: .undefined(size: 1)))
                l.size = max(l.size, end + 1)
            }
        }
        typeTexts = [:]
    }

    private func deleteField(shift: Bool) {
        guard let i = selectedMemberIndex, let d = draft else { return }
        let isUnion = d.kind == .union
        mutateLayout { l in
            guard l.members.indices.contains(i) else { return }
            let removed = l.members.remove(at: i)
            if shift, !isUnion {
                let size = memberSize(removed)
                for j in i..<l.members.count where l.members[j].offset >= removed.offset + size { l.members[j].offset -= size }
                l.size = max(0, l.size - size)
            }
            if isUnion { l.size = l.members.map(memberSize).max() ?? 0 }
        }
        selectedRow = nil
        typeTexts = [:]
    }

    /// Parse the row's type text; the field must still fit before the next member.
    private func retype(_ i: Int) {
        guard let text = typeTexts[i], let d = draft, let l = d.layout, l.members.indices.contains(i) else { return }
        let t: TypeRef
        do throws(SeeError) { t = try archive.parseType(text) } catch { message = error.message; return }
        guard let newSize = archive.sizeIfKnown(t) else { message = "unknown size for \(text)"; return }
        let isUnion = d.kind == .union
        if !isUnion {
            let start = l.members[i].offset
            if let next = l.members.dropFirst(i + 1).first(where: { !$0.isBitfield && $0.offset > start }), start + newSize > next.offset {
                message = "\(text) (\(newSize) bytes) overlaps \(next.name) at 0x\(String(next.offset, radix: 16)); delete or clear it first"
                return
            }
        }
        mutateLayout { l in
            l.members[i].type = t
            l.members[i].bitSize = nil
            l.members[i].bitOffset = nil
            if isUnion { l.size = l.members.map(memberSize).max() ?? 0 }
            else { l.size = max(l.size, l.members[i].offset + newSize) }
            l.alignment = max(l.alignment, (try? archive.alignment(of: t)) ?? 1)
        }
        typeTexts[i] = nil
        message = nil
    }

    private func resize() {
        guard let n = Int(sizeText), n >= 0, let l = draft?.layout else { return }
        let end = l.members.map { $0.offset + memberSize($0) }.max() ?? 0
        guard n >= end else { message = "size must be at least \(end) (end of the last field)"; sizeText = String(l.size); return }
        mutateLayout { $0.size = n }
    }

    private func applyDraft() {
        guard let d = draft else { return }
        let names = d.layout?.members.map(\.name) ?? []
        guard Set(names).count == names.count, !names.contains(where: \.isEmpty) else { message = "field names must be unique and non-empty"; return }
        performEdit("defineType", { archive throws(SeeError) in try archive.define([d]) }) { result in
            switch result {
            case .success:
                dirty = false
                selection = d.name
                message = "Applied \(d.name)"
                reload()
            case .failure(let error): message = error.message
            }
        }
    }

    private var cOptions: PreprocessorOptions {
        var o = archive.preprocessorOptions
        o.useSDK = useSDK
        return o
    }

    private func checkC() {
        let archive = self.archive
        let text = cText
        let options = cOptions
        busy = true
        Task {
            // Preprocessing (#include, SDK headers) and parsing are file I/O and CPU work.
            let result = await EngineAsync.parseC(archive, text, options: options)
            busy = false
            guard text == cText else { return }
            switch result {
            case .success(let decls):
                cError = nil
                message = "\(decls.types.count) types, \(decls.functions.count) prototypes"
            case .failure(let error):
                cError = (error.file.map { "\($0), line" } ?? "Line") + " \(error.line), column \(error.column): \(error.message)"
            }
        }
    }

    private func applyC() {
        let text = cText
        let options = cOptions
        performEdit("defineC", { archive throws(SeeError) in try archive.define(cSource: text, preprocessor: options) }) { result in
            switch result {
            case .success(let r):
                cError = nil
                message = "Defined \((r.defined + r.replaced).joined(separator: ", "))" + (r.signaturesApplied.isEmpty ? "" : "; \(r.signaturesApplied.count) signatures")
                if let first = (r.defined + r.replaced).first { selection = first }
                reload()
            case .failure(let error):
                cError = error.message
            }
        }
    }
}
