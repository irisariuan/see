import SwiftUI
import AppKit
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeTypes
import SeeTools

// MARK: - Navigator: Swift

/// Swift types grouped by module and kind, with fields, cases, vtable methods, overrides,
/// requirements and conformances. Selecting a row with an address navigates there.
struct SwiftNavigatorList: View {
    var model: DocumentModel
    var query: String
    @State private var tree: OutlineTree?
    @State private var built: Request?

    private struct Request: Equatable {
        var query: String
        var loaded: Bool
        /// Method titles come from program names, so renames rebuild (off the main actor).
        var revision: Int
    }

    var body: some View {
        let request = Request(query: query, loaded: model.m6.swift != nil,
                              revision: model.functionsRevision << 32 | model.annotationRevision)
        // A lazy AppKit outline: rows exist only for expanded nodes, and a rebuild is one reload.
        // (A SwiftUI List of nested DisclosureGroups re-diffed the whole tree on the main actor
        // after every rename: seconds on large binaries.)
        Group {
            if let tree {
                LazyOutlineView(tree: tree, onSelect: { model.go(to: $0) }, menu: { RowMenu.menu(model: model, address: $0) })
            } else {
                Color.clear
            }
        }
        .overlay {
            if model.m6.swift == nil || built != request && (tree?.roots.isEmpty ?? true) { ProgressView().controlSize(.small) }
            else if tree?.roots.isEmpty ?? true {
                if query.isEmpty { ContentUnavailableView("No Swift Metadata", systemImage: "swift", description: Text("This image has no Swift type metadata.")) }
                else { ContentUnavailableView.search(text: query) }
            }
        }
        .task(id: request) {
            guard let meta = model.m6.swift else { return }
            if !query.isEmpty { try? await Task.sleep(for: .milliseconds(120)) }
            guard !Task.isCancelled else { return }
            let program = model.program
            let names = model.m6.displayNames
            let q = query
            let result = await Background.run("m6View") { () -> OutlineTree in
                let nav = SwiftNavigator.build(meta, filter: q) { program.name(at: $0).map(names.pretty) }
                func convert(_ n: SwiftNavNode) -> OutlineNode {
                    OutlineNode(id: n.id, title: n.title, detail: n.detail, symbol: n.symbol, address: n.address,
                                children: (n.children ?? []).map(convert))
                }
                // Expand modules and kind groups while filtering; a single module always.
                return OutlineTree(roots: nav.map(convert), expandDepth: !q.isEmpty ? 2 : (nav.count == 1 ? 1 : 0))
            }
            guard !Task.isCancelled else { return }
            tree = result
            built = request
        }
    }
}

// MARK: - Navigator: Types

/// Types in the project's archive (user, recovered, imported from debug info or headers).
/// Selecting one opens it in the Type Editor.
struct TypesNavigatorList: View {
    var model: DocumentModel
    var query: String
    @State private var rows: [Row] = []
    @State private var selection: String?
    @State private var loaded = false

    struct Row: Identifiable, Hashable, Sendable {
        var id: String { name }
        var name: String
        var kind: TypeDefinition.Kind
        var origin: TypeDefinition.Origin
        var size: Int?
    }

    private struct Request: Equatable { var query: String; var revision: Int }

    var body: some View {
        List(rows, selection: $selection) { r in
            HStack {
                Image(systemName: icon(r.kind)).foregroundStyle(.secondary).frame(width: 16)
                Text(r.name).lineLimit(1)
                Spacer(minLength: 4)
                Text(origin(r.origin)).font(.caption).foregroundStyle(.tertiary)
                if let s = r.size { Text("\(s)").font(.caption.monospacedDigit()).foregroundStyle(.tertiary) }
            }
            .tag(r.name)
            .contextMenu {
                Button("Edit Type…") { model.inspectType(named: r.name) }
            }
        }
        .overlay {
            if !loaded { ProgressView().controlSize(.small) }
            else if rows.isEmpty {
                if query.isEmpty {
                    ContentUnavailableView {
                        Label("No Types", systemImage: "square.stack.3d.up")
                    } description: {
                        Text("Recover a structure from a pseudocode variable, import a C header, or import types from debug info.")
                    } actions: {
                        Button("Import C Header…") { model.chooseCHeader() }
                    }
                } else { ContentUnavailableView.search(text: query) }
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { TypeLibrariesFooter(model: model) }
        .onChange(of: selection) { _, name in
            guard let name else { return }
            Task { @MainActor in model.inspectType(named: name) }
        }
        .task(id: Request(query: query, revision: model.annotationRevision)) {
            let program = model.program
            let q = query
            let result = await Background.run("m6View") { () -> [Row] in
                let archive = TypeArchive.forProgram(program)
                return archive.allTypes(includeBuiltins: false)
                    .filter { q.isEmpty || $0.name.lowercased().contains(q) }
                    .map { Row(name: $0.name, kind: $0.kind, origin: $0.origin, size: archive.sizeIfKnown(.named($0.name))) }
            }
            guard !Task.isCancelled else { return }
            rows = result
            loaded = true
        }
    }

    private func icon(_ k: TypeDefinition.Kind) -> String {
        switch k {
        case .struct: "square.stack.3d.up"
        case .union: "square.stack.3d.down.right"
        case .enum: "list.number"
        case .typedef: "arrow.right.square"
        case .function: "function"
        }
    }

    private func origin(_ o: TypeDefinition.Origin) -> String {
        o == .debugInfo ? "debug info" : o.rawValue
    }
}

// MARK: - Navigator: debug info indicator

/// Footer of the sidebar: where symbols come from, with a shortcut to load or apply them.
struct DebugInfoIndicator: View {
    var model: DocumentModel

    var body: some View {
        let m6 = model.m6
        if let s = m6.debugSummary {
            HStack(spacing: 6) {
                Image(systemName: "ladybug").foregroundStyle(s.uuidMatch == false ? Color.orange : Color.green)
                Text(s.source.kind == .dsym ? "dSYM" : s.source.kind == .goPclntab ? "Go pclntab" : "Debug Info").font(.callout)
                Text("\(s.unitCount) unit\(s.unitCount == 1 ? "" : "s")").font(.caption).foregroundStyle(.secondary)
                Spacer()
                Menu {
                    Button("Apply Debug Info") { model.applyDebugInfo() }.disabled(m6.applyingDebugInfo)
                    Button("Show Debug Info Browser") { ToolWindows.showInDocument(.debugInfo, for: model) }
                    Button("Show Source Lines") {
                        UserDefaults.standard.set(true, forKey: "showSourceLines")
                    }
                    Divider()
                    Button("Load Symbols…") { model.loadSymbols() }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .accessibilityLabel("Debug info actions")
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .help("\(s.source.path)\(s.uuidMatch == false ? " (UUID does not match)" : "")\n\(s.languages.joined(separator: ", "))")
            .accessibilityElement(children: .combine)
        }
    }
}

// MARK: - Inspector: M6 sections

/// Metadata, debug info, format facts and data type for the selected address. Computed off the
/// main actor and cached per address and revision.
struct M6InspectorSections: View {
    var model: DocumentModel
    var address: Address
    @State private var facts: AddressFacts?
    @State private var line: DebugInfoQueries.SourceLine?
    @State private var function: DebugInfoQueries.Function?
    @State private var debugAddress: Address?

    private struct Request: Equatable {
        var address: Address
        var revision: Int
        var indexed: Bool
    }

    private struct DebugRequest: Equatable {
        var address: Address
        var path: String?
        var available: Bool
    }

    var body: some View {
        let shown = facts?.address == address ? facts : nil
        Group {
            if let f = shown, let objc = f.objc {
                Section("Objective-C") {
                    LabeledContent("Method", value: objc.displayName)
                    LabeledContent("Class") {
                        Button(objc.readableName) { model.showNavigator(.objc); model.filter = objc.readableName }.buttonStyle(.link)
                    }
                    if let c = objc.category { LabeledContent("Category", value: c) }
                    if let s = objc.superclass { LabeledContent("Superclass", value: model.prettyName(s)) }
                    if let t = objc.types { LabeledContent("Type Encoding") { Text(t).font(.callout.monospaced()).textSelection(.enabled) } }
                }
            }
            if let f = shown, !f.swift.isEmpty {
                Section("Swift") {
                    ForEach(Array(f.swift.enumerated()), id: \.offset) { _, role in
                        LabeledContent {
                            Text(role.detail).textSelection(.enabled)
                        } label: {
                            Button(role.owner) { model.revealSwiftType(role.typeName) }
                                .buttonStyle(.link)
                                .help("Reveal \(role.typeName) in the Swift navigator")
                        }
                    }
                }
            }
            if model.m6.hasDebugInfo, debugAddress == address, line != nil || function != nil {
                Section("Debug Info") {
                    if let line {
                        LabeledContent("Source") {
                            Text("\(line.fileName):\(line.line):\(line.column)").font(.callout.monospaced()).textSelection(.enabled)
                        }
                        .help(line.file)
                    }
                    if let function {
                        Text(function.declaration).font(.callout.monospaced()).textSelection(.enabled)
                        if let file = function.declFile, let l = function.declLine {
                            LabeledContent("Declared", value: "\((file as NSString).lastPathComponent):\(l)")
                        }
                        ForEach(Array(function.parameters.enumerated()), id: \.offset) { _, p in
                            LabeledContent(p.name.isEmpty ? "(unnamed)" : p.name) {
                                Text(p.type).font(.callout.monospaced())
                            }
                        }
                    }
                }
            }
            if let f = shown {
                Section("Binary") {
                    ForEach(f.binary) { fact in
                        LabeledContent(fact.label) {
                            if let link = fact.link {
                                Button(fact.value) { model.go(to: link) }.buttonStyle(.link)
                            } else {
                                Text(fact.value).textSelection(.enabled).lineLimit(2).truncationMode(.middle)
                            }
                        }
                    }
                }
                if f.dataType != nil || !model.program.image.isExecutable(address) {
                Section("Data Type") {
                    if let t = f.dataType {
                        LabeledContent("Type") { Text(t.type).font(.callout.monospaced()) }
                        if !t.fields.isEmpty {
                            DisclosureGroup("Fields (\(t.fields.count))") {
                                ForEach(t.fields) { field in
                                    HStack {
                                        Text("+\(field.offset)").font(.caption.monospaced()).foregroundStyle(.tertiary).frame(width: 36, alignment: .trailing)
                                        Text(field.name).lineLimit(1)
                                        Spacer()
                                        Text(field.value ?? field.type).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                                    }
                                    .help("\(field.type) \(field.name) at +\(field.offset)")
                                }
                            }
                        }
                    }
                    HStack {
                        Button(f.dataType?.definition != nil ? "Edit Type…" : "Set Type…") { model.editDataType(at: address) }
                        if let t = f.dataType {
                            Button("Clear Type") {
                                Task { _ = await model.applyRetype(.global(address: address, current: t.type), text: "") }
                            }
                        }
                    }
                    .buttonStyle(.link)
                }
                }
            }
        }
        .task(id: Request(address: address, revision: model.annotationRevision, indexed: model.m6.index != nil)) {
            guard let index = model.m6.index else { return }
            let program = model.program
            let a = address
            let computed = await Background.run("m6View") {
                AddressFacts.compute(program: program, index: index, address: a)
            }
            guard !Task.isCancelled else { return }
            facts = computed
        }
        .task(id: DebugRequest(address: address, path: model.m6.debugPath, available: model.m6.hasDebugInfo)) {
            guard model.m6.hasDebugInfo else { return }
            try? await Task.sleep(for: .milliseconds(80))
            guard !Task.isCancelled else { return }
            let session = model.session
            let path = model.m6.debugPath
            let a = address
            let result = await Background.run("m6View") {
                (DebugInfoQueries.sourceLine(session, at: a, dsymPath: path), DebugInfoQueries.function(session, containing: a, dsymPath: path))
            }
            guard !Task.isCancelled else { return }
            line = result.0
            function = result.1
            debugAddress = a
        }
    }
}

/// The pseudocode variable under the caret: its type, Retype…, Recover Structure and a jump
/// to the structure it points to.
struct VariableInspectorSection: View {
    var model: DocumentModel
    var variable: VariableSelection
    @State private var info: Info?

    private struct Info: Equatable {
        var key: String
        var userType: String?
        var declared: String?
        var structName: String?
    }

    private struct Request: Equatable {
        var variable: VariableSelection
        var revision: Int
        var decompiled: Address?
    }

    var body: some View {
        let key = variable.function.hex + variable.name
        let shown = info?.key == key ? info : nil
        Section(variable.isParameter ? "Parameter" : "Local Variable") {
            LabeledContent("Name", value: variable.displayName)
            if variable.displayName != variable.name { LabeledContent("Decompiler Name", value: variable.name) }
            LabeledContent("Type") {
                Text(shown?.userType ?? shown?.declared ?? "—").font(.callout.monospaced()).textSelection(.enabled)
            }
            if shown?.userType != nil { LabeledContent("Source", value: "set by user") }
            HStack {
                Button("Retype…") { model.retypeVariable(variable, current: shown?.userType ?? shown?.declared ?? "") }
                Button("Recover Structure") { model.recoverStructure(function: variable.function, variable: variable.name) }
                if let s = shown?.structName {
                    Button("Show \(s)") { model.inspectType(named: s) }
                }
            }
            .buttonStyle(.link)
        }
        .task(id: Request(variable: variable, revision: model.annotationRevision, decompiled: model.decompiled?.address)) {
            let program = model.program
            let decompiled = model.decompiled
            let v = variable
            let computed = await Background.run("m6View") { () -> Info in
                let archive = TypeArchive.forProgram(program)
                let user = archive.localTypes(function: v.function)[v.name]
                let declared = decompiled.flatMap { $0.address == v.function ? VariableSelection.declaredType(of: v.name, in: $0) : nil }
                var structName = user.flatMap(AddressFacts.rootName)
                if structName == nil, let d = declared {
                    let base = d.replacingOccurrences(of: "*", with: "").replacingOccurrences(of: "struct ", with: "")
                        .trimmingCharacters(in: .whitespaces)
                    structName = base
                }
                if let s = structName, archive.definition(named: s)?.layout == nil { structName = nil }
                return Info(key: v.function.hex + v.name, userType: user?.cName(archive), declared: declared, structName: structName)
            }
            guard !Task.isCancelled else { return }
            info = computed
        }
    }
}

// MARK: - Retype sheet

struct RetypeSheet: View {
    var model: DocumentModel
    var target: RetypeTarget
    @State private var text: String
    @State private var error: String?
    @State private var busy = false
    @Environment(\.dismiss) private var dismiss

    init(model: DocumentModel, target: RetypeTarget) {
        self.model = model
        self.target = target
        switch target {
        case .local(_, _, _, let current), .global(_, let current): _text = State(initialValue: current)
        }
    }

    private var title: String {
        switch target {
        case .local(_, _, let display, _): "Retype \(display)"
        case .global(let a, _): "Set Type at \(a.hex)"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.headline)
            Text("Enter a C type, such as `struct point *` or `uint32_t[4]`. Leave it empty to remove the type.")
                .font(.callout).foregroundStyle(.secondary)
            TextField("Type", text: $text).font(Theme.codeFont).onSubmit(save)
            if let error { Text(error).font(.caption).foregroundStyle(.red).textSelection(.enabled) }
            HStack {
                Button("Type Editor…") { ToolWindows.showInDocument(.typeEditor, for: model); dismiss() }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Apply", action: save).keyboardShortcut(.defaultAction).buttonStyle(.glassProminent).disabled(busy)
            }
        }
        .padding(20)
        .frame(width: 440)
    }

    private func save() {
        busy = true
        Task {
            let message = await model.applyRetype(target, text: text)
            busy = false
            if let message { error = message } else { dismiss() }
        }
    }
}

// MARK: - Debug info banner

/// Non-blocking prompt shown when debug info matching the binary is found.
struct DebugInfoBanner: View {
    var model: DocumentModel

    var body: some View {
        if let f = model.m6.symbolFetch {
            SymbolFetchRow(status: f) {
                model.m6.symbolJob.cancel()
                model.m6.symbolFetch = nil
            }
        }
        if model.m6.showDebugBanner, let s = model.m6.debugSummary {
            HStack(spacing: 10) {
                Image(systemName: "ladybug.fill").foregroundStyle(.green)
                VStack(alignment: .leading, spacing: 1) {
                    Text(s.source.kind == .dsym ? "Found a matching dSYM" : "This binary has debug info").fontWeight(.semibold)
                    Text("\((s.source.path as NSString).lastPathComponent) · \(s.unitCount) compile units. Apply names and show source lines?")
                        .font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Spacer()
                if model.m6.applyingDebugInfo { ProgressView().controlSize(.small) }
                Button("Apply Debug Info") {
                    UserDefaults.standard.set(true, forKey: "showSourceLines")
                    model.applyDebugInfo()
                }
                .buttonStyle(.glassProminent)
                .disabled(model.m6.applyingDebugInfo)
                Button("Not Now") { model.dismissDebugBanner() }
                    .buttonStyle(.glass)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(Color(nsColor: .windowBackgroundColor))
            .overlay(alignment: .bottom) { Divider() }
            .accessibilityElement(children: .contain)
        }
    }
}

// MARK: - Command palette

/// ⌘K: every document command, filtered as you type.
struct CommandPalette: View {
    var model: DocumentModel
    @State private var text = ""
    @State private var highlighted = 0
    @State private var commands: [PaletteCommand] = []
    @Environment(\.dismiss) private var dismiss
    @FocusState private var focused: Bool

    private var results: [PaletteCommand] {
        let q = text.lowercased().trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return commands }
        let words = q.split(separator: " ")
        return commands.filter { c in
            let hay = (c.title + " " + c.category).lowercased()
            return words.allSatisfy { hay.contains($0) }
        }
    }

    var body: some View {
        let rows = results
        VStack(spacing: 0) {
            HStack {
                Image(systemName: "command").foregroundStyle(.secondary)
                TextField("Type a command", text: $text)
                    .textFieldStyle(.plain)
                    .font(.title3)
                    .focused($focused)
                    .onSubmit { run(rows) }
                    .onKeyPress(.downArrow) { highlighted = min(rows.count - 1, highlighted + 1); return .handled }
                    .onKeyPress(.upArrow) { highlighted = max(0, highlighted - 1); return .handled }
            }
            .padding(14)
            Divider()
            List(Array(rows.enumerated()), id: \.element.id) { i, c in
                HStack {
                    Text(c.title).foregroundStyle(c.isEnabled ? .primary : .tertiary)
                    Text(c.category).font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    if let s = c.shortcut { Text(s).font(.callout.monospaced()).foregroundStyle(.secondary) }
                }
                .listRowBackground(i == highlighted ? Color.accentColor.opacity(0.2) : Color.clear)
                .contentShape(Rectangle())
                .onTapGesture { highlighted = i; run(rows) }
            }
            .listStyle(.plain)
            .frame(height: 340)
        }
        .frame(width: 560)
        .onAppear {
            commands = model.paletteCommands()
            focused = true
        }
        .onChange(of: text) { highlighted = 0 }
        .onKeyPress(.escape) { dismiss(); return .handled }
    }

    private func run(_ rows: [PaletteCommand]) {
        guard rows.indices.contains(highlighted), rows[highlighted].isEnabled else { NSSound.beep(); return }
        let c = rows[highlighted]
        dismiss()
        Task { @MainActor in c.run() }
    }
}
