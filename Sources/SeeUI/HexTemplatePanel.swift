import SwiftUI
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeTools

extension TemplateField {
    /// Children for `OutlineGroup` (nil for leaves, so no disclosure triangle).
    var childNodes: [TemplateField]? { children.isEmpty ? nil : children }
}

/// Binary templates beside the hex view (docs/binary-templates.md): pick a bundled or user
/// template (or write one), run it over the file or from the cursor, browse the field tree,
/// click a field to select its bytes, and apply the result as data definitions.
struct HexTemplatePanel: View {
    var model: DocumentModel
    var state: HexViewState

    @AppStorage("hexTemplate.name") private var templateName = "macho-header"
    @AppStorage("hexTemplate.custom") private var customSource = "// 010 Editor-style template\nuint magic <format=hex>;\n"
    @State private var scope: BinaryTemplateInfo.Scope = .memory
    @State private var result: TemplateResult?
    @State private var target: TemplateBinding.Target?
    @State private var running = false
    @State private var selectedField: TemplateField.ID?
    @State private var editingSource = false
    @State private var prefix = ""
    @State private var applyMessage: String?
    @State private var skipped: [String] = []
    @State private var setupError: String?

    static let customName = "(custom)"

    private var templates: [BinaryTemplateInfo] { BundledTemplates.all() }

    private var current: BinaryTemplateInfo {
        if templateName == Self.customName {
            return BinaryTemplateInfo(name: Self.customName, title: "Custom", scope: scope, source: customSource)
        }
        return templates.first { $0.name == templateName } ?? BundledTemplates.bundled[0]
    }

    var body: some View {
        VStack(spacing: 0) {
            controls
                .padding(8)
            Divider()
            content
                .frame(maxHeight: .infinity)
            Divider()
            footer
                .padding(8)
        }
        // Fill the pane's height so the controls sit at the top, not centred beside the bytes.
        .frame(maxHeight: .infinity, alignment: .top)
        .sheet(isPresented: $editingSource) { sourceEditor }
        .onAppear { scope = current.scope; restoreSaved() }
    }

    // MARK: Controls

    private var controls: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Picker("Template", selection: $templateName) {
                    ForEach(templates) { t in Text(t.title).tag(t.name) }
                    Divider()
                    Text("Custom…").tag(Self.customName)
                }
                .labelsHidden()
                .onChange(of: templateName) { _, _ in scope = current.scope; restoreSaved() }
                Button("Edit", systemImage: "pencil") { editingSource = true }
                    .labelStyle(.iconOnly)
                    .help(templateName == Self.customName ? "Edit the custom template" : "View or copy this template as a custom one")
            }
            HStack {
                Picker("Scope", selection: $scope) {
                    Text("File").tag(BinaryTemplateInfo.Scope.file)
                    Text("From cursor").tag(BinaryTemplateInfo.Scope.memory)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .help("File: raw file bytes from offset 0. From cursor: mapped bytes from the hex cursor.")
                Button(running ? "Running…" : "Run", systemImage: "play.fill") { run() }
                    .disabled(running)
                    .keyboardShortcut("r", modifiers: [.command, .shift])
            }
        }
    }

    @ViewBuilder private var content: some View {
        if let result, !result.fields.isEmpty {
            List(selection: $selectedField) {
                OutlineGroup(result.fields, children: \.childNodes) { f in
                    row(f).tag(f.id)
                }
            }
            .listStyle(.sidebar)
            .onChange(of: selectedField) { _, id in reveal(id) }
        } else if let setupError {
            ContentUnavailableView("Cannot Run", systemImage: "exclamationmark.triangle", description: Text(setupError))
        } else if let error = result?.error {
            ContentUnavailableView("Template Failed", systemImage: "exclamationmark.triangle", description: Text(error))
        } else {
            ContentUnavailableView("No Template Result", systemImage: "list.bullet.indent",
                                   description: Text("Choose a template and press Run. “From cursor” starts at the hex cursor."))
        }
    }

    private func row(_ f: TemplateField) -> some View {
        HStack(spacing: 6) {
            Image(systemName: symbol(f.kind)).foregroundStyle(.secondary).frame(width: 14)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 4) {
                    Text(f.name).font(.system(.callout, design: .monospaced))
                    Text(f.type).font(.caption2).foregroundStyle(.tertiary)
                }
                if let v = f.value {
                    Text(v).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
                }
            }
            Spacer(minLength: 0)
        }
        .help([target?.address(of: f.offset).map(\.hex) ?? "offset 0x" + String(f.offset, radix: 16), "\(f.size) bytes", f.comment]
            .compactMap { $0 }.joined(separator: " · "))
    }

    private func symbol(_ k: TemplateFieldKind) -> String {
        switch k {
        case .structure: "curlybraces"
        case .array: "square.stack.3d.up"
        case .string, .chars: "textformat"
        case .enumeration: "list.bullet"
        case .float: "function"
        case .integer, .character: "number"
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let result {
                let fieldAtCursor = state.cursor.flatMap { target?.offset(of: $0) }.flatMap { result.field(containing: $0) }
                if let f = fieldAtCursor, let path = result.path(to: f.id) {
                    Text("Cursor: \(path)").font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                ForEach(Array(result.messages.prefix(4).enumerated()), id: \.offset) { _, m in
                    Text(m).font(.caption).foregroundStyle(m.hasPrefix("warning") ? .orange : .secondary).lineLimit(2)
                }
                if let e = result.error, !result.fields.isEmpty {
                    Text(e).font(.caption).foregroundStyle(.red).lineLimit(3)
                }
                HStack {
                    TextField("Name prefix", text: $prefix, prompt: Text("Name prefix (optional)"))
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                    Button("Apply as Data") { apply() }
                        .controlSize(.small)
                        .disabled(result.fields.isEmpty || running)
                        .help("Define each field as a data item (one undoable edit); with a prefix, name the top-level fields")
                }
                if let applyMessage { Text(applyMessage).font(.caption).foregroundStyle(.secondary) }
                if !skipped.isEmpty {
                    DisclosureGroup("Fields not applied (\(skipped.count))") {
                        ScrollView {
                            VStack(alignment: .leading, spacing: 2) {
                                ForEach(Array(skipped.prefix(500).enumerated()), id: \.offset) { _, line in
                                    Text(line).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(maxHeight: 120)
                    }
                    .font(.caption)
                }
                Text("\(result.allFields.count) fields · \(String(format: "%.0f", result.duration * 1000)) ms")
                    .font(.caption2).foregroundStyle(.tertiary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var sourceEditor: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(templateName == Self.customName ? "Custom Template" : current.title).font(.headline)
            Text("A subset of 010 Editor's .bt language: structs, typedefs, enums, arrays, if/while/for/switch, locals, FTell/FSeek/ReadUInt…, Printf. Save .bt files in \(BundledTemplates.userDirectory.path) to list them here.")
                .font(.caption).foregroundStyle(.secondary)
            if templateName == Self.customName {
                TextEditor(text: $customSource)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                if let err = BinaryTemplate.validate(customSource) { Text(err).font(.caption).foregroundStyle(.red) }
            } else {
                ScrollView { Text(current.source).font(.system(.callout, design: .monospaced)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
            }
            HStack {
                if templateName != Self.customName {
                    Button("Copy to Custom") { customSource = current.source; templateName = Self.customName }
                }
                Spacer()
                Button("Done") { editingSource = false }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(width: 640, height: 520)
    }

    // MARK: Actions

    private func run() {
        let t = current
        let scope = self.scope
        let start = scope == .memory ? state.cursor : nil
        let image = model.program.image
        running = true
        applyMessage = nil
        skipped = []
        let program = model.program
        Task {
            let outcome: Result<(TemplateBinding.Target, TemplateResult), SeeError> = await Background.run("template") {
                do throws(SeeError) {
                    let target = try TemplateBinding.target(image: image, scope: scope, address: start)
                    let r = BinaryTemplate.run(t.source, input: target.input, options: TemplateBinding.options(for: t))
                    TemplateRuns.forProgram(program).record(.init(template: t.name, scope: target.scope, start: target.start, result: r))
                    return .success((target, r))
                } catch { return .failure(error) }
            }
            running = false
            switch outcome {
            case .success(let (tg, r)):
                target = tg
                result = r
                setupError = nil
            case .failure(let e):
                setupError = e.message
                result = nil
            }
        }
    }

    private func reveal(_ id: TemplateField.ID?) {
        guard let id, let f = result?.allFields.first(where: { $0.id == id }), let a = target?.address(of: f.offset) else { return }
        state.view?.select(a..<(a + UInt64(max(1, f.size))))
    }

    private func apply() {
        guard let result, let target else { return }
        let program = model.program
        let prefix = self.prefix.trimmingCharacters(in: .whitespaces)
        running = true
        Task {
            let report = await Background.run("templateApply") {
                TemplateBinding.apply(result, target: target, program: program, namePrefix: prefix.isEmpty ? nil : prefix)
            }
            running = false
            applyMessage = "Defined \(report.defined) items" + (report.named > 0 ? ", named \(report.named)" : "")
                + (report.skipped.isEmpty ? "" : ", skipped \(report.skipped.count)") + ". Undo reverts all."
            skipped = report.skipped
        }
    }

    /// Show the result saved in the project from this template's last run, if any.
    private func restoreSaved() {
        guard !running, let run = TemplateRuns.forProgram(model.program).run(named: current.name) else { return }
        guard let tg = try? TemplateBinding.target(image: model.program.image, scope: run.scope, address: run.start) else { return }
        scope = run.scope
        target = tg
        result = run.result
        setupError = nil
        applyMessage = nil
        skipped = []
    }
}
