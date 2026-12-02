import SwiftUI
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeTools

// MARK: Preferences

/// Settings → Analysis: the default analysis options for binaries whose project stores none,
/// and whether opening a binary asks first (Ghidra's "Analyze now?").
nonisolated enum AnalysisPreferences {
    static let defaultsKey = "analysisDefaultOptions"
    static let askOnOpenKey = "askAnalysisOnOpen"

    static var defaults: AnalysisOptions {
        get { UserDefaults.standard.string(forKey: defaultsKey).flatMap(AnalysisOptions.decode) ?? .defaults }
        set {
            UserDefaults.standard.set(newValue.isDefault ? nil : newValue.encoded(), forKey: defaultsKey)
            AppModel.documentWorkspace.defaultAnalysisOptions = newValue
        }
    }

    static var askOnOpen: Bool { UserDefaults.standard.bool(forKey: askOnOpenKey) }

    /// Push the stored defaults into the document workspace (at launch).
    static func apply() { AppModel.documentWorkspace.defaultAnalysisOptions = defaults }
}

enum AnalysisSheetPurpose: Identifiable {
    /// Shown when a binary opens and Settings asks before analysing.
    case onOpen
    /// Analysis → Options…
    case options
    var id: Int { self == .onOpen ? 0 : 1 }
}

// MARK: Document actions

extension DocumentModel {
    var isAnalyzing: Bool { !status.isComplete }

    func showAnalysisOptions() { analysisSheet = .options }

    /// Start analysis after the on-open prompt, or re-run the whole program.
    func reanalyzeProgram() { runAnalysis(scope: .program, analyzers: nil, title: "Re-analyze program") }

    func reanalyzeFunction() {
        guard let a = selection, let f = program.function(containing: a) ?? program.function(at: a) else { return }
        runAnalysis(scope: .ranges([f.lowAddress..<max(f.highAddress, f.lowAddress + 1)]), analyzers: nil,
                    title: "Re-analyze \(program.name(at: f.address) ?? f.address.hex)")
    }

    /// The hex/listing byte selection, else the current function.
    var analysisSelection: Range<Address>? {
        if let r = m6.byteSelection, r.count > 1 { return r }
        guard let a = selection, let f = program.function(containing: a) else { return nil }
        return f.lowAddress..<max(f.highAddress, f.lowAddress + 1)
    }

    func reanalyzeSelection() {
        guard let r = analysisSelection else { return }
        runAnalysis(scope: .ranges([r]), analyzers: nil, title: "Re-analyze \(r.lowerBound.hex)–\(r.upperBound.hex)")
    }

    /// One Shot: run one analyzer once over the program (or the selection when it supports scope).
    func oneShot(_ analyzer: AnalyzerDescriptor, selectionOnly: Bool) {
        let scope: AnalysisScope = selectionOnly && analyzer.supportsScope ? analysisSelection.map { .ranges([$0]) } ?? .program : .program
        runAnalysis(scope: scope, analyzers: [analyzer.id], title: "One Shot: \(analyzer.name)")
    }

    func cancelAnalysis() { session.cancelAnalysis() }

    /// First analysis of a binary opened without one (prompt or "Don't Analyze").
    func startInitialAnalysis() {
        AppModel.documentWorkspace.startAnalysis(session, qos: .utility)
    }

    private func runAnalysis(scope: AnalysisScope, analyzers: [String]?, title: String) {
        log("\(title)…")
        let task = session.reanalyze(scope: scope, analyzers: analyzers)
        Task { @MainActor [weak self] in
            let r = await task.value
            guard let self else { return }
            let c = r.changes
            let what = c.isEmpty ? "no changes"
                : "+\(c.functionsAdded) −\(c.functionsRemoved) ~\(c.functionsChanged) functions, \(c.names) names, \(c.referenceSites) reference sites, \(c.strings) strings"
            self.log("\(title) \(r.cancelled ? "cancelled" : "done"): \(what)\(r.undoable ? " (⌘Z undoes)" : "")", isError: r.cancelled)
            self.annotationRevision += 1
        }
    }
}

// MARK: Editor

/// Analyzer list (grouped by stage, with enable toggles) and the selected analyzer's options.
struct AnalysisOptionsEditor: View {
    @Binding var options: AnalysisOptions
    /// When set, analyzers that do not apply to this image are shown dimmed.
    var image: LoadedImage?
    @State private var selected: String? = AnalyzerRegistry.all.first?.id
    private let analyzers = AnalyzerRegistry.all

    var body: some View {
        HSplitView {
            List(selection: $selected) {
                ForEach(AnalysisStage.allCases, id: \.self) { stage in
                    let items = analyzers.filter { $0.stage == stage }
                    if !items.isEmpty {
                        Section(stage.title) {
                            ForEach(items) { d in row(d).tag(d.id) }
                        }
                    }
                }
            }
            .frame(minWidth: 250, idealWidth: 270)
            detail
                .frame(minWidth: 300, idealWidth: 360, maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
    }

    private func row(_ d: AnalyzerDescriptor) -> some View {
        let applies = image.map(d.applies(to:)) ?? true
        return Toggle(isOn: Binding(get: { options.isEnabled(d) }, set: { options.setEnabled(d.id, $0) })) {
            Text(d.name).foregroundStyle(applies ? .primary : .tertiary)
        }
        .help(applies ? d.summary : "Does not apply to this binary")
    }

    @ViewBuilder private var detail: some View {
        if let id = selected, let d = AnalyzerRegistry.analyzer(id) {
            Form {
                Section {
                    Text(d.summary).fixedSize(horizontal: false, vertical: true)
                    LabeledContent("Identifier", value: d.id).textSelection(.enabled)
                    LabeledContent("Stage", value: d.stage.title)
                    if let image, !d.applies(to: image) {
                        Label("Does not apply to this binary", systemImage: "info.circle").foregroundStyle(.secondary)
                    }
                } header: { Text(d.name) }
                if !d.options.isEmpty {
                    Section("Options") {
                        ForEach(d.options) { opt in optionControl(d, opt) }
                    }
                }
            }
            .formStyle(.grouped)
        } else {
            Text("Select an analyzer").foregroundStyle(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func binding(_ d: AnalyzerDescriptor, _ opt: AnalyzerOption) -> Binding<AnalyzerOptionValue> {
        Binding(get: { options.value(d.id, opt.key) ?? opt.defaultValue },
                set: { try? options.setValue(d.id, opt.key, $0) })
    }

    @ViewBuilder private func optionControl(_ d: AnalyzerDescriptor, _ opt: AnalyzerOption) -> some View {
        let b = binding(d, opt)
        VStack(alignment: .leading, spacing: 4) {
            switch opt.kind {
            case .bool:
                Toggle(opt.name, isOn: Binding(get: { b.wrappedValue.boolValue ?? false }, set: { b.wrappedValue = .bool($0) }))
            case .int:
                let range = opt.range.map { Int($0.lowerBound)...Int($0.upperBound) } ?? 0...Int.max
                LabeledContent(opt.name) {
                    HStack {
                        TextField("", value: Binding(get: { b.wrappedValue.intValue ?? 0 }, set: { b.wrappedValue = .int(min(max($0, range.lowerBound), range.upperBound)) }),
                                  format: .number.grouping(.never))
                            .frame(width: 90).multilineTextAlignment(.trailing)
                        Stepper("", value: Binding(get: { b.wrappedValue.intValue ?? 0 }, set: { b.wrappedValue = .int($0) }), in: range).labelsHidden()
                    }
                }
            case .double:
                LabeledContent(opt.name) {
                    TextField("", value: Binding(get: { b.wrappedValue.doubleValue ?? 0 }, set: { b.wrappedValue = .double($0) }), format: .number)
                        .frame(width: 90).multilineTextAlignment(.trailing)
                }
            case .string:
                TextField(opt.name, text: Binding(get: { b.wrappedValue.description }, set: { b.wrappedValue = .string($0) }))
            case .choice:
                Picker(opt.name, selection: Binding(get: { b.wrappedValue.description }, set: { b.wrappedValue = .string($0) })) {
                    ForEach(opt.choices, id: \.self) { Text($0).tag($0) }
                }
            }
            Text(opt.summary).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

// MARK: Sheet

/// Analysis → Options… and the on-open "Analyze now?" prompt. Saves into the project.
struct AnalysisOptionsSheet: View {
    var model: DocumentModel
    var purpose: AnalysisSheetPurpose
    @State private var options: AnalysisOptions
    @Environment(\.dismiss) private var dismiss

    init(model: DocumentModel, purpose: AnalysisSheetPurpose) {
        self.model = model
        self.purpose = purpose
        _options = State(initialValue: model.session.analysisOptions)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text(purpose == .onOpen ? "Analyze \(model.program.url.lastPathComponent) now?" : "Analysis Options").font(.headline)
                Text(purpose == .onOpen
                     ? "Choose the analyzers to run. The choice is saved with this binary's project."
                     : "Saved with this binary's project. Re-analyze Program applies the changes; One Shot runs a single analyzer.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            .padding(16)
            Divider()
            AnalysisOptionsEditor(options: $options, image: model.program.image)
                .frame(minHeight: 380)
            Divider()
            HStack {
                Button("Restore Defaults") { options = AppModel.documentWorkspace.defaultAnalysisOptions }
                Spacer()
                if purpose == .onOpen {
                    Button("Don't Analyze") {
                        model.session.setAnalysisOptions(options)
                        model.program.markNotAnalyzed()
                        dismiss()
                    }
                    .keyboardShortcut(.cancelAction)
                    Button("Analyze") {
                        model.session.setAnalysisOptions(options)
                        model.startInitialAnalysis()
                        dismiss()
                    }
                    .keyboardShortcut(.defaultAction)
                } else {
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    Button("Save") { model.session.setAnalysisOptions(options); dismiss() }
                    Button("Save and Re-analyze") {
                        model.session.setAnalysisOptions(options)
                        model.reanalyzeProgram()
                        dismiss()
                    }
                    .keyboardShortcut(.defaultAction)
                }
            }
            .padding(16)
        }
        .frame(width: 720, height: 560)
    }
}

// MARK: Settings tab

struct AnalysisSettings: View {
    @AppStorage(AnalysisPreferences.askOnOpenKey) private var askOnOpen = false
    @State private var options = AnalysisPreferences.defaults

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Toggle("Show analysis options when opening a binary", isOn: $askOnOpen)
            Text("Default analyzers and options for binaries whose project has none of its own. Analysis → Options… changes one binary's.")
                .font(.callout).foregroundStyle(.secondary)
            AnalysisOptionsEditor(options: $options, image: nil)
                .frame(height: 360)
                .onChange(of: options) { _, o in AnalysisPreferences.defaults = o }
            HStack {
                Spacer()
                Button("Restore Defaults") { options = .defaults }.disabled(options.isDefault)
            }
        }
        .padding(4)
    }
}

// MARK: Menu

/// Analysis menu: Options…, Re-analyze (program, function, selection), One Shot, Cancel.
struct AnalysisCommands: View {
    var doc: DocumentModel?

    var body: some View {
        Button("Options…") { doc?.showAnalysisOptions() }
            .keyboardShortcut("a", modifiers: [.command, .option, .shift])
            .disabled(doc == nil)
        Divider()
        Button("Re-analyze Program") { doc?.reanalyzeProgram() }
            .keyboardShortcut("r", modifiers: [.command, .control])
            .disabled(doc == nil)
        Button("Re-analyze Function") { doc?.reanalyzeFunction() }
            .disabled(doc?.currentFunctionAddress == nil)
        Button("Re-analyze Selection") { doc?.reanalyzeSelection() }
            .disabled(doc?.analysisSelection == nil)
        Menu("One Shot") {
            ForEach(AnalyzerRegistry.all) { d in
                Button(d.name) { doc?.oneShot(d, selectionOnly: false) }
                    .disabled(doc.map { !d.applies(to: $0.program.image) } ?? true)
            }
        }
        .disabled(doc == nil)
        Divider()
        Button("Cancel Analysis") { doc?.cancelAnalysis() }
            .keyboardShortcut(".", modifiers: [.command, .option])
            .disabled(doc?.isAnalyzing != true)
    }
}
