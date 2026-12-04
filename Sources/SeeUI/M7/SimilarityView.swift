import SwiftUI
import AppKit
import UniformTypeIdentifiers
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeDecompiler
import SeeTools
import SeeSimilarity

/// Engine calls for the Similarity panel, off the main actor.
nonisolated enum SimilarityAsync {
    static func open(_ url: URL) async throws(SeeError) -> (SimilarityCorpus, CorpusInfo) {
        try await Background.run("openCorpus") { () throws(SeeError) in
            let c = try SimilarityCorpus(url: url)
            return (c, c.info())
        }
    }

    static func index(_ program: Program, into corpus: SimilarityCorpus) async throws(SeeError) -> (SimilarityIndexReport, CorpusInfo) {
        try await Background.run("indexSimilarity") { () throws(SeeError) in
            let protos = SimilarityApplication.prototypes(program)
            let r = try SimilarityIndexer.index(program, into: corpus) { protos[$0] }
            return (r, corpus.info())
        }
    }

    static func query(_ program: Program, function: FunctionInfo, corpus: SimilarityCorpus) async -> SimilarityQueryResult? {
        await Background.run("querySimilarity") {
            guard let f = SimilarityFeatures.extract(program, function: function) else { return nil }
            let opts = SimilarityQueryOptions(topK: 10, minSimilarity: 0.4, excludeSHA256: program.image.file.sha256())
            return SimilaritySearch.query([f], corpus: corpus, architecture: program.image.architecture, options: opts).first
        }
    }

    static func queryUnnamed(_ program: Program, corpus: SimilarityCorpus) async -> [SimilarityQueryResult] {
        await Background.run("querySimilarityBatch") {
            let feats = SimilarityFeatures.extract(program, functions: SimilarityIndexer.unnamedFunctions(program))
            let opts = SimilarityQueryOptions(topK: 3, minSimilarity: 0.5, excludeSHA256: program.image.file.sha256())
            return SimilaritySearch.query(feats, corpus: corpus, architecture: program.image.architecture, options: opts)
                .filter { !$0.matches.isEmpty }
        }
    }

    static func apply(_ results: [SimilarityQueryResult], to program: Program, options: SimilarityApplication.Options) async -> [SimilarityApplication.Outcome] {
        await Background.run("applySimilarity") { SimilarityApplication.apply(results, to: program, options: options) }
    }

    /// Load and analyse a corpus binary for the pseudocode comparison.
    /// A binary that moved is re-found by its SHA-256 (and its new path recorded).
    static func loadCorpusBinary(_ b: CorpusBinary, corpus: SimilarityCorpus?) async throws(SeeError) -> (Program, Decompiler, Bool) {
        var url = URL(fileURLWithPath: b.path)
        if !FileManager.default.fileExists(atPath: url.path), let corpus {
            if let found = await Background.run("locateCorpusBinary", { corpus.locate(b) }) { url = found }
        }
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw .notFound("\(b.name) is no longer at \(b.path), and no file with its SHA-256 was found nearby")
        }
        let arch = CPUArchitecture(rawValue: b.architecture) ?? .arm64
        let p = try await EngineAsync.loadAndAnalyze(url, preferring: arch)
        let same = await Background.run("hashCorpusBinary") { p.image.file.sha256() == b.sha256 }
        return (p, Decompiler(program: p), same)
    }
}

/// Function similarity search for the current document: follows the selected function, lists
/// similar functions from the corpus with scores, compares pseudocode side by side, and applies a
/// match's name, prototype and comment (undoable). The batch sheet does the same for every
/// unnamed function above a confidence threshold.
struct SimilarityView: View {
    let model: DocumentModel

    @AppStorage("similarityCorpusPath") private var corpusPath = ""
    @State private var corpus: SimilarityCorpus?
    @State private var info: CorpusInfo?
    @State private var result: SimilarityQueryResult?
    @State private var selection: Int64?
    @State private var busy = false
    @State private var message = ""
    @State private var mine = ""
    @State private var theirs = ""
    @State private var loaded: [Int64: (Program, Decompiler)] = [:]
    @State private var showBatch = false
    @State private var queryJob = LatestTask()
    @State private var compareJob = LatestTask()

    init(model: DocumentModel) { self.model = model }

    private var corpusURL: URL {
        corpusPath.isEmpty ? SimilarityCorpus.defaultURL : URL(fileURLWithPath: (corpusPath as NSString).expandingTildeInPath)
    }

    private var selectedMatch: SimilarityMatch? { result?.matches.first { $0.function.id == selection } }

    var body: some View {
        VStack(spacing: 0) {
            ToolbarRow {
                Button("Index This Binary", systemImage: "plus.square.on.square") { indexCurrent() }
                    .disabled(corpus == nil || busy)
                Button("Batch Apply…", systemImage: "wand.and.stars") { showBatch = true }
                    .disabled(corpus == nil || busy)
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                Menu("Corpus", systemImage: "cylinder.split.1x2") {
                    Button("Choose Corpus…") { chooseCorpus() }
                    Button("Use Default Corpus") { corpusPath = ""; openCorpus() }
                    Button("Reveal in Finder") { NSWorkspace.shared.activateFileViewerSelecting([corpusURL]) }
                }
                .fixedSize()
            }
            .labelStyle(.titleAndIcon)
            .padding(8)
            if let info {
                Text("\(corpusURL.lastPathComponent): \(info.binaries.count) binaries · \(info.functions) functions · \(info.withPrototype) prototypes · \(info.withComment) comments")
                    .font(.callout).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 8).padding(.bottom, 6)
            }
            Divider()
            AdaptiveSplit(minFirst: CGSize(width: 340, height: 140), minSecond: CGSize(width: 420, height: 160),
                          across: 0.42, down: 0.45) {
                VStack(spacing: 0) {
                    Table(result?.matches ?? [], selection: $selection) {
                        TableColumn("Name") { m in Text(m.function.name).lineLimit(1).help(m.function.prototype ?? m.function.name) }
                        TableColumn("Binary") { m in Text(m.binary.name).lineLimit(1) }.width(min: 80, ideal: 120)
                        TableColumn("Similarity") { m in
                            Text(m.similarity, format: .number.precision(.fractionLength(3))).monospacedDigit()
                                + Text(m.exact ? " =" : "").foregroundStyle(.secondary)
                        }.width(72)
                        TableColumn("Confidence") { m in confidenceLabel(m.confidence) }.width(72)
                        TableColumn("Size") { m in Text("\(m.function.instructions)").monospacedDigit() }.width(44)
                    }
                    HStack {
                        Text(header).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                        Spacer()
                        Button("Apply Match") { applySelected() }
                            .buttonStyle(.borderedProminent)
                            .disabled(selectedMatch == nil || busy)
                            .help("Rename the function and copy the match's prototype and comment (⌘Z undoes)")
                    }
                    .padding(8)
                }
            } second: {
                AdaptiveSplit(minFirst: CGSize(width: 220, height: 80), minSecond: CGSize(width: 220, height: 80)) {
                    codePane(title: model.program.name(at: result?.address ?? 0) ?? "This function", text: mine)
                } second: {
                    codePane(title: selectedMatch.map { "\($0.function.name) — \($0.binary.name)" } ?? "Match", text: theirs)
                }
            }
            if !message.isEmpty {
                Divider()
                Text(message).font(.callout).foregroundStyle(.secondary).lineLimit(2)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(8)
            }
        }
        .task { openCorpus() }
        .onChange(of: model.currentFunctionAddress) { queryCurrent() }
        .onChange(of: selection) { compareSelected() }
        .sheet(isPresented: $showBatch) {
            if let corpus { SimilarityBatchSheet(model: model, corpus: corpus) { showBatch = false; queryCurrent() } }
        }
    }

    private var header: String {
        guard let r = result else { return corpus == nil ? "No corpus" : "Select a function" }
        return r.matches.isEmpty ? "No similar functions in the corpus" : "\(r.matches.count) similar functions"
    }

    private func confidenceLabel(_ c: Double) -> some View {
        Text(c, format: .number.precision(.fractionLength(2))).monospacedDigit()
            .foregroundStyle(c >= 0.75 ? Color.green : c >= 0.5 ? Color.primary : Color.secondary)
    }

    private func codePane(title: String, text: String) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(title).font(.callout.weight(.semibold)).lineLimit(1).padding(6)
            Divider()
            ScrollView([.vertical, .horizontal]) {
                Text(text.isEmpty ? " " : text)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .topLeading)
                    .padding(8)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func openCorpus() {
        let url = corpusURL
        Task {
            do throws(SeeError) {
                let (c, i) = try await SimilarityAsync.open(url)
                corpus = c
                info = i
                loaded = [:]
                message = ""
                queryCurrent()
            } catch {
                corpus = nil
                info = nil
                message = error.description
            }
        }
    }

    private func chooseCorpus() {
        let panel = NSSavePanel()
        panel.title = "Choose or Create a Similarity Corpus"
        panel.allowedContentTypes = [UTType(filenameExtension: SeeSimilarityModule.fileExtension) ?? .data]
        panel.nameFieldStringValue = corpusURL.lastPathComponent
        panel.directoryURL = corpusURL.deletingLastPathComponent()
        // A save panel picks an existing file (confirming the replace prompt) or names a new one.
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        corpusPath = url.path
        openCorpus()
    }

    private func indexCurrent() {
        guard let corpus else { return }
        let program = model.program
        busy = true
        message = "Indexing \(program.url.lastPathComponent)…"
        Task {
            let outcome: Result<(SimilarityIndexReport, CorpusInfo), SeeError>
            do throws(SeeError) { outcome = .success(try await SimilarityAsync.index(program, into: corpus)) } catch { outcome = .failure(error) }
            busy = false
            switch outcome {
            case .success(let (r, i)):
                info = i
                message = "\(r.replaced ? "Re-indexed" : "Indexed") \(r.indexed) functions (\(r.withPrototype) prototypes, \(r.withComment) comments) in \(String(format: "%.2f", r.elapsed)) s."
            case .failure(let e):
                message = e.description
            }
        }
    }

    private func queryCurrent() {
        guard let corpus, let f = model.currentFunction else { result = nil; return }
        let program = model.program
        let decompiler = model.session.decompiler
        queryJob.start(debounce: .milliseconds(120), priority: .userInitiated) { isCurrent in
            let r = await SimilarityAsync.query(program, function: f, corpus: corpus)
            guard isCurrent() else { return }
            result = r
            theirs = ""
            selection = r?.matches.first?.function.id
            let text = (try? await EngineAsync.decompile(decompiler, f.address))?.text ?? ""
            if isCurrent() { mine = text }
        }
    }

    private func compareSelected() {
        guard let m = selectedMatch else { theirs = ""; return }
        theirs = "Loading \(m.binary.name)…"
        let cached = loaded[m.binary.id]
        let corpus = corpus
        compareJob.start(priority: .userInitiated) { isCurrent in
            do throws(SeeError) {
                let pair: (Program, Decompiler)
                var note = ""
                if let cached { pair = cached } else {
                    let (p, d, same) = try await SimilarityAsync.loadCorpusBinary(m.binary, corpus: corpus)
                    pair = (p, d)
                    if isCurrent() { loaded[m.binary.id] = pair }
                    if !same { note = "// \(m.binary.name) changed since it was indexed\n" }
                }
                let text = try await EngineAsync.decompile(pair.1, m.function.address).text
                if isCurrent() { theirs = note + text }
            } catch {
                if isCurrent() { theirs = "// \(error.description)" }
            }
        }
    }

    private func applySelected() {
        guard let m = selectedMatch, let r = result else { return }
        let program = model.program
        var one = r
        one.matches = [m]
        busy = true
        Task {
            let out = await SimilarityAsync.apply([one], to: program,
                                                  options: .init(minConfidence: 0, overwriteNames: true))
            busy = false
            if let o = out.first {
                let parts = [o.renamed ? "renamed to \(o.name ?? "")" : nil, o.prototypeApplied ? "prototype set" : nil,
                             o.commentApplied ? "comment added" : nil].compactMap { $0 }
                message = parts.isEmpty ? "Nothing applied: \(o.notes.joined(separator: "; "))" : parts.joined(separator: ", ").capitalizedFirst + "."
            }
        }
    }
}

private extension String {
    var capitalizedFirst: String { prefix(1).uppercased() + dropFirst() }
}

/// Matches for every unnamed function: tick the ones to apply (pre-ticked above the threshold).
struct SimilarityBatchSheet: View {
    let model: DocumentModel
    let corpus: SimilarityCorpus
    let done: () -> Void

    @State private var rows: [SimilarityQueryResult] = []
    @State private var chosen = Set<Address>()
    @State private var threshold = 0.7
    @State private var applyPrototypes = true
    @State private var applyComments = true
    @State private var busy = true
    @State private var message = "Searching…"

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Apply Similarity Matches").font(.headline)
            HStack {
                Text("Minimum confidence")
                Slider(value: $threshold, in: 0...1, step: 0.05).frame(maxWidth: 220)
                Text(threshold, format: .number.precision(.fractionLength(2))).monospacedDigit()
                Spacer()
                Toggle("Prototypes", isOn: $applyPrototypes)
                Toggle("Comments", isOn: $applyComments)
            }
            Table(rows) {
                TableColumn("") { r in
                    Toggle("", isOn: Binding(get: { chosen.contains(r.address) },
                                             set: { if $0 { chosen.insert(r.address) } else { chosen.remove(r.address) } }))
                        .labelsHidden()
                }.width(24)
                TableColumn("Address") { r in Text(r.address.hex).monospaced() }.width(min: 100, ideal: 120)
                TableColumn("Current") { r in Text(r.name).lineLimit(1) }
                TableColumn("Match") { r in Text(r.best?.function.name ?? "").lineLimit(1).help(r.best?.function.prototype ?? "") }
                TableColumn("Binary") { r in Text(r.best?.binary.name ?? "").lineLimit(1) }.width(min: 70, ideal: 100)
                TableColumn("Sim.") { r in Text(r.best?.similarity ?? 0, format: .number.precision(.fractionLength(2))).monospacedDigit() }.width(44)
                TableColumn("Conf.") { r in Text(r.best?.confidence ?? 0, format: .number.precision(.fractionLength(2))).monospacedDigit() }.width(44)
            }
            .frame(minHeight: 300)
            HStack {
                if busy { ProgressView().controlSize(.small) }
                Text(message).font(.callout).foregroundStyle(.secondary)
                Spacer()
                Button("Cancel") { done() }.keyboardShortcut(.cancelAction)
                Button("Apply \(chosen.count)") { apply() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(chosen.isEmpty || busy)
            }
        }
        .padding()
        .frame(minWidth: 760, minHeight: 460)
        .task { await load() }
        .onChange(of: threshold) { selectAbove() }
    }

    private func selectAbove() {
        chosen = Set(rows.filter { ($0.best?.confidence ?? 0) >= threshold }.map(\.address))
    }

    private func load() async {
        let program = model.program
        let r = await SimilarityAsync.queryUnnamed(program, corpus: corpus)
        rows = r.sorted { ($0.best?.confidence ?? 0) != ($1.best?.confidence ?? 0) ? ($0.best?.confidence ?? 0) > ($1.best?.confidence ?? 0) : $0.address < $1.address }
        selectAbove()
        busy = false
        message = "\(rows.count) unnamed functions have similar corpus functions."
    }

    private func apply() {
        let picked = rows.filter { chosen.contains($0.address) }
        let program = model.program
        let opts = SimilarityApplication.Options(minConfidence: 0, prototypes: applyPrototypes, comments: applyComments)
        busy = true
        Task {
            let out = await SimilarityAsync.apply(picked, to: program, options: opts)
            busy = false
            let renamed = out.filter(\.renamed).count
            let skipped = out.filter { $0.status == .nameInUse }.count
            message = "Renamed \(renamed), \(out.filter(\.prototypeApplied).count) prototypes, \(out.filter(\.commentApplied).count) comments" + (skipped > 0 ? "; \(skipped) names already in use." : ".")
            if skipped == 0 { done() }
        }
    }
}
