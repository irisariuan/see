import SwiftUI
import AppKit
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeDiff

/// Binary diff of the current document against another binary: pick the second file, see the
/// summary and matched functions (most changed first), and the instruction diff of the selected
/// match. Loading, analysis and matching run off the main actor.
struct DiffView: View {
    let model: DocumentModel

    @State private var other: Program?
    @State private var result: BinaryDiffResult?
    @State private var resultRevision = 0
    @State private var functionDiff: FunctionDiffResult?
    @State private var showUnchanged = false
    @State private var busy = false
    @State private var message = "Choose a binary to compare with."
    @State private var selection: FunctionMatch.ID?
    /// Filtered and sorted matches, rebuilt off the main actor when the result or filter changes.
    @State private var rows: [FunctionMatch] = []
    @State private var compareJob = LatestTask()
    @State private var rowsJob = LatestTask()
    @State private var functionJob = LatestTask()

    init(model: DocumentModel) { self.model = model }

    private struct RowsRequest: Equatable {
        var resultRevision: Int
        var showUnchanged: Bool
    }

    private func rebuildRows() {
        let matches = result?.matches ?? []
        let showUnchanged = self.showUnchanged
        rowsJob.run(name: "diffRows", {
            matches
                .filter { showUnchanged || !$0.identical }
                .sorted { $0.similarity != $1.similarity ? $0.similarity < $1.similarity : $0.addressA < $1.addressA }
        }, apply: { sorted in
            rows = sorted
            selectCurrentMatch()
        })
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Button("Compare With…", systemImage: "arrow.left.arrow.right") { chooseOther() }
                Toggle("Show identical", isOn: $showUnchanged)
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                Text(message).font(.callout).foregroundStyle(.secondary).lineLimit(1)
            }
            .padding(8)
            if let s = result?.summary {
                Text("\(s.matched) matched · \(s.identical) identical · \(s.changed) changed · \(s.unmatchedA) only here · \(s.unmatchedB) only there · similarity \(s.similarity, format: .number.precision(.fractionLength(3)))")
                    .font(.callout).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 8).padding(.bottom, 6)
            }
            Divider()
            HSplitView {
                Table(rows, selection: $selection) {
                    TableColumn("Similarity") { m in Text(m.similarity, format: .number.precision(.fractionLength(3))).monospacedDigit() }.width(70)
                    TableColumn("Function") { m in Text(m.nameA).lineLimit(1) }
                    TableColumn("Other") { m in Text(m.nameA == m.nameB ? m.addressB.hex : m.nameB).lineLimit(1) }
                    TableColumn("Pass") { m in Text(m.pass.rawValue.replacingOccurrences(of: "_", with: " ")) }.width(80)
                    TableColumn("Conf.") { m in Text(m.confidence, format: .number.precision(.fractionLength(2))).monospacedDigit() }.width(44)
                }
                .frame(minWidth: 320, maxHeight: .infinity)
                ScrollView([.vertical, .horizontal]) {
                    Text(functionDiff.map { $0.renderText(includeEqual: true) } ?? "Select a match to see its instruction diff.")
                        .font(.system(.body, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .topLeading)
                        .padding(8)
                }
                .frame(minWidth: 320, maxWidth: .infinity, maxHeight: .infinity)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .onChange(of: selection) { _, id in
            functionDiff = nil
            guard let id, let m = result?.matches.first(where: { $0.id == id }) else { return }
            if model.currentFunction?.address != m.addressA { model.go(to: m.addressA) }
            diffFunction(m)
        }
        .onChange(of: model.currentFunction?.address) { selectCurrentMatch() }
        .onChange(of: RowsRequest(resultRevision: resultRevision, showUnchanged: showUnchanged)) { rebuildRows() }
    }

    private func selectCurrentMatch() {
        if let address = model.currentFunction?.address, let match = rows.first(where: { $0.addressA == address }) {
            selection = match.id
        }
    }

    private func chooseOther() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "Choose the binary to compare with"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        busy = true
        message = "Analysing \(url.lastPathComponent)…"
        let mine = model.program
        let arch = mine.image.architecture
        // Choosing another file supersedes a comparison still running.
        compareJob.start(priority: .userInitiated) { isCurrent in
            let outcome: Result<(Program, BinaryDiffResult), SeeError>
            do throws(SeeError) {
                let p = try await EngineAsync.loadAndAnalyze(url, preferring: arch)
                outcome = .success((p, await EngineAsync.binaryDiff(mine, p)))
            } catch {
                outcome = .failure(error)
            }
            guard isCurrent() else { return }
            busy = false
            switch outcome {
            case .success(let (p, r)):
                other = p
                result = r
                resultRevision += 1
                functionDiff = nil
                message = "\(url.lastPathComponent): \(String(format: "%.0f", r.summary.elapsedSeconds * 1000)) ms"
            case .failure(let e):
                message = e.message
            }
        }
    }

    private func diffFunction(_ m: FunctionMatch) {
        guard let other, let fa = model.program.function(at: m.addressA), let fb = other.function(at: m.addressB) else { return }
        let mine = model.program
        functionJob.start(priority: .userInitiated) { isCurrent in
            let diff = await EngineAsync.functionDiff(mine, fa, other, fb)
            if isCurrent(), selection == m.id { functionDiff = diff }
        }
    }
}
