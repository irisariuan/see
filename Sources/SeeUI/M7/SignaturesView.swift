import SwiftUI
import AppKit
import UniformTypeIdentifiers
import SeeCore
import SeeAnalysis
import SeeTools
import SeeSignatures

/// Function signatures for the current document: pick a `.seesig` database, preview matches
/// (dry run), apply them (each rename is undoable), or create a database from this binary's
/// symbols. Hashing runs off the main actor.
struct SignaturesView: View {
    let model: DocumentModel

    @State private var databaseURL: URL?
    @State private var info: SignatureDatabaseInfo?
    @State private var matches: [SignatureMatch] = []
    @State private var minConfidence = 0.5
    @State private var busy = false
    @State private var message = ""
    @State private var selection: SignatureMatch.ID?

    init(model: DocumentModel) { self.model = model }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Button("Open…", systemImage: "folder") { openDatabase() }
                Button("Create from Binary…", systemImage: "square.and.arrow.down") { createDatabase() }
                Spacer()
                if busy { ProgressView().controlSize(.small) }
            }
            .labelStyle(.titleAndIcon)
            .padding(8)
            if let info {
                Text("\(info.functions) signatures · \(info.libraries.map(\.name).joined(separator: ", ")) · \(info.ambiguous) ambiguous")
                    .font(.callout).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 8)
            }
            HStack {
                Text("Minimum confidence")
                Slider(value: $minConfidence, in: 0...1, step: 0.05).frame(maxWidth: 200)
                Text(minConfidence, format: .number.precision(.fractionLength(2))).monospacedDigit()
                Spacer()
                Button("Preview") { run(dryRun: true) }.disabled(databaseURL == nil || busy)
                Button("Apply") { run(dryRun: false) }
                    .buttonStyle(.borderedProminent)
                    .disabled(databaseURL == nil || busy)
            }
            .padding(8)
            Divider()
            Table(matches, selection: $selection) {
                TableColumn("Address") { m in Text(m.address.hex).monospaced() }.width(min: 110, ideal: 130)
                TableColumn("Current") { m in Text(m.previousName) }
                TableColumn("Match") { m in Text(m.name) }
                TableColumn("Confidence") { m in Text(m.confidence, format: .number.precision(.fractionLength(2))).monospacedDigit() }.width(80)
                TableColumn("Status") { m in Text(m.status.rawValue.replacingOccurrences(of: "_", with: " ")) }.width(110)
            }
            .onChange(of: selection) { _, id in
                if let id, model.currentFunction?.address != id { model.go(to: id) }
            }
            .onChange(of: model.currentFunction?.address) { selectCurrentMatch() }
            .onChange(of: matches) { selectCurrentMatch() }
            if !message.isEmpty {
                Divider()
                Text(message).font(.callout).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(8)
            }
        }
    }

    private static let seesigType = UTType(filenameExtension: SeeSignaturesModule.fileExtension) ?? .data

    private func selectCurrentMatch() {
        if let address = model.currentFunction?.address, matches.contains(where: { $0.address == address }) {
            selection = address
        }
    }

    private func openDatabase() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [Self.seesigType]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        load(url)
    }

    private func load(_ url: URL) {
        do {
            let db = try SignatureDatabase(url: url)
            databaseURL = url
            info = db.info()
            matches = []
            message = ""
        } catch {
            message = error.description
        }
    }

    private func createDatabase() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [Self.seesigType]
        panel.nameFieldStringValue = model.session.program.url.deletingPathExtension().lastPathComponent + ".seesig"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let program = model.session.program
        let library = url.deletingPathExtension().lastPathComponent
        busy = true
        Task {
            let result: Result<SignatureCreateReport, SeeError> = await Task.detached {
                do throws(SeeError) {
                    let db = try SignatureDatabase(url: url, create: true)
                    return .success(SignatureCreator.create(programs: [program], database: db, options: .init(library: library)))
                } catch { return .failure(error) }
            }.value
            busy = false
            switch result {
            case .success(let r):
                load(url)
                message = "Added \(r.added) signatures (\(r.skippedUnnamed) unnamed and \(r.skippedSmall) small functions skipped)."
            case .failure(let e):
                message = e.description
            }
        }
    }

    private func run(dryRun: Bool) {
        guard let url = databaseURL else { return }
        let program = model.session.program
        let options = SignatureMatchOptions(minConfidence: minConfidence, dryRun: dryRun)
        busy = true
        Task {
            let result: Result<SignatureApplyReport, SeeError> = await Task.detached {
                do throws(SeeError) {
                    let db = try SignatureDatabase(url: url)
                    return .success(SignatureMatcher.apply(program: program, database: db, options: options))
                } catch { return .failure(error) }
            }.value
            busy = false
            switch result {
            case .success(let r):
                matches = r.matches.sorted { $0.confidence > $1.confidence }
                message = "\(r.applied) \(dryRun ? "would be renamed" : "renamed"), \(r.ambiguous) ambiguous, \(r.belowThreshold) below threshold, of \(r.considered) unnamed functions (\(String(format: "%.2f", r.elapsed)) s)."
            case .failure(let e):
                message = e.description
            }
        }
    }
}
