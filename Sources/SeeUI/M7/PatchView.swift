import SwiftUI
import AppKit
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeePatch
import SeeTools

/// Patch panel: assemble at the selected address with a live
/// preview, apply, list patches with revert, and export a patched copy.
struct PatchView: View {
    @Bindable var model: DocumentModel
    @State private var assembly = ""
    @State private var preview: [AssembledInstruction] = []
    @State private var message: String?
    @State private var patches: [BytePatch] = []
    @State private var previewJob = LatestTask()

    init(model: DocumentModel) {
        self.model = model
    }

    private var program: Program { model.session.program }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                TextField("Address", text: $model.patchAddressText).frame(width: 160)
                Button("Use Selection") { if let a = model.selection { model.patchAddressText = a.hex } }
            }
            TextField("Assembly (e.g. mov w0, #1; ret)", text: $assembly, axis: .vertical)
                .font(.system(.body, design: .monospaced))
                .lineLimit(2...6)
                .onChange(of: assembly) { updatePreview() }
                .onChange(of: model.patchAddressText) { updatePreview() }
            if !preview.isEmpty {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(preview, id: \.address) { i in
                        Text("\(i.address.hex)  \(i.bytes.map { String(format: "%02x", $0) }.joined())  \(i.text)")
                            .font(.system(.caption, design: .monospaced))
                    }
                }
            }
            ToolbarRow {
                Button("Apply") { apply() }.disabled(assembly.isEmpty)
                Button("NOP") { run { a, p throws(SeeError) in try Patcher.planNop(at: a, in: p) } }
                Button("Invert Branch") { run { a, p throws(SeeError) in try Patcher.planBranch(.invert, at: a, in: p) } }
                Spacer()
                Button("Export…") { export() }.disabled(patches.isEmpty)
            }
            if let message { Text(message).font(.caption).foregroundStyle(.secondary) }
            List(patches, id: \.address) { p in
                HStack {
                    Button(p.address.hex) { model.go(to: p.address) }.buttonStyle(.link).monospaced()
                    Text("\(p.count) bytes").foregroundStyle(.secondary)
                    Spacer()
                    Button("Revert") { revert(p.address) }
                }
            }
        }
        .padding()
        .onAppear {
            if model.patchAddressText.isEmpty, let a = model.selection { model.patchAddressText = a.hex }
            refresh()
        }
        .onChange(of: model.annotationRevision) { refresh() }
    }

    private func refresh() { patches = program.image.patches }

    /// Assemble the preview off the main actor, debounced while typing; the latest text wins.
    private func updatePreview() {
        let text = assembly
        let addressText = model.patchAddressText
        guard !text.isEmpty else { previewJob.cancel(); preview = []; return }
        let p = program
        previewJob.start(debounce: .milliseconds(120), priority: .userInitiated) { isCurrent in
            guard let a = await EngineAsync.resolve(p, addressText) else {
                if isCurrent() { preview = [] }
                return
            }
            let r = await EngineAsync.assemble(text, at: a, program: p)
            guard isCurrent(), assembly == text, model.patchAddressText == addressText else { return }
            preview = r ?? []
        }
    }

    private func apply() {
        let text = assembly
        run { a, p throws(SeeError) in try Patcher.plan(assembly: text, at: a, in: p).0 }
    }

    /// Plan and apply on the document's edit queue: planning reads the current bytes, and
    /// applying re-analyses the patched functions (it borrows analysis engines).
    private func run(_ make: @escaping @Sendable (Address, Program) throws(SeeError) -> PatchPlan) {
        let p = program
        let addressText = model.patchAddressText
        Task {
            let outcome = await model.edits.perform("patchPlan") { () -> Result<(Int, [AssembledInstruction]), SeeError>? in
                guard let a = p.resolve(addressText) else { return nil }
                do throws(SeeError) {
                    let plan = try make(a, p)
                    return .success((plan.bytes.count, try Patcher.apply(plan, to: p)))
                } catch { return .failure(error) }
            }
            switch outcome {
            case nil: message = "enter an address"
            case .success(let (count, now))?:
                message = "patched \(count) bytes: " + now.map(\.text).joined(separator: "; ")
                refresh()
            case .failure(let error)?: message = "\(error)"
            }
        }
    }

    private func revert(_ address: Address) {
        let p = program
        Task {
            let error = await model.edits.perform("patchRevert") { () -> SeeError? in
                do throws(SeeError) { _ = try Patcher.revert(p, containing: address); return nil } catch { return error }
            }
            if let error { message = "\(error)" } else { refresh() }
        }
    }

    private func export() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = program.url.lastPathComponent + "-patched"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let image = program.image
        message = "Exporting…"
        Task {
            do throws(SeeError) {
                let r = try await EngineAsync.exportPatched(image, to: url)
                message = "wrote \(r.path) — signature \(r.signature)"
            } catch { message = "\(error)" }
        }
    }
}
