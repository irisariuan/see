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
            HStack {
                Button("Apply") { apply() }.disabled(assembly.isEmpty)
                Button("NOP") { run { try Patcher.planNop(at: $0, in: program) } }
                Button("Invert Branch") { run { try Patcher.planBranch(.invert, at: $0, in: program) } }
                Spacer()
                Button("Export…") { export() }.disabled(patches.isEmpty)
            }
            if let message { Text(message).font(.caption).foregroundStyle(.secondary) }
            List(patches, id: \.address) { p in
                HStack {
                    Button(p.address.hex) { model.go(to: p.address) }.buttonStyle(.link).monospaced()
                    Text("\(p.count) bytes").foregroundStyle(.secondary)
                    Spacer()
                    Button("Revert") {
                        do { try Patcher.revert(program, containing: p.address); refresh() } catch { message = "\(error)" }
                    }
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

    private var address: Address? { program.resolve(model.patchAddressText) }

    private func refresh() { patches = program.image.patches }

    private func updatePreview() {
        guard let a = address, !assembly.isEmpty else { preview = []; return }
        let arch = program.image.architecture
        let text = assembly
        let p = program
        Task.detached {
            let r = try? Assembler.assemble(text, at: a, architecture: arch) { p.resolve($0) }
            await MainActor.run {
                if assembly == text, address == a { preview = r?.instructions ?? [] }
            }
        }
    }

    private func apply() {
        run { a in try Patcher.plan(assembly: assembly, at: a, in: program).0 }
    }

    private func run(_ make: (Address) throws -> PatchPlan) {
        guard let a = address else { message = "enter an address"; return }
        do {
            let plan = try make(a)
            let now = try Patcher.apply(plan, to: program)
            message = "patched \(plan.bytes.count) bytes: " + now.map(\.text).joined(separator: "; ")
            refresh()
        } catch { message = "\(error)" }
    }

    private func export() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = program.url.lastPathComponent + "-patched"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let r = try PatchExporter.export(image: program.image, to: url, overwrite: true)
            message = "wrote \(r.path) — signature \(r.signature)"
        } catch { message = "\(error)" }
    }
}
