import SwiftUI
import SeeCore
import SeeSleigh
import SeeAnalysis

/// Context-adaptive inspector: location, instruction encoding and p-code, symbol editing,
/// comments and cross references for the selected address.
struct InspectorView: View {
    @Bindable var model: DocumentModel
    @State private var nameDraft = ""
    @State private var commentDraft = ""
    @State private var instruction: Instruction?
    @State private var instructionSelection: Address?
    @State private var pcodeExpanded = false

    private struct InstructionRequest: Equatable {
        var address: Address
        var revision: Int
        var analysisFinished: Bool
    }

    var body: some View {
        if let a = model.selection {
            let p = model.program
            let insn = instructionSelection == a ? instruction : nil
            Form {
                if let v = model.m6.selectedVariable, v.function == p.function(containing: a)?.address {
                    VariableInspectorSection(model: model, variable: v)
                }
                Section("Location") {
                    LabeledContent("Address") { Text(a.hex).font(.body.monospaced()).textSelection(.enabled) }
                    LabeledContent("Label", value: model.prettyName(p.label(for: a)))
                    if let s = p.image.section(containing: a) { LabeledContent("Section", value: s.fullName) }
                    if let f = p.function(containing: a) {
                        LabeledContent("Function") {
                            Button(model.prettyName(p.name(at: f.address) ?? f.address.hex)) { model.go(to: f.address) }.buttonStyle(.link)
                        }
                        LabeledContent("Size", value: "\(f.byteSize) bytes · \(f.instructionCount) instructions · \(f.blocks.count) blocks")
                    }
                }
                Section("Symbol") {
                    TextField("Name", text: $nameDraft, prompt: Text(p.symbol(at: a).map { model.prettyName($0.displayName) } ?? "unnamed"))
                        .onSubmit { model.rename(a, to: nameDraft) }
                    if let s = p.symbol(at: a), s.name != model.prettyName(s.displayName) {
                        LabeledContent("Raw Name") {
                            Text(s.name).font(.callout.monospaced()).textSelection(.enabled).lineLimit(3).truncationMode(.middle)
                        }
                    }
                    Toggle("Bookmarked", isOn: Binding(get: { p.bookmark(at: a) != nil }, set: { _ in model.toggleBookmark(a) }))
                    if let b = p.bookmark(at: a) {
                        LabeledContent("Tags") {
                            HStack(spacing: 4) {
                                ForEach(b.tags, id: \.self) { TagChip(tag: $0) }
                                Button(b.tags.isEmpty && b.note.isEmpty ? "Add Note & Tags…" : "Edit…") { model.bookmarkTarget = a }
                                    .buttonStyle(.link)
                            }
                        }
                        if !b.note.isEmpty { Text(b.note).font(.callout).foregroundStyle(.secondary) }
                    }
                }
                Section("Comment") {
                    TextField("Comment", text: $commentDraft, prompt: Text("Add a comment"), axis: .vertical)
                        .lineLimit(1...6)
                        .onSubmit { model.setComment(a, commentDraft) }
                }
                if let insn {
                    Section("Instruction") {
                        Text(insn.text).font(.body.monospaced()).textSelection(.enabled)
                        if let b = p.image.bytes(at: insn.address, count: insn.length) {
                            LabeledContent("Bytes") { Text(b.map { String(format: "%02x", $0) }.joined(separator: " ")).font(.callout.monospaced()) }
                        }
                        LabeledContent("Flow", value: "\(insn.flow)")
                        DisclosureGroup("P-code (\(insn.pcode.count) ops)", isExpanded: $pcodeExpanded) {
                            if pcodeExpanded { InspectorPcodeList(pool: model.interactiveEngines, instruction: insn) }
                        }
                    }
                }
                M6InspectorSections(model: model, address: a)
                XRefSection(title: "References To", refs: p.xrefs(to: a), model: model, useFrom: true)
                XRefSection(title: "References From", refs: insn.map { p.xrefs(from: $0.address) } ?? [], model: model, useFrom: false)
            }
            .formStyle(.grouped)
            .onChange(of: a, initial: true) { _, new in
                nameDraft = model.program.userNames()[new] ?? ""
                commentDraft = model.program.comment(at: new) ?? ""
            }
            .id(model.annotationRevision)
            .task(id: InstructionRequest(address: a, revision: model.annotationRevision, analysisFinished: model.status.isComplete)) {
                let pool = model.interactiveEngines
                let task = Task.detached(priority: .userInitiated) {
                    let address = p.instructionStart(containing: a) ?? a
                    return try? pool.withEngine { $0.decode(at: address) }
                }
                let decoded = await task.value
                guard !Task.isCancelled, model.selection == a else { return }
                instructionSelection = a
                instruction = decoded
            }
        } else {
            ContentUnavailableView("No Selection", systemImage: "cursorarrow.rays", description: Text("Select an address in the listing."))
        }
    }
}

private struct InspectorPcodeList: View {
    var pool: EnginePool
    var instruction: Instruction
    @State private var lines: [String] = []
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            ForEach(Array(lines.enumerated()), id: \.offset) { _, l in
                Text(l).font(.caption.monospaced()).textSelection(.enabled)
            }
        }
        .task(id: instruction) {
            let pool = pool
            let ops = instruction.pcode
            let task = Task.detached(priority: .userInitiated) {
                (try? pool.withEngine { engine in ops.map(engine.describe) }) ?? []
            }
            let decoded = await task.value
            if !Task.isCancelled { lines = decoded }
        }
    }
}

struct XRefSection: View {
    var title: String
    var refs: [XRef]
    var model: DocumentModel
    var useFrom: Bool

    var body: some View {
        Section("\(title) (\(refs.count))") {
            ForEach(Array(refs.prefix(200).enumerated()), id: \.offset) { _, r in
                let target = useFrom ? r.from : r.to
                Button {
                    model.go(to: target)
                } label: {
                    HStack {
                        Image(systemName: icon(r.kind)).foregroundStyle(.secondary).frame(width: 16)
                        Text(model.prettyName(model.program.label(for: target))).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Text(r.kind.rawValue).font(.caption).foregroundStyle(.tertiary)
                    }
                }
                .buttonStyle(.plain)
            }
            if refs.count > 200 { Text("\(refs.count - 200) more…").foregroundStyle(.secondary) }
        }
    }

    func icon(_ k: XRefKind) -> String {
        switch k {
        case .call: "arrow.turn.down.right"
        case .jump: "arrow.right"
        case .read: "eye"
        case .write: "pencil"
        case .addressOf: "link"
        case .pointer: "arrow.up.right"
        }
    }
}
