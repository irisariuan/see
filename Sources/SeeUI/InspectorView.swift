import SwiftUI
import SeeCore
import SeeSleigh
import SeeAnalysis

/// Context-adaptive inspector: location, instruction encoding and p-code, symbol editing,
/// comments and cross references for the selected address.
///
/// Follows the selection one step behind: a caret moving through the pseudocode or listing
/// (arrow keys held, clicks in quick succession) must not pay for laying out the whole form on
/// every step, so the inspected address settles once the selection has rested briefly. Only
/// this small wrapper re-evaluates per move.
struct InspectorView: View {
    var model: DocumentModel
    @State private var shown: Inspected?

    struct Inspected: Equatable {
        var address: Address?
        var variable: VariableSelection?
    }

    /// How long the selection must rest before the inspector catches up.
    static let settleDelay: Duration = .milliseconds(90)

    var body: some View {
        let current = Inspected(address: model.selection, variable: model.m6.selectedVariable)
        InspectorContent(model: model, address: (shown ?? current).address, variable: (shown ?? current).variable)
            .task(id: current) {
                guard shown != nil, shown != current else { shown = current; return }
                try? await Task.sleep(for: Self.settleDelay)
                if !Task.isCancelled { shown = current }
            }
    }
}

private struct InspectorContent: View {
    @Bindable var model: DocumentModel
    var address: Address?
    var variable: VariableSelection?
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
        if let a = address {
            let p = model.program
            let insn = instructionSelection == a ? instruction : nil
            Form {
                if let v = variable, v.function == p.function(containing: a)?.address {
                    VariableInspectorSection(model: model, variable: v)
                }
                Section("Location") {
                    LabeledContent("Address") { Text(a.hex).font(.body.monospaced()).textSelection(.enabled) }
                    LabeledContent("Label", value: model.prettyName(p.label(for: a)))
                    if let s = p.image.section(containing: a) { LabeledContent("Section", value: s.fullName) }
                    PlacementRows(model: model, address: a)
                }
                if let f = p.function(containing: a) {
                    FunctionInspectorSection(model: model, function: f, address: a)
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
                // Data in a non-executable segment decodes as junk instructions; skip those.
                if let insn, p.image.segment(containing: a)?.protection.contains(.execute) ?? true {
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
                DataInspectorSection(model: model, address: a, isCode: p.function(containing: a) != nil)
                FunctionTagsInspectorSection(model: model, address: a)
                M6InspectorSections(model: model, address: a)
                CXXInspectorSection(model: model, address: a)
                StackFrameInspectorSection(model: model, address: a)
                XRefSection(title: "References To", refs: p.xrefs(to: a), model: model, useFrom: true,
                            request: ReferencesRequest(address: a, outgoing: false))
                XRefSection(title: "References From", refs: insn.map { p.xrefs(from: $0.address) } ?? [], model: model, useFrom: false,
                            request: ReferencesRequest(address: insn?.address ?? a, outgoing: true))
            }
            .formStyle(.grouped)
            .onChange(of: a, initial: true) { _, new in
                // One lookup, not a copy of every user name.
                nameDraft = model.program.symbol(at: new).flatMap { $0.source == .user ? $0.name : nil } ?? ""
                commentDraft = model.program.comment(at: new) ?? ""
            }
            .id(model.annotationRevision)
            .task(id: InstructionRequest(address: a, revision: model.annotationRevision, analysisFinished: model.status.isComplete)) {
                // `.task(id:)` cancels this when the selection moves (latest wins).
                let decoded = await EngineAsync.decode(model.interactiveEngines, at: a, program: p)
                guard !Task.isCancelled, address == a else { return }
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
            let decoded = await EngineAsync.describe(pool, pcode: instruction.pcode)
            if !Task.isCancelled { lines = decoded }
        }
    }
}

struct XRefSection: View {
    var title: String
    var refs: [XRef]
    var model: DocumentModel
    var useFrom: Bool
    /// Where the "Show All" sheet looks the references up again.
    var request: ReferencesRequest

    /// Rows listed inline; the sheet shows the rest.
    static let inlineLimit = 200

    var body: some View {
        Section {
            ForEach(Array(refs.prefix(Self.inlineLimit).enumerated()), id: \.offset) { _, r in
                XRefRow(ref: r, model: model, useFrom: useFrom)
            }
            if refs.count > Self.inlineLimit {
                Button("Show All \(refs.count) References…") { model.referencesTarget = request }.buttonStyle(.link)
            }
        } header: {
            HStack {
                Text("\(title) (\(refs.count))")
                Spacer()
                if !refs.isEmpty {
                    Button("Show All") { model.referencesTarget = request }
                        .buttonStyle(.link).font(.caption)
                        .help("List every reference in a sheet")
                }
            }
        }
    }
}
