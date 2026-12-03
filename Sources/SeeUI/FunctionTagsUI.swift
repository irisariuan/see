import SwiftUI
import SeeCore
import SeeAnalysis

// Function tags in the app (docs/function-tags.md): an editor sheet, an inspector section and
// the navigator's `tag:` filter (NavigatorModel).

extension DocumentModel {
    /// The function containing `address`, if any (tags attach to function starts).
    func taggableFunction(_ address: Address) -> Address? {
        (program.function(at: address) ?? program.function(containing: address))?.address
    }

    func functionTags(_ function: Address) -> [String] {
        FunctionTags.existing(for: program)?.tags(of: function) ?? []
    }

    func setFunctionTags(_ function: Address, _ tags: [String]) {
        FunctionTags.forProgram(program).set(tags, on: function)
    }
}

/// Splits a navigator query into `tag:x` filters and the remaining text.
nonisolated enum FunctionTagQuery {
    static func split(_ query: String) -> (tags: [String], text: String) {
        var tags: [String] = []
        var rest: [Substring] = []
        for word in query.split(separator: " ") {
            if word.lowercased().hasPrefix("tag:"), word.count > 4 { tags.append(String(word.dropFirst(4))) } else { rest.append(word) }
        }
        return (FunctionTags.normalize(tags), rest.joined(separator: " "))
    }
}

/// Tags editor for one function: chips, a field that accepts comma/space-separated tags, and
/// one-click suggestions from tags used elsewhere.
struct FunctionTagEditor: View {
    var model: DocumentModel
    var function: Address
    @State private var tags: [String] = []
    @State private var draft = ""
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let known = (FunctionTags.existing(for: model.program)?.tagCounts().map(\.tag) ?? []).filter { !tags.contains($0) }
        VStack(alignment: .leading, spacing: 12) {
            Text("Function Tags").font(.headline)
            Text("\(model.prettyName(model.program.label(for: function))) · \(function.hex)").font(.callout).foregroundStyle(.secondary)
            HStack(spacing: 4) {
                ForEach(tags, id: \.self) { t in
                    Button { tags.removeAll { $0 == t } } label: {
                        HStack(spacing: 2) { TagChip(tag: t); Image(systemName: "xmark").font(.caption2).foregroundStyle(.secondary) }
                    }
                    .buttonStyle(.plain)
                    .help("Remove tag")
                }
                TextField("Add tags", text: $draft)
                    .textFieldStyle(.plain)
                    .onSubmit(addDraft)
                    .onChange(of: draft) { _, v in if v.hasSuffix(",") || v.hasSuffix(" ") { addDraft() } }
            }
            .padding(6)
            .background(RoundedRectangle(cornerRadius: 6).strokeBorder(.quaternary))
            if !known.isEmpty {
                HStack(spacing: 4) {
                    Text("Suggestions").font(.caption).foregroundStyle(.secondary)
                    ForEach(known.prefix(8), id: \.self) { t in
                        Button { tags.append(t) } label: { TagChip(tag: t) }.buttonStyle(.plain)
                    }
                }
            }
            Text("Filter the Functions list with tag:name.").font(.caption).foregroundStyle(.secondary)
            HStack {
                if !model.functionTags(function).isEmpty {
                    Button("Remove All", role: .destructive) { model.setFunctionTags(function, []); dismiss() }
                }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save", action: save).keyboardShortcut(.defaultAction).buttonStyle(.glassProminent)
            }
        }
        .padding(20)
        .frame(width: 460)
        .onAppear { tags = model.functionTags(function) }
    }

    private func addDraft() {
        tags = FunctionTags.normalize(tags + draft.split(whereSeparator: { $0 == "," || $0 == " " }).map(String.init))
        draft = ""
    }

    private func save() {
        addDraft()
        if tags != model.functionTags(function) { model.setFunctionTags(function, tags) }
        dismiss()
    }
}

/// Inspector rows: the selected function's tags and an Edit button.
struct FunctionTagsInspectorSection: View {
    var model: DocumentModel
    var address: Address

    var body: some View {
        let _ = model.annotationRevision
        if let f = model.taggableFunction(address) {
            let tags = model.functionTags(f)
            Section("Function Tags") {
                HStack(spacing: 4) {
                    ForEach(tags, id: \.self) { TagChip(tag: $0) }
                    Button(tags.isEmpty ? "Add Tags…" : "Edit…") { model.functionTagsTarget = f }.buttonStyle(.link)
                }
            }
        }
    }
}
