import SwiftUI
import SeeCore
import SeeAnalysis

/// Bookmarks tab: tag filter chips on top (all selected tags must match), then the list.
/// The sidebar search field also matches labels, notes and tags.
struct BookmarksList: View {
    @Bindable var model: DocumentModel
    var query: String
    var selection: Binding<Address?>

    var body: some View {
        let _ = model.annotationRevision
        let all = model.program.bookmarks()
        let tags = model.program.bookmarkTags()
        let rows = all.filter { b in
            model.bookmarkTagFilter.allSatisfy(b.tags.contains) &&
            (query.isEmpty || b.note.lowercased().contains(query) || b.tags.contains { $0.contains(query) } ||
             model.program.label(for: b.address).lowercased().contains(query))
        }
        VStack(spacing: 0) {
            if !tags.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    GlassEffectContainer(spacing: 6) {
                        HStack(spacing: 6) {
                            ForEach(tags, id: \.tag) { t in
                                let on = model.bookmarkTagFilter.contains(t.tag)
                                Button {
                                    if on { model.bookmarkTagFilter.remove(t.tag) } else { model.bookmarkTagFilter.insert(t.tag) }
                                } label: {
                                    HStack(spacing: 4) {
                                        Circle().fill(Theme.tagColor(t.tag)).frame(width: 7, height: 7)
                                        Text(t.tag)
                                        Text("\(t.count)").foregroundStyle(.secondary).monospacedDigit()
                                    }
                                    .font(.caption)
                                }
                                .buttonStyle(on ? AnyPrimitiveButtonStyle(.glassProminent) : AnyPrimitiveButtonStyle(.glass))
                                .controlSize(.small)
                            }
                            if !model.bookmarkTagFilter.isEmpty {
                                Button("Clear", systemImage: "xmark") { model.bookmarkTagFilter.removeAll() }
                                    .labelStyle(.iconOnly).buttonStyle(.glass).controlSize(.small)
                                    .help("Clear tag filter")
                            }
                        }
                        .padding(.horizontal, 10).padding(.vertical, 4)
                    }
                }
            }
            List(rows, id: \.address, selection: selection) { b in
                VStack(alignment: .leading, spacing: 3) {
                    HStack {
                        Text(model.program.label(for: b.address)).lineLimit(1).truncationMode(.middle)
                        Spacer(minLength: 4)
                        Text(b.address.hex).font(.caption.monospaced()).foregroundStyle(.tertiary)
                    }
                    if !b.note.isEmpty { Text(b.note).font(.caption).foregroundStyle(.secondary).lineLimit(2) }
                    if !b.tags.isEmpty {
                        HStack(spacing: 4) { ForEach(b.tags, id: \.self) { TagChip(tag: $0) } }
                    }
                }
                .tag(b.address)
                .peekOnForceClick(model: model, address: b.address)
                .contextMenu { RowMenu(model: model, address: b.address) }
            }
            .overlay {
                if rows.isEmpty {
                    if all.isEmpty {
                        ContentUnavailableView("No Bookmarks", systemImage: "bookmark",
                                               description: Text("Press ⌘D to bookmark an address, ⇧⌘D to add a note and tags."))
                    } else {
                        ContentUnavailableView("No Matching Bookmarks", systemImage: "tag.slash")
                    }
                }
            }
        }
    }
}

struct AnyPrimitiveButtonStyle: PrimitiveButtonStyle {
    private let make: (Configuration) -> AnyView
    init<S: PrimitiveButtonStyle>(_ s: S) { make = { AnyView(s.makeBody(configuration: $0)) } }
    func makeBody(configuration: Configuration) -> some View { make(configuration) }
}

struct TagChip: View {
    var tag: String
    var body: some View {
        Text(tag)
            .font(.caption2.weight(.medium))
            .padding(.horizontal, 6).padding(.vertical, 1)
            .foregroundStyle(Theme.tagColor(tag))
            .background(Capsule().fill(Theme.tagColor(tag).opacity(0.15)))
    }
}

/// Note + tags editor. Tags are typed comma- or space-separated; existing tags are offered as
/// one-click suggestions.
struct BookmarkEditor: View {
    var model: DocumentModel
    var address: Address
    @State private var note = ""
    @State private var tags: [String] = []
    @State private var tagDraft = ""
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let known = model.program.bookmarkTags().map(\.tag).filter { !tags.contains($0) }
        VStack(alignment: .leading, spacing: 12) {
            Text("Bookmark").font(.headline)
            Text("\(model.program.label(for: address)) · \(address.hex)").font(.callout).foregroundStyle(.secondary)
            TextField("Note", text: $note, axis: .vertical).lineLimit(1...4)
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 4) {
                    ForEach(tags, id: \.self) { t in
                        Button { tags.removeAll { $0 == t } } label: {
                            HStack(spacing: 2) { TagChip(tag: t); Image(systemName: "xmark").font(.caption2).foregroundStyle(.secondary) }
                        }
                        .buttonStyle(.plain)
                        .help("Remove tag")
                    }
                    TextField("Add tags", text: $tagDraft)
                        .textFieldStyle(.plain)
                        .onSubmit(addDraft)
                        .onChange(of: tagDraft) { _, v in if v.hasSuffix(",") || v.hasSuffix(" ") { addDraft() } }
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
            }
            HStack {
                if model.program.bookmark(at: address) != nil {
                    Button("Remove Bookmark", role: .destructive) { model.setBookmark(address, nil); dismiss() }
                }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save", action: save).keyboardShortcut(.defaultAction).buttonStyle(.glassProminent)
            }
        }
        .padding(20)
        .frame(width: 460)
        .onAppear {
            let b = model.program.bookmark(at: address)
            note = b?.note ?? ""
            tags = b?.tags ?? []
        }
    }

    private func addDraft() {
        tags = BookmarkEntry.normalize(tags + tagDraft.split(whereSeparator: { $0 == "," || $0 == " " }).map(String.init))
        tagDraft = ""
    }

    private func save() {
        addDraft()
        model.setBookmark(address, BookmarkEntry(note: note.trimmingCharacters(in: .whitespacesAndNewlines), tags: tags))
        dismiss()
    }
}
