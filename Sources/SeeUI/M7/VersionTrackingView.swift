import SwiftUI
import AppKit
import UniformTypeIdentifiers
import SeeCore
import SeeAnalysis
import SeeTools
import SeeVT

/// Version Tracking (Tools ▸ Version Tracking): the current document is the destination; pick
/// an annotated source (a .seeproj or a binary), correlate, accept matches and carry their
/// markup over. Every Apply is one undo step on this document. Sessions save to `.seevt`.
struct VersionTrackingView: View {
    let model: DocumentModel

    @State private var handle: VTHandle?
    @State private var rows: [Row] = []
    @State private var selection: Int?
    @State private var markup: [VTMarkupItem] = []
    @State private var checkedItems = Set<String>()
    @State private var comparison: Comparison?
    @State private var compareMode = CompareMode.listing
    @State private var busy = false
    @State private var message = "Choose an annotated source (a .seeproj or the old binary) to port its markup to this binary."
    @State private var statusFilter: StatusFilter = .all
    @State private var kindFilter: KindFilter = .all
    @State private var query = ""
    @State private var minScore = 0.0
    @State private var overwrite = false
    @State private var revision = 0
    @State private var detailJob = LatestTask()

    init(model: DocumentModel) { self.model = model }

    struct Row: Identifiable, Hashable {
        var match: VTMatch
        var status: VTMatchStatus
        var conflicts: Int
        var id: Int { match.id }
    }

    enum CompareMode: String, CaseIterable, Identifiable { case listing = "Listing", pseudocode = "Pseudocode"; var id: String { rawValue } }
    enum StatusFilter: String, CaseIterable, Identifiable { case all = "All", available = "Available", accepted = "Accepted", blocked = "Blocked", rejected = "Rejected", conflicts = "Conflicts"; var id: String { rawValue } }
    enum KindFilter: String, CaseIterable, Identifiable { case all = "All", function = "Functions", data = "Data"; var id: String { rawValue } }

    struct Comparison: Sendable { var source: String; var destination: String }

    var body: some View {
        VStack(spacing: 0) {
            toolbar.padding(8)
            if let h = handle {
                let s = h.session.summary()
                Text("\(h.session.name) — \(s.matches) matches (\(s.functionMatches) functions, \(s.dataMatches) data) · \(s.accepted) accepted · \(s.available) available · \(s.blocked) blocked · \(s.rejected) rejected · \(s.conflicted) in conflict · \(s.markupApplied) markup applied")
                    .font(.callout).foregroundStyle(.secondary).lineLimit(1)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 8).padding(.bottom, 4)
                    .id(revision)
                filters.padding(.horizontal, 8).padding(.bottom, 6)
            }
            Divider()
            AdaptiveSplit(minFirst: CGSize(width: 380, height: 140), minSecond: CGSize(width: 520, height: 200),
                          across: 0.4, down: 0.4) {
                matchTable
            } second: {
                AdaptiveSplit(minFirst: CGSize(width: 300, height: 140), minSecond: CGSize(width: 300, height: 140)) {
                    comparisonPane
                } second: {
                    markupPane
                }
            }
        }
        .onChange(of: selection) { loadDetail() }
        .onChange(of: compareMode) { loadDetail() }
        .onChange(of: FilterKey(status: statusFilter, kind: kindFilter, query: query, minScore: minScore, revision: revision)) { rebuildRows() }
    }

    private struct FilterKey: Equatable { var status: StatusFilter; var kind: KindFilter; var query: String; var minScore: Double; var revision: Int }

    // MARK: Toolbar and filters

    private var toolbar: some View {
        ToolbarRow {
            Button("Choose Source…", systemImage: "doc.badge.plus") { chooseSource() }
            Button("Open Session…", systemImage: "folder") { openSession() }
            Button("Save Session…", systemImage: "square.and.arrow.down") { saveSession() }.disabled(handle == nil)
            Divider().frame(height: 18)
            Menu("Correlate", systemImage: "point.3.connected.trianglepath.dotted") {
                Button("All Correlators") { correlate(VTCorrelator.defaults) }
                Divider()
                ForEach(VTCorrelator.allCases, id: \.self) { c in
                    Button(c.rawValue.replacingOccurrences(of: "_", with: " ").capitalized) { correlate([c]) }
                }
            }
            .fixedSize()
            .disabled(handle == nil || busy)
            Button("Auto-Accept", systemImage: "checkmark.seal") { autoAccept() }.disabled(handle == nil || busy)
                .help("Accept available matches with confidence ≥ 0.9, best first, skipping blocked ones")
            Spacer()
            if busy { ProgressView().controlSize(.small) }
            Text(message).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
        }
    }

    private var filters: some View {
        ToolbarRow {
            Picker("Status", selection: $statusFilter) { ForEach(StatusFilter.allCases) { Text($0.rawValue).tag($0) } }.fixedSize()
            Picker("Kind", selection: $kindFilter) { ForEach(KindFilter.allCases) { Text($0.rawValue).tag($0) } }.fixedSize()
            TextField("Filter names", text: $query).textFieldStyle(.roundedBorder).frame(maxWidth: 220)
            Text("Min score")
            Slider(value: $minScore, in: 0...1).frame(width: 120)
            Text(minScore, format: .number.precision(.fractionLength(2))).monospacedDigit().frame(width: 34)
            Spacer()
            Button("Accept") { decide(.accept) }.disabled(selection == nil)
            Button("Reject") { decide(.reject) }.disabled(selection == nil)
            Button("Clear") { decide(.clear) }.disabled(selection == nil)
        }
    }

    // MARK: Panes

    private var matchTable: some View {
        Table(rows, selection: $selection) {
            TableColumn("Status") { r in Label(r.status.rawValue.capitalized, systemImage: icon(r.status)).foregroundStyle(color(r.status)) }.width(96)
            TableColumn("Kind") { r in Text(r.match.kind.rawValue) }.width(56)
            TableColumn("Score") { r in Text(r.match.score, format: .number.precision(.fractionLength(3))).monospacedDigit() }.width(50)
            TableColumn("Conf.") { r in Text(r.match.confidence, format: .number.precision(.fractionLength(2))).monospacedDigit() }.width(40)
            TableColumn("Sim.") { r in Text(r.match.similarity, format: .number.precision(.fractionLength(2))).monospacedDigit() }.width(40)
            TableColumn("Source") { r in Text("\(r.match.sourceName)  \(r.match.source.hex)").lineLimit(1) }
            TableColumn("Destination") { r in Text("\(r.match.destinationName)  \(r.match.destination.hex)").lineLimit(1) }
            TableColumn("Correlators") { r in Text(r.match.correlators.map(\.rawValue).joined(separator: ", ")).lineLimit(1).foregroundStyle(.secondary) }
            TableColumn("!") { r in Text(r.conflicts > 0 ? "\(r.conflicts)" : "").foregroundStyle(.orange).help("Matches sharing this source or destination") }.width(20)
            TableColumn("Markup") { r in Text(r.match.applied.isEmpty ? "" : "\(r.match.applied.count) applied").foregroundStyle(.secondary) }.width(70)
        }
        .contextMenu(forSelectionType: Int.self) { ids in
            Button("Accept") { decide(.accept, ids: Array(ids)) }
            Button("Reject") { decide(.reject, ids: Array(ids)) }
            Button("Clear Status") { decide(.clear, ids: Array(ids)) }
            Divider()
            Button("Apply Markup") { apply(matchIDs: Array(ids), itemIDs: nil) }
            Button("Go to Destination") { if let id = ids.first, let m = handle?.session.match(id) { model.go(to: m.destination) } }
        } primaryAction: { ids in
            if let id = ids.first, let m = handle?.session.match(id) { model.go(to: m.destination) }
        }
    }

    private var comparisonPane: some View {
        VStack(spacing: 0) {
            Picker("", selection: $compareMode) { ForEach(CompareMode.allCases) { Text($0.rawValue).tag($0) } }
                .pickerStyle(.segmented).labelsHidden().padding(6)
            if let c = comparison {
                AdaptiveSplit(minFirst: CGSize(width: 160, height: 70), minSecond: CGSize(width: 160, height: 70)) {
                    codeColumn("Source", c.source)
                } second: {
                    codeColumn("Destination", c.destination)
                }
            } else {
                Text(selection == nil ? "Select a match to compare source and destination." : "Loading…")
                    .foregroundStyle(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private func codeColumn(_ title: String, _ text: String) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(title).font(.caption.bold()).foregroundStyle(.secondary).padding(.horizontal, 6)
            ScrollView([.vertical, .horizontal]) {
                Text(text).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .topLeading).padding(6)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var markupPane: some View {
        VStack(spacing: 0) {
            ToolbarRow {
                Text("Markup").font(.headline)
                Spacer()
                Toggle("Overwrite", isOn: $overwrite).help("Replace destination values that differ (conflicts)")
                Button("Apply Selected") { if let id = selection { apply(matchIDs: [id], itemIDs: checkedItems) } }
                    .disabled(checkedItems.isEmpty || selectedStatus != .accepted)
                Button("Apply All") { if let id = selection { apply(matchIDs: [id], itemIDs: nil) } }
                    .disabled(selection == nil || selectedStatus != .accepted)
                Button("Apply All Accepted") { applyAllAccepted() }.disabled(handle == nil)
            }
            .padding(6)
            if selection != nil, selectedStatus != .accepted {
                Text("Accept the match to apply its markup.").font(.callout).foregroundStyle(.secondary).padding(.bottom, 4)
            }
            List(markup) { it in
                HStack(alignment: .firstTextBaseline) {
                    Toggle("", isOn: Binding(get: { checkedItems.contains(it.id) },
                                             set: { if $0 { checkedItems.insert(it.id) } else { checkedItems.remove(it.id) } }))
                        .labelsHidden().disabled(!it.canApply && !(overwrite && it.status == .conflict))
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text(it.kind.rawValue.replacingOccurrences(of: "_", with: " ") + (it.key.isEmpty ? "" : " \(it.key)")).bold()
                            Text(it.status.rawValue).font(.caption).padding(.horizontal, 4)
                                .background(statusColor(it.status).opacity(0.2), in: RoundedRectangle(cornerRadius: 3))
                            Spacer()
                            Text("\(it.sourceAddress.hex) → \(it.destinationAddress?.hex ?? "—")").font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                        Text(it.sourceValue).font(.callout.monospaced()).lineLimit(3)
                        if let d = it.destinationValue, it.status == .conflict {
                            Text("destination: \(d)").font(.caption.monospaced()).foregroundStyle(.orange).lineLimit(2)
                        }
                    }
                }
            }
            .overlay { if markup.isEmpty { Text(selection == nil ? "" : "No markup for this match.").foregroundStyle(.secondary) } }
        }
    }

    private var selectedStatus: VTMatchStatus? { rows.first { $0.id == selection }?.status }

    private func icon(_ s: VTMatchStatus) -> String {
        switch s { case .accepted: "checkmark.circle.fill"; case .rejected: "xmark.circle"; case .blocked: "lock"; case .available: "circle" }
    }
    private func color(_ s: VTMatchStatus) -> Color {
        switch s { case .accepted: .green; case .rejected: .secondary; case .blocked: .orange; case .available: .primary }
    }
    private func statusColor(_ s: VTMarkupStatus) -> Color {
        switch s { case .new: .blue; case .conflict: .orange; case .same, .applied: .green; case .unmapped: .gray }
    }

    // MARK: Actions

    private func rebuildRows() {
        guard let vt = handle?.session else { rows = []; return }
        let st = vt.statuses(), cf = vt.conflicts()
        let q = query.lowercased()
        rows = vt.matches.compactMap { m in
            let status = st[m.id] ?? m.stored
            switch statusFilter {
            case .all: break
            case .available: guard status == .available else { return nil }
            case .accepted: guard status == .accepted else { return nil }
            case .blocked: guard status == .blocked else { return nil }
            case .rejected: guard status == .rejected else { return nil }
            case .conflicts: guard cf[m.id] != nil else { return nil }
            }
            if kindFilter == .function, m.kind != .function { return nil }
            if kindFilter == .data, m.kind != .data { return nil }
            if m.score < minScore { return nil }
            if !q.isEmpty, !m.sourceName.lowercased().contains(q), !m.destinationName.lowercased().contains(q) { return nil }
            return Row(match: m, status: status, conflicts: cf[m.id]?.count ?? 0)
        }
        .sorted { ($0.match.score, -$0.id) > ($1.match.score, -$1.id) }
    }

    private func refresh() {
        revision += 1
        loadDetail()
    }

    private func loadDetail() {
        markup = []
        comparison = nil
        checkedItems = []
        guard let h = handle, let id = selection, let m = h.session.match(id) else { return }
        let ws = AppModel.shared.workspace
        let src = ws.session(h.sourceID), dst = model.session
        let mode = compareMode
        let vt = h.session
        detailJob.start(priority: .userInitiated) { isCurrent in
            let items = await Task.detached { vt.markup(for: id) }.value
            let comp = await Task.detached { Self.compare(m, src, dst, mode) }.value
            guard isCurrent(), selection == id else { return }
            markup = items
            checkedItems = Set(items.filter(\.canApply).map(\.id))
            comparison = comp
        }
    }

    nonisolated static func compare(_ m: VTMatch, _ src: Session?, _ dst: Session, _ mode: CompareMode) -> Comparison {
        func text(_ s: Session?, _ a: Address) -> String {
            guard let s else { return "(source closed)" }
            let p = s.program
            if m.kind == .data {
                let value = p.string(at: a).map { "\"\($0.value)\"" } ?? ""
                return "\(a.hex)  \(p.label(for: a))\n\(value)\n\(p.comment(at: a) ?? "")"
            }
            guard let f = p.function(at: a) else { return "no function at \(a.hex)" }
            switch mode {
            case .listing:
                return p.disassemble(function: f).map { i in
                    let c = p.inlineComment(at: i.address).map { "    ; \($0)" } ?? ""
                    let label = i.address == f.address ? "\(p.label(for: f.address)):\n" : (p.userNames()[i.address].map { "\($0):\n" } ?? "")
                    return "\(label)  \(i.address.hex)  \(i.text)\(c)"
                }.joined(separator: "\n")
            case .pseudocode:
                do throws(SeeError) { return try s.decompiler.decompile(f.address).lines.map(\.text).joined(separator: "\n") }
                catch { return "decompilation failed: \(error.message)" }
            }
        }
        return Comparison(source: text(src, m.source), destination: text(dst, m.destination))
    }

    private func chooseSource() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "Choose the annotated source: a See project (.seeproj) or the old binary"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let ws = AppModel.shared.workspace
        let dst = model.session
        busy = true
        message = "Opening \(url.lastPathComponent)…"
        Task {
            do throws(SeeError) {
                let src = try await Background.run("vtOpenSource") { () throws(SeeError) -> Session in try ws.openVTPath(url.path, architecture: dst.image.architecture.rawValue) }
                guard src !== dst else { throw .invalidArgument(field: "source", message: "the source must be a different binary than this document") }
                message = "Analysing \(url.lastPathComponent)…"
                _ = await ws.waitForAnalysis(src, timeout: 600)
                let h = try ws.createVersionTracking(source: src, destination: dst, file: nil)
                handle = h
                message = "Correlating…"
                let vt = h.session
                _ = await Task.detached { vt.correlate() }.value
                busy = false
                message = "Source: \(url.lastPathComponent). Accept matches, then apply their markup."
                refresh()
            } catch {
                busy = false
                message = error.message
            }
        }
    }

    private func openSession() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "seevt") ?? .json, .json]
        panel.message = "Open a version tracking session (.seevt)"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let ws = AppModel.shared.workspace
        let dst = model.session
        busy = true
        Task {
            do throws(SeeError) {
                let st = try VTSession.loadState(from: url)
                let src = try await Background.run("vtOpenSession") { () throws(SeeError) -> Session in try ws.openVTSide(st.source) }
                _ = await ws.waitForAnalysis(src, timeout: 600)
                if st.destination.path != dst.program.url.path {
                    message = "Note: this session was made for \((st.destination.path as NSString).lastPathComponent); using this document as the destination."
                }
                handle = try ws.createVersionTracking(source: src, destination: dst, file: url, state: st)
                busy = false
                if !message.hasPrefix("Note") { message = "Resumed \(url.lastPathComponent)." }
                refresh()
            } catch {
                busy = false
                message = error.message
            }
        }
    }

    private func saveSession() {
        guard let h = handle else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = (h.file?.lastPathComponent) ?? "\(model.program.url.lastPathComponent).seevt"
        panel.allowedContentTypes = [UTType(filenameExtension: "seevt") ?? .json]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do throws(SeeError) {
            try h.session.save(to: url)
            // Later changes keep saving to the chosen file.
            let ws = AppModel.shared.workspace
            if let src = ws.session(h.sourceID) {
                handle = try ws.createVersionTracking(source: src, destination: model.session, file: url, state: h.session.snapshot)
            }
            message = "Saved \(url.lastPathComponent)."
        } catch { message = error.message }
    }

    private func autosave() {
        guard let h = handle else { return }
        do throws(SeeError) { try h.autosave() } catch { message = error.message }
    }

    private func correlate(_ cs: [VTCorrelator]) {
        guard let vt = handle?.session else { return }
        busy = true
        message = "Correlating…"
        Task {
            let (added, _) = await Task.detached { vt.correlate(cs) }.value
            busy = false
            message = "\(added) new matches."
            autosave()
            refresh()
        }
    }

    private func autoAccept() {
        guard let vt = handle?.session else { return }
        let ids = vt.autoAccept(minConfidence: 0.9)
        message = "Accepted \(ids.count) matches."
        autosave()
        refresh()
    }

    private func decide(_ d: VTSession.Decision, ids: [Int]? = nil) {
        guard let vt = handle?.session, let targets = ids ?? selection.map({ [$0] }) else { return }
        let r = vt.decide(targets, d)
        message = r.refused.isEmpty ? "\(d.rawValue.capitalized): \(r.changed.count) matches." : r.refused.values.first ?? ""
        autosave()
        refresh()
    }

    private func applyAllAccepted() {
        guard let vt = handle?.session else { return }
        apply(matchIDs: vt.matches.filter { $0.stored == .accepted }.map(\.id), itemIDs: nil)
    }

    private func apply(matchIDs: [Int], itemIDs: Set<String>?) {
        guard let vt = handle?.session else { return }
        let overwrite = self.overwrite
        busy = true
        Task {
            let r = await Task.detached { vt.applyMarkup(matchIDs: matchIDs, itemIDs: itemIDs, overwrite: overwrite) }.value
            busy = false
            message = r.applied.isEmpty ? "Nothing to apply (\(r.skipped.count) items already present, conflicting or unmapped)."
                : "Applied \(r.applied.count) markup items — Edit ▸ Undo reverts them in one step."
            autosave()
            refresh()
        }
    }
}
