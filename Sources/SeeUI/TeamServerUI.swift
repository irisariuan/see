import SwiftUI
import SeeCore
import SeeAnalysis
import SeeTools
import SeeSimilarity

/// Team server client in the app (docs/team-server.md): Settings → Team, Edit → Push/Pull
/// Function Metadata with a review sheet, and project sharing while a document is open.
/// Nothing is sent until a server is configured in Settings.
@Observable
final class TeamState {
    struct Row: Identifiable {
        var candidate: TeamSync.PullCandidate
        var selected: Bool
        var id: Address { candidate.address }
    }

    var busy = false
    var showPullSheet = false
    var rows: [Row] = []
    var queried = 0
    var alert: String?
    var sharing = false
    var sharingStatus = ""
    var conflicts: [TeamProjectSync.Conflict] = []
    var showConflicts = false
    @ObservationIgnored var sync: TeamProjectSync?

    static var configured: Bool { TeamServerConfiguration.load() != nil }

    func push(_ model: DocumentModel) {
        guard !busy else { return }
        busy = true
        let program = model.program
        Task {
            defer { busy = false }
            do throws(SeeError) {
                let client = try TeamClient.configured()
                let records = await Background.run("teamPushRecords") { TeamSync.pushRecords(program) }
                let r = try await client.push(records)
                var lines = ["Pushed \(records.count) functions to \(client.configuration.url): \(r.created) new, \(r.updated) updated, \(r.unchanged) unchanged."]
                if !r.replaced.isEmpty {
                    lines.append("\(r.replaced.count) replaced other users' metadata:")
                    lines += r.replaced.prefix(12).map { "• \($0.previous.address.hex): \($0.previous.name) (\($0.previous.user ?? "?")) → \($0.name)" }
                    if r.replaced.count > 12 { lines.append("…and \(r.replaced.count - 12) more") }
                }
                if !r.rejected.isEmpty { lines.append("\(r.rejected.count) rejected: \(r.rejected.prefix(3).joined(separator: "; "))") }
                alert = lines.joined(separator: "\n")
            } catch {
                alert = error.description
            }
        }
    }

    func pull(_ model: DocumentModel) {
        guard !busy else { return }
        busy = true
        let program = model.program
        Task {
            defer { busy = false }
            do throws(SeeError) {
                let client = try TeamClient.configured()
                let qs = await Background.run("teamQueries") { TeamSync.queries(program) }
                let response = try await client.query(TeamQueryRequest(functions: qs))
                let cands = await Background.run("teamCandidates") { TeamSync.candidates(program, response: response) }
                queried = qs.count
                rows = cands.map { Row(candidate: $0, selected: !$0.isConflict) }
                if rows.isEmpty { alert = "The server has nothing new for the \(qs.count) functions of this binary." } else { showPullSheet = true }
            } catch {
                alert = error.description
            }
        }
    }

    func applySelected(_ model: DocumentModel) {
        let chosen = rows.filter(\.selected).map(\.candidate)
        let program = model.program
        Task {
            // Ticking a conflicting row in the review sheet is the user's choice to overwrite.
            let outcomes = await Background.run("teamApply") { TeamSync.apply(chosen, overwrite: true, to: program) }
            let applied = outcomes.filter { !$0.applied.isEmpty }.count
            let notes = outcomes.flatMap { o in o.notes.map { "\(o.address.hex): \($0)" } }
            if !notes.isEmpty { alert = "Applied metadata to \(applied) functions.\n" + notes.prefix(10).joined(separator: "\n") }
            showPullSheet = false
        }
    }

    /// Project sharing loop, run by the document window's `.task` (cancelled when it closes).
    func runSharing(_ model: DocumentModel) async {
        guard let cfg = TeamServerConfiguration.load(), cfg.projectSharing, let client = try? TeamClient(cfg) else { return }
        let s = TeamProjectSync(program: model.program, client: client)
        sync = s
        sharing = true
        defer { sharing = false; sync = nil }
        let interval = max(1, min(60, cfg.pollInterval))
        while !Task.isCancelled {
            do throws(SeeError) {
                // Long-poll so remote edits arrive within a second or so; local edits go out on the next round.
                let r = try await s.tick(wait: interval)
                sharingStatus = "Sharing at #\(r.latest)" + (r.applied.isEmpty ? "" : ", \(r.applied.count) remote edits applied")
                if !r.conflicts.isEmpty {
                    conflicts += r.conflicts
                    showConflicts = true
                }
                if r.published == 0 && r.applied.isEmpty { try? await Task.sleep(for: .seconds(1)) }
            } catch {
                sharingStatus = "Sharing paused: \(error.description)"
                try? await Task.sleep(for: .seconds(interval))
            }
        }
    }

    /// Replace the kept local value with the remote one (it is published as a new edit).
    func useTheirs(_ c: TeamProjectSync.Conflict, _ model: DocumentModel) {
        let program = model.program
        Task { await Background.run("teamUseTheirs") { TeamProjectSync.applyValue(c.kind, address: c.address, name: c.name, value: c.remote, to: program) } }
        conflicts.removeAll { $0.id == c.id }
        if conflicts.isEmpty { showConflicts = false }
    }
}

// MARK: - Settings

struct TeamSettings: View {
    @State private var url = ""
    @State private var token = ""
    @State private var allowInsecure = false
    @State private var projectSharing = false
    @State private var pollInterval = 10.0
    @State private var configured = false
    @State private var message = ""
    @State private var testing = false

    var body: some View {
        Form {
            Section {
                TextField("Server URL", text: $url, prompt: Text("https://see.example.com"))
                SecureField("Token", text: $token, prompt: Text("from `see server add-user`"))
                Toggle("Allow plain HTTP to other machines", isOn: $allowInsecure)
                Text("Nothing is sent to a server until one is saved here. Push and Pull run only when you choose them in the Edit menu; project sharing runs only when enabled below. The token is stored in \(TeamServerConfiguration.fileURL.path) (readable only by you).")
                    .font(.callout).foregroundStyle(.secondary)
            } header: { Text("Team server") }
            Section("Project sharing") {
                Toggle("Share renames, comments and types of open binaries", isOn: $projectSharing)
                Stepper("Poll every \(Int(pollInterval)) s", value: $pollInterval, in: 1...60)
                    .disabled(!projectSharing)
                Text("Everyone with the same file (same SHA-256) sees each other's edits. When two people change the same thing, the last change wins and the overwritten value is shown so you can take it back. Applies to binaries opened afterwards.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section {
                HStack {
                    Button("Test and Save") { save() }
                        .disabled(url.isEmpty || token.isEmpty || testing)
                    Button("Disconnect", role: .destructive) {
                        TeamServerConfiguration.remove()
                        load()
                        message = "Disconnected: network use is off."
                    }
                    .disabled(!configured)
                    if testing { ProgressView().controlSize(.small) }
                }
                if !message.isEmpty { Text(message).font(.callout).foregroundStyle(.secondary).textSelection(.enabled) }
            }
        }
        .formStyle(.grouped)
        .onAppear(perform: load)
    }

    private func load() {
        let c = TeamServerConfiguration.load()
        configured = c != nil
        url = c?.url ?? ""
        token = c?.token ?? ""
        allowInsecure = c?.allowInsecure ?? false
        projectSharing = c?.projectSharing ?? false
        pollInterval = c?.pollInterval ?? 10
    }

    private func save() {
        let cfg = TeamServerConfiguration(url: url, token: token, allowInsecure: allowInsecure, projectSharing: projectSharing, pollInterval: pollInterval)
        testing = true
        message = ""
        Task {
            defer { testing = false }
            do throws(SeeError) {
                let st = try await TeamClient(cfg).status()
                try cfg.save()
                configured = true
                message = "Signed in as \(st.user). The server has \(st.functions) functions from \(st.binaries) binaries."
            } catch {
                message = "Not saved: \(error.description)"
            }
        }
    }
}

// MARK: - Commands and sheets

struct TeamCommands: View {
    let doc: DocumentModel?
    var body: some View {
        Divider()
        Button("Push Function Metadata") { if let d = doc { d.team.push(d) } }
            .disabled(doc == nil || doc?.team.busy == true || !TeamState.configured)
        Button("Pull Function Metadata…") { if let d = doc { d.team.pull(d) } }
            .disabled(doc == nil || doc?.team.busy == true || !TeamState.configured)
        Button("Project Sharing Conflicts…") { doc?.team.showConflicts = true }
            .disabled(doc?.team.conflicts.isEmpty != false)
    }
}

extension View {
    /// Team server sheets, alerts and the project-sharing loop for one document window.
    func teamServer(_ model: DocumentModel) -> some View {
        modifier(TeamServerModifier(model: model, team: model.team))
    }
}

private struct TeamServerModifier: ViewModifier {
    let model: DocumentModel
    @Bindable var team: TeamState

    func body(content: Content) -> some View {
        content
            .sheet(isPresented: $team.showPullSheet) { PullReviewSheet(model: model, team: team) }
            .sheet(isPresented: $team.showConflicts) { SharingConflictsSheet(model: model, team: team) }
            .alert("Team Server", isPresented: Binding(get: { team.alert != nil }, set: { if !$0 { team.alert = nil } })) {
                Button("OK") { team.alert = nil }
            } message: { Text(team.alert ?? "") }
            .task { await team.runSharing(model) }
    }
}

struct PullReviewSheet: View {
    let model: DocumentModel
    @Bindable var team: TeamState
    @Environment(\.dismiss) private var dismiss
    @State private var focus: Address?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Pull Function Metadata").font(.headline)
            Text("\(team.rows.count) of \(team.queried) functions have different metadata on the server. Rows marked as conflicts would replace your own names, prototypes or comments; they are unticked by default.")
                .font(.callout).foregroundStyle(.secondary)
            Table($team.rows, selection: $focus) {
                TableColumn("") { $row in Toggle("", isOn: $row.selected).labelsHidden() }.width(24)
                TableColumn("Address") { $row in Text(row.candidate.address.hex).monospaced() }.width(min: 90, ideal: 110)
                TableColumn("Local") { $row in Text(row.candidate.localName).lineLimit(1) }
                TableColumn("Server") { $row in Text(row.candidate.match.record.name).lineLimit(1) }
                TableColumn("By") { $row in Text(row.candidate.match.record.user ?? "") }.width(min: 50, ideal: 80)
                TableColumn("Conf.") { $row in Text(String(format: "%.2f", row.candidate.match.confidence)).monospacedDigit() }.width(44)
                TableColumn("Changes") { $row in
                    let c = row.candidate
                    Text(c.changes.names.map { c.conflicts.names.contains($0) ? "\($0) ⚠︎" : $0 }.joined(separator: ", "))
                        .foregroundStyle(c.isConflict ? .orange : .primary)
                }
            }
            .frame(minHeight: 260)
            if let a = focus, let row = team.rows.first(where: { $0.id == a }) {
                detail(row.candidate)
            }
            HStack {
                Button("Select All") { for i in team.rows.indices { team.rows[i].selected = true } }
                Button("Select None") { for i in team.rows.indices { team.rows[i].selected = false } }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Apply \(team.rows.filter(\.selected).count)") { team.applySelected(model) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!team.rows.contains(where: \.selected))
                    .keyboardShortcut(.defaultAction)
                    .disabled(!team.rows.contains(where: \.selected))
            }
        }
        .padding()
        .frame(minWidth: 760, minHeight: 440)
    }

    @ViewBuilder private func detail(_ c: TeamSync.PullCandidate) -> some View {
        let r = c.match.record
        Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
            GridRow { Text("").bold(); Text("Local").bold(); Text("Server (\(r.user ?? "?"), \(r.updated ?? ""))").bold() }
            GridRow { Text("Name"); Text(c.localName); Text(r.name) }
            GridRow { Text("Prototype"); Text(c.localPrototype ?? "—"); Text(r.prototype ?? "—") }
            GridRow { Text("Comment"); Text(c.localComment ?? "—").lineLimit(3); Text(r.comment ?? "—").lineLimit(3) }
            GridRow { Text("Match"); Text(""); Text(c.match.sameFunction ? "same function of the same file" : "\(r.binaryName ?? r.binarySha256.prefix(12) + "…") \(r.address.hex), similarity \(String(format: "%.2f", c.match.similarity))") }
        }
        .font(.callout.monospaced())
        .textSelection(.enabled)
    }
}

struct SharingConflictsSheet: View {
    let model: DocumentModel
    @Bindable var team: TeamState
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Project Sharing Conflicts").font(.headline)
            Text("You and someone else changed the same thing. Your change was sent last, so it is what everyone now sees. Use Theirs to switch everyone to the other value.")
                .font(.callout).foregroundStyle(.secondary)
            List(team.conflicts) { c in
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(c.kind.rawValue) \(c.kind == .types ? (c.name ?? "") : c.address.hex)").bold()
                        Text("Yours: \(c.local ?? "(removed)")").lineLimit(2)
                        Text("\(c.remoteUser): \(c.remote ?? "(removed)")").lineLimit(2).foregroundStyle(.secondary)
                    }
                    .font(.callout.monospaced())
                    Spacer()
                    Button("Use Theirs") { team.useTheirs(c, model) }
                }
            }
            .frame(minHeight: 220)
            HStack {
                Text(team.sharingStatus).font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("Clear") { team.conflicts.removeAll(); dismiss() }
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding()
        .frame(minWidth: 620, minHeight: 360)
    }
}
