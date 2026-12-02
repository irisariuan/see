public import SwiftUI
public import SeeTools
import SeeCore
import SeeMCP
import Observation

/// Process-wide state: the shared workspace (also served to attached agents), the tool
/// registry, the MCP attach listener and the agent activity log.
@Observable
public final class AppModel {
    public static let shared = AppModel()
    nonisolated static let documentWorkspace = Workspace()

    public let workspace: Workspace
    public let registry: ToolRegistry
    public private(set) var activity: [ToolCallRecord] = []
    public private(set) var mcpListening = false
    public private(set) var mcpError: String?
    @ObservationIgnored private var listener: AttachSocket.Listener?
    @ObservationIgnored private var documents: [String: WeakDoc] = [:]
    @ObservationIgnored private let bridge = UIBridge()
    @ObservationIgnored let activeDocumentBox = ActiveDocumentBox()

    struct WeakDoc { weak var model: DocumentModel? }

    @ObservationIgnored @AppStorage("mcpAttachEnabled") var mcpAttachEnabled = true

    init() {
        workspace = Self.documentWorkspace
        AnalysisPreferences.apply()
        registry = ToolRegistry(workspace: workspace)
        workspace.uiDelegate = bridge
        registry.observeCalls { record in
            Task { @MainActor in AppModel.shared.append(record) }
        }
        if mcpAttachEnabled { startMCP() }
    }

    private func append(_ r: ToolCallRecord) {
        activity.append(r)
        if activity.count > 500 { activity.removeFirst(activity.count - 500) }
        if let id = r.binaryID { documents[id]?.model?.agentDidCall(r) }
    }

    public func activity(for binaryID: String) -> [ToolCallRecord] { activity.filter { $0.binaryID == binaryID } }

    // MARK: Documents

    func register(_ model: DocumentModel) { documents[model.session.id] = WeakDoc(model: model) }
    func document(for id: String) -> DocumentModel? { documents[id]?.model }

    // MARK: MCP attach

    public func startMCP() {
        guard listener == nil else { return }
        let l = AttachSocket.Listener(registry: registry)
        do throws(SeeError) {
            try l.start()
            listener = l
            mcpListening = true
            mcpError = nil
        } catch {
            mcpError = error.message
            mcpListening = false
        }
    }

    /// App termination: apply queued edits and write pending project data before exit. This
    /// blocks on purpose; it is the one place the main thread waits for background work.
    public func prepareForTermination() {
        for doc in documents.values.compactMap(\.model) { doc.edits.drainBlocking() }
        for session in workspace.sessions() { session.store?.flush() }
    }

    public func stopMCP() {
        listener?.stop()
        listener = nil
        mcpListening = false
    }

    public func setMCPEnabled(_ on: Bool) {
        mcpAttachEnabled = on
        on ? startMCP() : stopMCP()
    }

    public var socketPath: String { AttachSocket.socketURL.path }

    /// Path of the bundled CLI (Contents/Helpers/see), if present.
    public var cliPath: String {
        Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/see").path
    }
}

/// Bridges agent requests (cursor read / navigate) onto the main actor.
final class UIBridge: WorkspaceUIDelegate, @unchecked Sendable {
    nonisolated func currentLocation(binaryID: String) async -> Address? {
        await MainActor.run { AppModel.shared.document(for: binaryID)?.selection }
    }
    nonisolated func navigate(binaryID: String, to address: Address) async -> Bool {
        await MainActor.run {
            guard let d = AppModel.shared.document(for: binaryID) else { return false }
            d.go(to: address, origin: .agent)
            return true
        }
    }
}
