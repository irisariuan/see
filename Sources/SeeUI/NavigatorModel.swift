import Foundation
import Observation
import SeeCore
import SeeLoaders
import SeeAnalysis

/// Rows for the sidebar navigator. Building and filtering run off the main actor: one job at a
/// time (latest wins), debounced while the user types, with partial results published as a
/// long filter proceeds. Views only read the published rows.
@Observable
final class NavigatorModel {
    nonisolated struct StringRow: Identifiable, Hashable, Sendable {
        var id: Address { address }
        var address: Address
        var value: String
        var section: String
        var refs: Int
    }

    /// What the published rows were computed for.
    nonisolated struct Request: Equatable, Sendable {
        var tab: NavigatorTab
        var query: String
        /// Bumps when the underlying lists change (functions, annotations).
        var revision: Int
    }

    private(set) var functionRows: [DocumentModel.FunctionRow] = []
    private(set) var symbolRows: [NamedAddress] = []
    private(set) var stringRows: [StringRow] = []
    private(set) var importRows: [ImportRef] = []
    private(set) var objcClasses: [ObjCClass] = []
    private(set) var objcProtocols: [ObjCProtocol] = []
    /// The request the rows above answer (nil before the first one completes).
    private(set) var completed: Request?
    /// A request is being computed; rows may be partial.
    private(set) var searching = false

    @ObservationIgnored private weak var document: DocumentModel?
    @ObservationIgnored private let job = LatestTask()
    @ObservationIgnored private var requested: Request?
    // Source lists, built once per revision off the main actor.
    @ObservationIgnored private var symbolSource: (revision: Int, rows: [NamedAddress])?
    @ObservationIgnored private var stringSource: (revision: Int, rows: [StringRow])?

    /// Debounce for typing in the search field.
    static let typingDebounce: Duration = .milliseconds(120)

    init(document: DocumentModel) { self.document = document }

    /// Ask for `request`'s rows. Repeating the in-flight or completed request does nothing.
    func request(_ r: Request) {
        guard r != requested else { return }
        let previous = requested
        requested = r
        guard let document else { return }
        // Functions without a query need no work: the model's list is the answer.
        if r.tab == .functions, r.query.isEmpty {
            job.cancel()
            // The view reads `model.functions` directly here; only publish what changed.
            if completed != r { completed = r }
            if searching { searching = false }
            return
        }
        if !searching { searching = true }
        let typing = previous.map { $0.tab == r.tab && $0.query != r.query } ?? false
        let program = document.program
        let functions = document.functions
        let symbolSource = self.symbolSource
        let stringSource = self.stringSource
        job.start(debounce: typing ? Self.typingDebounce : nil, priority: .userInitiated) { [weak self] isCurrent in
            let q = r.query
            switch r.tab {
            case .functions:
                let rows = await IncrementalFilter.run(functions, publish: { [weak self] partial in
                    guard isCurrent() else { return }
                    self?.functionRows = partial
                }) { $0.name.lowercased().contains(q) }
                guard let rows, isCurrent(), let self else { return }
                self.functionRows = rows
            case .symbols:
                let all: [NamedAddress]
                if let s = symbolSource, s.revision == r.revision { all = s.rows }
                else {
                    all = await EngineAsync.allSymbols(program)
                    guard isCurrent(), let self else { return }
                    self.symbolSource = (r.revision, all)
                }
                let rows = q.isEmpty ? all : await IncrementalFilter.run(all, publish: { [weak self] partial in
                    guard isCurrent() else { return }
                    self?.symbolRows = partial
                }) { $0.displayName.lowercased().contains(q) || $0.name.lowercased().contains(q) }
                guard let rows, isCurrent(), let self else { return }
                self.symbolRows = rows
            case .strings:
                let all: [StringRow]
                if let s = stringSource, s.revision == r.revision { all = s.rows }
                else {
                    all = await Background.run("stringRows") {
                        program.strings().map { s in
                            StringRow(address: s.address, value: s.value, section: s.section, refs: program.xrefs(to: s.address).count)
                        }
                    }
                    guard isCurrent(), let self else { return }
                    self.stringSource = (r.revision, all)
                }
                let rows = await IncrementalFilter.run(all, limit: 20_000, publish: { [weak self] partial in
                    guard isCurrent() else { return }
                    self?.stringRows = partial
                }) { q.isEmpty || $0.value.lowercased().contains(q) }
                guard let rows, isCurrent(), let self else { return }
                self.stringRows = rows
            case .imports:
                let rows = await IncrementalFilter.run(program.image.imports) { q.isEmpty || $0.name.lowercased().contains(q) }
                guard let rows, isCurrent(), let self else { return }
                self.importRows = rows
            case .objc:
                let metadata = program.image.objc
                let (classes, protocols) = await Background.run("objcFilter") {
                    (metadata.classes.filter {
                        q.isEmpty || $0.readableName.lowercased().contains(q) || $0.name.lowercased().contains(q) ||
                            $0.methods.contains { $0.selector.lowercased().contains(q) }
                    }, metadata.protocols.filter {
                        q.isEmpty || ($0.swiftName ?? $0.name).lowercased().contains(q) ||
                            $0.methods.contains { $0.selector.lowercased().contains(q) }
                    })
                }
                guard isCurrent(), let self else { return }
                self.objcClasses = classes
                self.objcProtocols = protocols
            case .bookmarks, .swift, .types:
                break
            }
            guard isCurrent(), let self else { return }
            self.completed = r
            self.searching = false
        }
    }

    /// Wait for the request in flight (tests).
    func wait() async { await job.wait() }
}
