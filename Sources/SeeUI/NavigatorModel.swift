import Foundation
import Observation
import SeeCore
import SeeLoaders
import SeeAnalysis

/// Lists for the sidebar navigator, built for binaries with millions of functions and symbols.
///
/// Functions, symbols, strings and imports are `LazyListSource`s: compact key arrays whose
/// rows are produced a page at a time for what is on screen. Building a source and filtering
/// run off the main actor, one job at a time (latest wins), debounced while the user types,
/// with partial matches published as a long filter proceeds. Objective-C metadata is small and
/// stays as plain arrays.
@Observable
final class NavigatorModel {
    /// What the published list was computed for.
    nonisolated struct Request: Equatable, Sendable {
        var tab: NavigatorTab
        var query: String
        /// Bumps when the underlying list changes (functions, annotations).
        var revision: Int
    }

    /// The list for the current lazy tab (functions, symbols, strings, imports).
    private(set) var list: LazyListSource?
    private(set) var objcClasses: [ObjCClass] = []
    private(set) var objcProtocols: [ObjCProtocol] = []
    /// The request the published list answers (nil before the first one completes).
    private(set) var completed: Request?
    /// A request is being computed; the list may be partial.
    private(set) var searching = false

    @ObservationIgnored private weak var document: DocumentModel?
    @ObservationIgnored private let job = LatestTask()
    @ObservationIgnored private var requested: Request?
    /// Unfiltered sources, one per tab, reused while their revision holds.
    @ObservationIgnored private var bases: [NavigatorTab: (revision: Int, names: DisplayNames, source: LazyListSource)] = [:]

    /// Debounce for typing in the search field.
    static let typingDebounce: Duration = .milliseconds(120)
    /// Strings: cap the matches kept for display.
    static let stringLimit = 2_000_000

    init(document: DocumentModel) { self.document = document }

    static func isLazy(_ tab: NavigatorTab) -> Bool { [.functions, .symbols, .strings, .imports].contains(tab) }

    /// Ask for `request`'s list. Repeating the in-flight or completed request does nothing.
    func request(_ r: Request) {
        guard r != requested else { return }
        let previous = requested
        requested = r
        guard let document else { return }
        if !searching { searching = true }
        let typing = previous.map { $0.tab == r.tab && $0.query != r.query } ?? false
        let program = document.program
        let names = document.m6.displayNames
        let cached = bases[r.tab].flatMap { $0.revision == r.revision && $0.names == names ? $0.source : nil }
        // A new tab shows nothing stale while its list builds.
        if previous?.tab != r.tab, Self.isLazy(r.tab) { list = cached }
        job.start(debounce: typing ? Self.typingDebounce : nil, priority: .userInitiated) { [weak self] isCurrent in
            let q = r.query
            if Self.isLazy(r.tab) {
                let base: LazyListSource
                if let cached { base = cached }
                else {
                    base = await Background.run("navigatorSource") { () -> LazyListSource in
                        switch r.tab {
                        case .functions: NavigatorSources.functions(program, names: names)
                        case .symbols: NavigatorSources.symbols(program, names: names)
                        case .strings: NavigatorSources.strings(program)
                        default: NavigatorSources.imports(program.image)
                        }
                    }
                    guard isCurrent(), let self else { return }
                    self.bases[r.tab] = (r.revision, names, base)
                }
                let limit = r.tab == .strings ? Self.stringLimit : .max
                let filtered = await base.filter(q, limit: limit, publish: { [weak self] partial in
                    guard isCurrent() else { return }
                    self?.list = partial
                })
                guard let filtered, isCurrent(), let self else { return }
                self.list = filtered
            } else if r.tab == .objc {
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
            }
            guard isCurrent(), let self else { return }
            self.completed = r
            self.searching = false
        }
    }

    /// Wait for the request in flight (tests).
    func wait() async { await job.wait() }
}
