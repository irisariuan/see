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
    /// Objective-C classes and protocols as a lazy outline tree.
    private(set) var objcTree: OutlineTree?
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
            let split = r.tab == .functions ? FunctionTagQuery.split(r.query) : (tags: [], text: r.query)
            let q = split.text, tagFilter = split.tags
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
                var scoped = base
                if !tagFilter.isEmpty {
                    let tagged = Set(FunctionTags.existing(for: program)?.functions(withAll: tagFilter) ?? [])
                    scoped = base.subset(base.keys.filter { tagged.contains($0) })
                }
                let filtered = await scoped.filter(q, limit: limit, publish: { [weak self] partial in
                    guard isCurrent() else { return }
                    self?.list = partial
                })
                guard let filtered, isCurrent(), let self else { return }
                self.list = filtered
            } else if r.tab == .objc {
                let metadata = program.image.objc
                let tree = await Background.run("objcTree") { Self.objcTree(metadata, query: q) }
                guard isCurrent(), let self else { return }
                self.objcTree = tree
            }
            guard isCurrent(), let self else { return }
            self.completed = r
            self.searching = false
        }
    }

    /// Classes (methods, properties, ivars) and protocols (methods), filtered by name or selector.
    nonisolated static func objcTree(_ metadata: ObjCMetadata, query q: String) -> OutlineTree {
        func hit(_ s: String) -> Bool { s.range(of: q, options: .caseInsensitive) != nil }
        let classes = metadata.classes.filter { q.isEmpty || hit($0.readableName) || hit($0.name) || $0.methods.contains { hit($0.selector) } }
        let protocols = metadata.protocols.filter { q.isEmpty || hit($0.swiftName ?? $0.name) || $0.methods.contains { hit($0.selector) } }
        var roots: [OutlineNode] = classes.map { c in
            let id = "c:" + c.address.hex
            var kids: [OutlineNode] = c.methods.enumerated().map { i, m in
                OutlineNode(id: id + ".m\(i)", title: "\(m.isClassMethod ? "+" : "-")[\(c.readableName) \(m.selector)]",
                            symbol: "m.square", address: m.implementation)
            }
            kids += (c.properties + c.classProperties).enumerated().map { i, p in
                OutlineNode(id: id + ".p\(i)", title: p.name, detail: p.type ?? "", symbol: "square.stack")
            }
            kids += c.ivarList.enumerated().map { i, v in
                OutlineNode(id: id + ".i\(i)", title: v.name, detail: v.type ?? "", symbol: "list.bullet.indent")
            }
            return OutlineNode(id: id, title: c.readableName, detail: c.superclass.map { ": " + $0 } ?? "",
                               symbol: c.isCategory ? "puzzlepiece.extension" : "cube", address: c.address, children: kids)
        }
        roots += protocols.map { p in
            let id = "p:" + p.address.hex
            return OutlineNode(id: id, title: p.swiftName ?? p.name, symbol: "p.square",
                               children: p.methods.enumerated().map { i, m in
                                   OutlineNode(id: id + ".m\(i)", title: "\(m.isClassMethod ? "+" : "-") \(m.selector)", symbol: "m.square")
                               })
        }
        return OutlineTree(roots: roots, expandDepth: 0)
    }

    /// Wait for the request in flight (tests).
    func wait() async { await job.wait() }
}
