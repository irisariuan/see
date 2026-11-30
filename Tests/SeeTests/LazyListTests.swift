import Testing
import Foundation
import AppKit
import SeeCore
import SeeTools
import SeeAnalysis
@testable import SeeUI

/// The navigator's lazy lists must stay fast with millions of rows: nothing per row is built
/// until it is on screen, filtering is parallel and cancellable, and lookups are O(log n).
@MainActor @Suite(.serialized) struct LazyListTests {
    /// A synthetic source: key k is at address 0x100000000 + 16k, named "sym_<k>".
    static func source(count: Int) -> LazyListSource {
        LazyListSource(
            keys: (0..<UInt64(count)).map { $0 }, noun: ("function", "functions"), ascendingAddresses: true,
            address: { 0x1_0000_0000 + $0 * 16 },
            rows: { $0.map { LazyRow(symbol: "f.cursive", tint: .accent, title: "sym_\($0)", trailing: (0x1_0000_0000 + $0 * 16).hex) } },
            text: { $0.map { "sym_\($0)" } })
    }

    @Test func filtersFiveMillionRowsInParallel() async throws {
        let n = 5_000_000
        let s = Self.source(count: n)
        let clock = ContinuousClock()
        var published = 0
        let start = clock.now
        let result = try #require(await s.filter("sym_4242", publish: { _ in published += 1 }))
        let elapsed = clock.now - start
        // Keys whose decimal form starts with 4242.
        #expect(result.count == (0..<n).lazy.filter { String($0).hasPrefix("4242") }.count)
        #expect(result.total == n)
        #expect(zip(result.keys, result.keys.dropFirst()).allSatisfy { $0 < $1 }, "matches stay in order")
        print("filtered \(n) rows in \(elapsed), \(published) partial publishes")
        // ~3 s alone; the bound allows for the full suite sharing every core.
        #expect(elapsed < .seconds(45))
    }

    @Test func filterIsCancellable() async {
        let s = Self.source(count: 5_000_000)
        let task = Task { await s.filter("never-matches") }
        try? await Task.sleep(for: .milliseconds(20))
        task.cancel()
        #expect(await task.value == nil)
    }

    @Test func addressLookupIsLogarithmic() {
        let s = Self.source(count: 5_000_000)
        #expect(s.row(of: 0x1_0000_0000 + 4_999_999 * 16) == 4_999_999)
        #expect(s.row(of: 0x1_0000_0000 + 8) == nil)
        #expect(s.row(of: 0x1_0000_0000) == 0)
        let sub = s.subset([3, 7, 11])
        #expect(sub.row(of: 0x1_0000_0000 + 7 * 16) == 1)
        #expect(sub.total == 5_000_000)
    }

    @Test func tableLoadsOnlyVisiblePages() async throws {
        let s = Self.source(count: 5_000_000)
        let view = LazyListView(source: s, contentRevision: 0, selection: nil, onSelect: { _ in }, menu: { _ in nil })
        let c = view.makeCoordinator()
        let table = NSTableView()
        table.addTableColumn(NSTableColumn(identifier: .init("row")))
        c.table = table
        c.source = s
        #expect(c.numberOfRows(in: table) == 5_000_000)
        // A row deep in the list: a placeholder first, then its page loads in the background.
        let row = 4_321_000
        let cell = try #require(c.tableView(table, viewFor: nil, row: row) as? LazyListView.RowCell)
        #expect(cell.textField?.stringValue == (0x1_0000_0000 + UInt64(row) * 16).hex)
        let page = row / LazyListView.Coordinator.pageSize
        for _ in 0..<200 where c.pages[page] == nil { try await Task.sleep(for: .milliseconds(10)) }
        #expect(c.pages.count == 1, "only the page on screen is built")
        #expect(c.pages[page]?[row % LazyListView.Coordinator.pageSize].title == "sym_\(row)")
    }

    @Test func navigatorSourcesOnARealBinary() async throws {
        let ws = Workspace(projectsDirectory: nil)
        let s = try ws.open(path: "/System/Applications/Calculator.app/Contents/MacOS/Calculator")
        _ = await ws.waitForAnalysis(s, timeout: 120)
        let p = s.program
        let functions = NavigatorSources.functions(p, names: .empty)
        #expect(functions.count == p.functionCount)
        let symbols = NavigatorSources.symbols(p, names: .empty)
        #expect(symbols.count == p.allSymbols().count, "symbolAddresses matches allSymbols without building names")
        #expect(zip(symbols.keys, symbols.keys.dropFirst()).allSatisfy { $0 < $1 })
        let page = functions.rows(Array(functions.keys.prefix(10)))
        #expect(page.count == 10 && page.allSatisfy { !$0.title.isEmpty })
        let strings = NavigatorSources.strings(p)
        #expect(strings.count == p.stringCount)
        if let first = strings.keys.first { #expect(strings.row(of: strings.address(first)) != nil) }
    }

    @Test func filtersALargeRealBinary() async throws {
        let path = "/System/Applications/Music.app/Contents/MacOS/Music"
        guard FileManager.default.fileExists(atPath: path) else { return }
        let ws = Workspace(projectsDirectory: nil)
        let s = try ws.open(path: path)
        _ = await ws.waitForAnalysis(s, timeout: 300)
        let clock = ContinuousClock()
        var t = clock.now
        let symbols = await Background.run { NavigatorSources.symbols(s.program, names: .empty) }
        let build = clock.now - t
        t = clock.now
        let matches = try #require(await symbols.filter("init"))
        let filter = clock.now - t
        print("Music: \(symbols.count) symbols, source built in \(build), filtered to \(matches.count) in \(filter)")
        #expect(matches.count > 0)
        #expect(filter < .seconds(5))
    }
}
