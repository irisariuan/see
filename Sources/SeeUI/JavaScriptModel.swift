import SwiftUI
import AppKit
import SeeJS
import SeeTools

/// Text shown in the JavaScript code view: a file or one bundle module, beautified or raw, with
/// maps between displayed UTF-16 offsets (AppKit) and original UTF-8 offsets (analysis).
nonisolated struct JSDisplay: Sendable {
    let file: JSFile
    /// Original byte offset where the shown slice starts.
    let base: Int
    let end: Int
    let text: String
    let beautified: JSBeautified?
    /// UTF-16 offset of every UTF-8 offset, when the text is not plain ASCII.
    let utf16Of: [Int32]?
    let title: String

    static func make(file: JSFile, start: Int, end: Int, beautify: Bool, title: String) -> JSDisplay {
        let slice = Array(file.bytes[start..<end])
        let b = beautify ? JSBeautifier.beautify(slice) : nil
        let text = b?.text ?? String(decoding: slice, as: UTF8.self)
        let utf8 = Array(text.utf8)
        var map: [Int32]?
        if utf8.contains(where: { $0 >= 0x80 }) {
            var m = [Int32](repeating: 0, count: utf8.count + 1)
            var u16: Int32 = 0
            var i = 0
            while i < utf8.count {
                let c = utf8[i]
                let len = c < 0x80 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4
                for k in 0..<len where i + k <= utf8.count { m[i + k] = u16 }
                u16 += len == 4 ? 2 : 1
                i += len
            }
            m[utf8.count] = u16
            map = m
        }
        return JSDisplay(file: file, base: start, end: end, text: text, beautified: b, utf16Of: map, title: title)
    }

    func utf16(_ utf8Offset: Int) -> Int {
        guard let m = utf16Of else { return utf8Offset }
        return Int(m[max(0, min(utf8Offset, m.count - 1))])
    }

    func utf8(_ utf16Offset: Int) -> Int {
        guard let m = utf16Of else { return utf16Offset }
        var lo = 0, hi = m.count - 1
        while lo < hi {
            let mid = (lo + hi + 1) / 2
            if Int(m[mid]) <= utf16Offset { lo = mid } else { hi = mid - 1 }
        }
        return lo
    }

    /// Original file offset for a displayed UTF-16 offset.
    func originalOffset(displayed u16: Int) -> Int {
        let d = utf8(u16)
        return base + (beautified.map { $0.originalOffset(forNew: d) } ?? d)
    }

    /// Displayed UTF-16 offset for an original offset, if it is inside this display.
    func displayedOffset(original o: Int) -> Int? {
        guard o >= base, o <= end else { return nil }
        let rel = o - base
        return utf16(beautified.map { $0.newOffset(forOriginal: rel) } ?? rel)
    }
}

@Observable
final class JSWindowModel {
    enum NavigatorMode: String, CaseIterable { case modules = "Modules", symbols = "Symbols", ipc = "IPC" }
    enum Selection: Hashable { case file(String), module(String) }

    let project: JSProject
    let jsID: String
    let title: String
    var selection: Selection?
    var beautify = true { didSet { reload() } }
    var mode: NavigatorMode = .modules
    var filter = ""
    var display: JSDisplay?
    var loading = false
    var xrefs: JSXRefResult?
    /// Displayed UTF-16 range to select and reveal after the next display update.
    var reveal: NSRange?
    var status = ""
    var symbols: [JSSymbol] = []
    @ObservationIgnored private var generation = 0

    /// Files larger than this open at their first bundle module rather than whole.
    static let wholeFileLimit = 3 << 20

    init(project: JSProject, title: String) {
        self.project = project
        self.title = title
        jsID = JSProjects.add(project, path: "app:" + title + "#" + UUID().uuidString)
        var formats: [String: Int] = [:]
        for f in project.files { formats[f.format.rawValue, default: 0] += 1 }
        status = "\(project.files.count) files, \(project.modules.count) modules — " + formats.sorted { $0.key < $1.key }.map { "\($0.key) \($0.value)" }.joined(separator: ", ")
        if let main = project.mainEntry { select(.file(main)) } else if let f = project.files.first { select(.file(f.path)) }
    }

    var ipc: JSIPCMap { project.ipc }

    func select(_ s: Selection, revealOriginal: Int? = nil, length: Int = 0) {
        selection = s
        reload(revealOriginal: revealOriginal, length: length)
    }

    func reload(revealOriginal: Int? = nil, length: Int = 0) {
        guard let sel = selection else { return }
        let file: JSFile
        var start = 0, end = 0
        var title = ""
        switch sel {
        case .file(let p):
            guard let f = project.fileByPath[p] else { return }
            file = f
            end = f.size
            title = p
            if f.size > Self.wholeFileLimit {
                // Too large to show whole: the module around the target, or the first recovered module.
                let target = revealOriginal.flatMap { o in f.modules.dropFirst().filter { $0.contains(o) }.min { $0.end - $0.start < $1.end - $1.start } }
                if let m = target ?? (revealOriginal == nil ? f.modules.dropFirst().first : nil) {
                    selection = .module(m.id)
                    return reload(revealOriginal: revealOriginal, length: length)
                }
                let around = max(0, (revealOriginal ?? 0) - Self.wholeFileLimit / 2)
                start = around
                end = min(f.size, around + Self.wholeFileLimit)
                title = "\(p) (bytes \(start)–\(end) of \(f.size))"
            }
        case .module(let id):
            guard let m = project.moduleByID[id], let f = project.fileByPath[m.file] else { return }
            file = f
            start = m.start
            end = m.end
            if m.key == nil, f.size > Self.wholeFileLimit { end = min(f.size, Self.wholeFileLimit) }
            title = m.key == nil ? m.id : "\(m.name)  —  \(m.id)"
        }
        generation += 1
        let gen = generation
        loading = true
        let beautify = self.beautify
        let symbolsFile = file
        Task.detached(priority: .userInitiated) {
            let d = JSDisplay.make(file: file, start: start, end: end, beautify: beautify, title: title)
            let syms = JSSymbols.definitions(symbolsFile).filter { $0.offset >= start && $0.offset < end }
            await MainActor.run {
                guard gen == self.generation else { return }
                self.display = d
                self.symbols = syms
                self.loading = false
                if let o = revealOriginal, let a = d.displayedOffset(original: o) {
                    let b = d.displayedOffset(original: o + length) ?? a
                    self.reveal = NSRange(location: a, length: max(0, b - a))
                }
            }
        }
    }

    /// Jump to a location (from xrefs, symbols, IPC endpoints).
    func show(file path: String, offset: Int, end: Int? = nil) {
        guard let f = project.fileByPath[path] else { return }
        let length = (end ?? offset) - offset
        // Stay in the current module if it holds the target.
        if case .module(let id)? = selection, let m = project.moduleByID[id], m.file == path, m.contains(offset), m.key != nil {
            if let d = display, let a = d.displayedOffset(original: offset) {
                reveal = NSRange(location: a, length: max(0, (d.displayedOffset(original: offset + length) ?? a) - a))
                return
            }
        }
        if let m = f.modules.dropFirst().filter({ $0.contains(offset) }).min(by: { $0.end - $0.start < $1.end - $1.start }) {
            select(.module(m.id), revealOriginal: offset, length: length)
        } else {
            select(.file(path), revealOriginal: offset, length: length)
        }
    }

    /// A click in the code view: xrefs for the name under the caret; with ⌘, jump to its definition.
    func clicked(displayedOffset u16: Int, jump: Bool) {
        guard let d = display else { return }
        let o = d.originalOffset(displayed: u16)
        let project = self.project
        let file = d.file
        Task.detached(priority: .userInitiated) {
            let r = await JSStack.run { JSXRefs.at(o, in: file, project: project) }
            await MainActor.run {
                self.xrefs = r
                if jump, let def = r?.definitions.first { self.show(file: def.file, offset: def.offset, end: def.end) }
            }
        }
    }
}
