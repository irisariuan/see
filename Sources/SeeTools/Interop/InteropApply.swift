public import SeeCore
public import SeeAnalysis
import SeeTypes
import Foundation

/// How `InteropApplier` treats existing annotations and addresses.
public struct InteropApplyOptions: Sendable {
    /// Shift addresses by (this binary's image base − the source's image base) when the source
    /// records a base.
    public var rebase = true
    /// Explicit image base of the source (overrides the one in the file).
    public var sourceBase: Address?
    /// Replace existing user names and comments (otherwise they are kept).
    public var overwrite = true
    /// What to import.
    public var names = true, comments = true, bookmarks = true, types = true, prototypes = true, data = true, functions = true

    public init() {}
}

/// Counts of what an import changed.
public struct InteropApplyResult: Sendable {
    public var format: InteropFormat
    public var delta: Int64 = 0
    public var functionsCreated = 0
    public var names = 0
    public var comments = 0
    public var bookmarks = 0
    public var types = 0
    public var prototypes = 0
    public var data = 0
    public var skipped = 0
    public var warnings: [String] = []

    public var total: Int { functionsCreated + names + comments + bookmarks + types + prototypes + data }

    public var summary: String {
        var parts: [String] = []
        func add(_ n: Int, _ what: String) { if n > 0 { parts.append("\(n) \(what)") } }
        add(names, "names"); add(comments, "comments"); add(bookmarks, "bookmarks"); add(types, "types")
        add(prototypes, "prototypes"); add(data, "data items"); add(functionsCreated, "functions created")
        let body = parts.isEmpty ? "nothing imported" : parts.joined(separator: ", ")
        return "\(format.title): \(body)" + (skipped > 0 ? " (\(skipped) skipped)" : "")
    }
}

/// Applies an `InteropAnalysis` to a program through its edit stack: names, comments and
/// bookmarks are `Edit`s, types/prototypes go through the type archive, data definitions through
/// `DataItems`. The whole import is then grouped into one undo step, and the project store
/// persists it like any other edit.
public enum InteropApplier {
    public static func apply(_ source: InteropAnalysis, to program: Program, options: InteropApplyOptions = .init()) -> InteropApplyResult {
        var r = InteropApplyResult(format: source.format)
        r.warnings = source.warnings
        var analysis = source
        if options.rebase, let from = options.sourceBase ?? source.imageBase {
            let to = program.image.imageBase
            let delta = to &- from
            analysis = source.rebased(by: delta)
            r.delta = Int64(bitPattern: delta)
        }
        let depth = program.undoDepth
        let archive = TypeArchive.forProgram(program)
        var unmapped = 0
        func mapped(_ a: Address) -> Bool {
            if program.image.isMapped(a) { return true }
            unmapped += 1
            return false
        }
        let userNames = program.userNames()

        // Types first: prototypes and data definitions refer to them.
        if options.types, !analysis.types.isEmpty {
            r.types = defineTypes(analysis.types, archive: archive, warnings: &r.warnings)
        }

        var named = Set<Address>()
        func rename(_ a: Address, _ name: String) {
            guard options.names, !name.isEmpty, mapped(a) else { return }
            guard options.overwrite || userNames[a] == nil else { r.skipped += 1; return }
            let clean = name.count > 256 ? String(name.prefix(256)) : name
            guard !clean.contains(where: \.isNewline) else { r.skipped += 1; return }
            guard program.name(at: a) != clean else { named.insert(a); return }
            if let other = program.resolve(clean), other != a, AddressParser.parse(clean) == nil {
                r.warnings.append("\(InteropText.hex(a)): '\(clean)' already names \(InteropText.hex(other)); skipped")
                r.skipped += 1
                return
            }
            program.apply(.rename(a, clean))
            named.insert(a)
            r.names += 1
        }

        for f in analysis.functions {
            guard mapped(f.address) else { continue }
            if options.functions, program.function(at: f.address) == nil, program.image.section(containing: f.address)?.kind == .code {
                program.apply(.defineFunction(f.address))
                if program.function(at: f.address) != nil { r.functionsCreated += 1 }
            }
            if let n = f.name { rename(f.address, n) }
            if options.prototypes, let p = f.prototype, program.function(at: f.address) != nil {
                guard options.overwrite || archive.signature(at: f.address) == nil else { r.skipped += 1; continue }
                do throws(SeeError) {
                    var proto = try archive.parsePrototype(p)
                    proto.name = nil
                    if archive.signature(at: f.address) != proto {
                        try archive.setSignature(proto, at: f.address)
                        r.prototypes += 1
                    }
                } catch {
                    r.warnings.append("\(InteropText.hex(f.address)): prototype '\(p)': \(error.message)")
                }
            }
        }
        for s in analysis.symbols where !named.contains(s.address) { rename(s.address, s.name) }

        if options.comments {
            for c in analysis.comments where mapped(c.address) {
                let kind = CommentKind(rawValue: c.kind.rawValue) ?? .regular
                let existing = ListingAnnotationEditor.comment(program, at: c.address, kind: kind)
                if existing == c.text { continue }
                guard options.overwrite || existing == nil else { r.skipped += 1; continue }
                ListingAnnotationEditor.setComment(program, at: c.address, kind: kind, text: c.text)
                r.comments += 1
            }
        }
        if options.bookmarks {
            for b in analysis.bookmarks where mapped(b.address) {
                let entry = BookmarkEntry(note: b.note, tags: b.category.map { [$0] } ?? [])
                if program.bookmark(at: b.address) == entry { continue }
                guard options.overwrite || program.bookmark(at: b.address) == nil else { r.skipped += 1; continue }
                program.apply(.bookmark(b.address, entry))
                r.bookmarks += 1
            }
        }
        if options.data {
            let items = DataItems.forProgram(program)
            for d in analysis.data where mapped(d.address) {
                // Never turn analysed code into data.
                if program.function(containing: d.address) != nil { r.skipped += 1; continue }
                do throws(SeeError) {
                    let type = try items.parse(d.type, count: d.count.flatMap { $0 > 1 ? $0 : nil }, at: d.address)
                    if items.item(containing: d.address)?.address == d.address, items.item(containing: d.address)?.type == type {
                        // Already defined identically.
                    } else {
                        _ = try items.define(type, at: d.address)
                        r.data += 1
                    }
                    if let n = d.name, !named.contains(d.address) { rename(d.address, n) }
                } catch {
                    r.warnings.append("\(InteropText.hex(d.address)): data '\(d.type)': \(error.message)")
                }
            }
        }
        if unmapped > 0 {
            r.skipped += unmapped
            r.warnings.append("\(unmapped) item\(unmapped == 1 ? "" : "s") at addresses outside the binary were skipped" +
                              (r.delta == 0 && source.imageBase == nil ? " (pass the source image base to rebase)" : ""))
        }
        let anchor = analysis.functions.first?.address ?? analysis.symbols.first?.address ?? analysis.comments.first?.address ?? 0
        program.groupUndo(since: depth, anchor: anchor)
        return r
    }

    /// Define C declarations, retrying failures until no more succeed (handles any order).
    /// Returns how many declarations were accepted.
    static func defineTypes(_ decls: [String], archive: TypeArchive, warnings: inout [String]) -> Int {
        // Fast path: everything at once.
        if (try? archive.define(cSource: decls.joined(separator: "\n"), applyPrototypes: false)) != nil { return decls.count }
        var pending = decls
        var defined = 0
        var lastErrors: [String: String] = [:]
        while !pending.isEmpty {
            var next: [String] = []
            for d in pending {
                do throws(SeeError) {
                    try archive.define(cSource: d, applyPrototypes: false)
                    defined += 1
                } catch {
                    lastErrors[d] = error.message
                    next.append(d)
                }
            }
            if next.count == pending.count { break }
            pending = next
        }
        for d in pending {
            let first = d.split(separator: "\n").first.map(String.init) ?? d
            warnings.append("type '\(first.prefix(80))': \(lastErrors[d] ?? "not defined")")
        }
        return defined
    }
}
