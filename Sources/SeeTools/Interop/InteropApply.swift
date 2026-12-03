public import SeeCore
public import SeeAnalysis
import SeeTypes
import Foundation
import CryptoKit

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
    /// Stack variables and decompiler locals; operand equates; operand display formats;
    /// highlight colours; function tags (Ghidra program trees).
    public var frames = true, equates = true, formats = true, colors = true, tags = true

    /// Category names accepted by `include` (tools and CLI).
    public static let categories = ["names", "comments", "bookmarks", "types", "prototypes", "data", "functions",
                                    "frames", "equates", "formats", "colors", "tags"]

    /// Only the named categories (see `categories`).
    public mutating func restrict(to set: Set<String>) {
        names = set.contains("names"); comments = set.contains("comments"); bookmarks = set.contains("bookmarks")
        types = set.contains("types"); prototypes = set.contains("prototypes"); data = set.contains("data")
        functions = set.contains("functions"); frames = set.contains("frames"); equates = set.contains("equates")
        formats = set.contains("formats"); colors = set.contains("colors"); tags = set.contains("tags")
    }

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
    public var stackVariables = 0
    public var locals = 0
    public var equates = 0
    public var formats = 0
    public var colors = 0
    public var tags = 0
    public var skipped = 0
    public var warnings: [String] = []

    public var total: Int {
        functionsCreated + names + comments + bookmarks + types + prototypes + data + stackVariables + locals + equates + formats + colors + tags
    }

    public var summary: String {
        var parts: [String] = []
        func add(_ n: Int, _ what: String) { if n > 0 { parts.append("\(n) \(what)") } }
        add(names, "names"); add(comments, "comments"); add(bookmarks, "bookmarks"); add(types, "types")
        add(prototypes, "prototypes"); add(data, "data items"); add(functionsCreated, "functions created")
        add(stackVariables, "stack variables"); add(locals, "locals"); add(equates, "equates"); add(formats, "operand formats")
        add(colors, "colours"); add(tags, "function tags")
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
        checkInputHashes(source, program: program, warnings: &r.warnings)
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
        if options.frames { applyFrames(analysis, to: program, archive: archive, options: options, result: &r) }
        applyListing(analysis, to: program, options: options, mapped: mapped, result: &r)
        if options.tags {
            let store = FunctionTags.forProgram(program)
            for t in analysis.functionTags where mapped(t.address) {
                guard program.function(at: t.address) != nil else { continue }
                let merged = FunctionTags.normalize(store.tags(of: t.address) + t.tags)
                guard merged != store.tags(of: t.address) else { continue }
                store.set(merged, on: t.address)
                r.tags += 1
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

    /// Stack variables (by entry-SP offset) and decompiler locals.
    static func applyFrames(_ a: InteropAnalysis, to program: Program, archive: TypeArchive, options: InteropApplyOptions, result r: inout InteropApplyResult) {
        let frames = StackFrames.forProgram(program)
        for v in a.stackVariables {
            guard program.function(at: v.function) != nil else { r.skipped += 1; continue }
            let existing = frames.overrides(function: v.function)[v.offset]
            if !options.overwrite, existing?.name != nil || existing?.type != nil { r.skipped += 1; continue }
            var type: TypeRef?
            if let t = v.type {
                do throws(SeeError) { type = try archive.parseType(t) } catch {
                    r.warnings.append("\(InteropText.hex(v.function)) stack \(v.offset): type '\(t)': \(error.message)")
                }
            }
            let name = v.name.map(cIdentifier)
            if existing?.name == name, type == nil || existing?.type == type, v.comment == nil || existing?.comment == v.comment { continue }
            do throws(SeeError) {
                try frames.setMember(function: v.function, offset: v.offset, name: name, type: type,
                                     size: type == nil ? v.size.flatMap { $0 > 0 ? $0 : nil } : nil, comment: v.comment)
                r.stackVariables += 1
            } catch {
                r.warnings.append("\(InteropText.hex(v.function)) stack \(v.offset): \(error.message)")
            }
        }
        let localNames = program.allLocalNames()
        for v in a.locals {
            guard program.function(at: v.function) != nil else { r.skipped += 1; continue }
            var changed = false
            if let n = v.name, localNames[v.function]?[v.original] != n {
                if options.overwrite || localNames[v.function]?[v.original] == nil {
                    program.apply(.renameLocal(function: v.function, original: v.original, name: n))
                    changed = true
                } else { r.skipped += 1 }
            }
            if let t = v.type {
                do throws(SeeError) {
                    let type = try archive.parseType(t)
                    if archive.localTypes(function: v.function)[v.original] != type,
                       options.overwrite || archive.localTypes(function: v.function)[v.original] == nil {
                        try archive.setLocalType(type, function: v.function, variable: v.original)
                        changed = true
                    }
                } catch {
                    r.warnings.append("\(InteropText.hex(v.function)) local \(v.original): type '\(t)': \(error.message)")
                }
            }
            if changed { r.locals += 1 }
        }
    }

    /// A C identifier for a stack variable name (other tools allow `$`, `@`, `?` and `.`).
    static func cIdentifier(_ s: String) -> String {
        var out = String(s.unicodeScalars.map { $0.isASCII && (CharacterSet.alphanumerics.contains($0) || $0 == "_") ? Character($0) : "_" })
        if out.isEmpty || out.first!.isNumber { out = "_" + out }
        return out
    }

    /// Equates, operand formats and colours.
    static func applyListing(_ a: InteropAnalysis, to program: Program, options: InteropApplyOptions, mapped: (Address) -> Bool,
                             result r: inout InteropApplyResult) {
        let store = ListingAnnotations.forProgram(program)
        let archive = TypeArchive.forProgram(program)
        if options.equates {
            for e in a.equates where mapped(e.address) {
                do throws(SeeError) {
                    let t = try ListingAnnotationEditor.target(program, at: e.address, operand: e.operand, value: e.value)
                    var name = e.name
                    if name == nil, let en = e.enumName, let d = archive.definition(named: en), case .enumeration(let layout) = d.body {
                        name = layout.values.first { OperandText.sameValue(UInt64(bitPattern: $0.value), t.value) }?.name
                    }
                    guard let name else {
                        r.warnings.append("\(InteropText.hex(e.address)): no member of enum '\(e.enumName ?? "?")' has value \(InteropText.hex(t.value))")
                        continue
                    }
                    if store.equate(t.ref)?.name == name { continue }
                    guard options.overwrite || store.equate(t.ref) == nil else { r.skipped += 1; continue }
                    try ListingAnnotationEditor.setEquate(program, at: e.address, operand: t.ref.operand, value: t.value, name: name)
                    r.equates += 1
                } catch {
                    r.warnings.append("\(InteropText.hex(e.address)) equate: \(error.message)")
                }
            }
        }
        if options.formats {
            for f in a.operandFormats where mapped(f.address) {
                guard let format = OperandFormat(rawValue: f.format) else { r.warnings.append("\(InteropText.hex(f.address)): unknown format '\(f.format)'"); continue }
                let ref = OperandRef(address: f.address, operand: f.operand)
                if store.format(ref) == format { continue }
                guard options.overwrite || store.format(ref) == nil else { r.skipped += 1; continue }
                do throws(SeeError) {
                    try ListingAnnotationEditor.setFormat(program, at: f.address, operand: f.operand, format: format)
                    r.formats += 1
                } catch {
                    r.warnings.append("\(InteropText.hex(f.address)) format: \(error.message)")
                }
            }
        }
        if options.colors {
            for c in a.colors where mapped(c.address) {
                let current = c.function ? store.functionColor(c.address) : store.color(at: c.address)
                if current == c.color { continue }
                guard options.overwrite || current == nil else { r.skipped += 1; continue }
                do throws(SeeError) {
                    try ListingAnnotationEditor.setColor(program, at: c.address, scope: c.function ? .function : .address, color: c.color)
                    r.colors += 1
                } catch {
                    r.warnings.append("\(InteropText.hex(c.address)) colour: \(error.message)")
                }
            }
        }
    }

    /// Warn when the source recorded hashes of a different input file.
    static func checkInputHashes(_ a: InteropAnalysis, program: Program, warnings: inout [String]) {
        guard a.inputMD5 != nil || a.inputSHA256 != nil else { return }
        let img = program.image
        let all = img.file.bytes
        let lo = max(0, min(img.sliceOffset, all.count))
        let hi = img.sliceSize > 0 ? min(all.count, lo + img.sliceSize) : all.count
        func hex<D: Digest>(_ d: D) -> String { d.map { String(format: "%02x", $0) }.joined() }
        let whole = UnsafeRawBufferPointer(rebasing: all[...]), slice = UnsafeRawBufferPointer(rebasing: all[lo..<hi])
        if let md5 = a.inputMD5?.lowercased(), md5.count == 32,
           md5 != hex(Insecure.MD5.hash(data: whole)), md5 != hex(Insecure.MD5.hash(data: slice)) {
            warnings.append("the \(a.format.title) was made from a different file (MD5 \(md5)); addresses may not match")
        } else if let sha = a.inputSHA256?.lowercased(), sha.count == 64,
                  sha != hex(SHA256.hash(data: whole)), sha != hex(SHA256.hash(data: slice)) {
            warnings.append("the \(a.format.title) was made from a different file (SHA-256 \(sha)); addresses may not match")
        }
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
