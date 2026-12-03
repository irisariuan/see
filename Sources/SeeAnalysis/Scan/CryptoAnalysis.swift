public import SeeCore
import SeeLoaders
import Foundation

/// Applies crypto-constant hits to a program (labels + `crypto` bookmarks) and registers the
/// `crypto-constants` analyzer. See docs/analysis.md "Crypto constants".
public enum CryptoAnalysis {
    public static let analyzerID = "crypto-constants"
    public static let bookmarkTag = "crypto"

    /// Scan `program`'s image, resolving containing functions for code hits.
    public static func scan(_ program: Program, options: CryptoScanner.Options = .init()) -> [CryptoHit] {
        CryptoScanner.scan(image: program.image, options: options) { a in
            guard let f = program.function(containing: a) else { return nil }
            return (f.address, program.name(at: f.address) ?? "sub_" + String(f.address, radix: 16))
        }
    }

    /// Bookmark note for a hit.
    public static func note(_ h: CryptoHit) -> String {
        var t = "\(h.summary) [\(h.algorithm)]"
        if h.size > 0, h.kind == "table" { t += ", \(h.size) bytes" }
        if h.endianness != "byte" { t += ", \(h.endianness)-endian" }
        if h.confidence != "high" { t += ", \(h.confidence) confidence" }
        return t
    }

    /// Label data tables (automatic names, never over an existing name) and bookmark every hit
    /// that has no bookmark yet. Returns (labels added, bookmarks added).
    @discardableResult
    public static func apply(_ hits: [CryptoHit], to program: Program, labels: Bool = true, bookmarks: Bool = true,
                             recordUndo: Bool = false) -> (labels: Int, bookmarks: Int) {
        var names: [NamedAddress] = []
        var used = Set<String>()
        if labels {
            for h in hits where h.kind == "table" && program.symbol(at: h.address) == nil && program.function(at: h.address) == nil {
                var n = h.name
                if !used.insert(n).inserted { n = "\(h.name)_\(String(h.address, radix: 16))" }
                names.append(NamedAddress(address: h.address, name: n, displayName: n, source: .auto, isFunction: false))
            }
            if !names.isEmpty { program.addAutoNames(names) }
        }
        var edits: [Edit] = []
        if bookmarks {
            var marked = Set<Address>()
            for h in hits {
                // Code hits are bookmarked at the constant; one bookmark per address.
                guard marked.insert(h.address).inserted, program.bookmark(at: h.address) == nil else { continue }
                let others = hits.filter { $0.address == h.address && $0.name != h.name }.map(note)
                edits.append(.bookmark(h.address, BookmarkEntry(note: ([note(h)] + others).joined(separator: "; "), tags: [bookmarkTag])))
            }
            if !edits.isEmpty {
                if recordUndo { program.applyBatch(edits, anchor: edits[0].address) } else { for e in edits { program.apply(e, recordUndo: false) } }
            }
        }
        return (names.count, edits.count)
    }

    static let descriptor = AnalyzerDescriptor(
        id: analyzerID, name: "Crypto constants",
        summary: "Finds crypto, hash and compression constants and tables (AES S-boxes and T-tables, DES S-boxes, SHA-1/SHA-2/MD5 IVs and round constants, CRC32 tables, ChaCha/Salsa sigma, Blowfish P-array, RC5/RC6/TEA magic, Base64 alphabets, zlib tables), labels the tables and bookmarks every hit with the `crypto` tag.",
        stage: .late, priority: 900,
        options: [
            .bool("code-constants", "Constants in code", default: true,
                  "Also find IVs and magic numbers that code loads as immediates or from literal pools (x86 immediates, ARM literal pools)."),
            .bool("low-confidence", "Low-confidence constants", default: false,
                  "Report single magic numbers such as the TEA delta 0x9E3779B9, which also appear in non-crypto code (hash tables)."),
            .bool("bookmarks", "Bookmark hits", default: true, "Add a bookmark tagged `crypto` at every hit."),
        ],
        supportsScope: true
    ) { ctx in
        var opts = CryptoScanner.Options()
        opts.codeConstants = ctx.bool("code-constants")
        opts.lowConfidence = ctx.bool("low-confidence")
        var hits = scan(ctx.program, options: opts)
        if !ctx.scope.isProgram { hits = hits.filter { ctx.scope.contains($0.address) } }
        let r = apply(hits, to: ctx.program, bookmarks: ctx.bool("bookmarks"))
        if !hits.isEmpty {
            let algos = Set(hits.map(\.algorithm)).sorted().joined(separator: ", ")
            ctx.note("\(hits.count) hits (\(algos)); \(r.labels) labels, \(r.bookmarks) bookmarks")
        }
    }
}
