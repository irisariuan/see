import SeeCore
import SeeLoaders
import SeeAnalysis
import Foundation

enum DataTools {
    struct StringDTO: Encodable {
        var address: String; var value: String; var length: Int; var encoding: String; var section: String; var references: Int
    }

    /// Parse "48 8b ?? 05" / "488b??05" into bytes + mask.
    static func parsePattern(_ text: String) throws(SeeError) -> [(UInt8, Bool)] {
        let cleaned = text.replacingOccurrences(of: " ", with: "")
        guard cleaned.count % 2 == 0, !cleaned.isEmpty else { throw .invalidArgument(field: "pattern", message: "hex pairs expected, ?? for wildcards") }
        var out: [(UInt8, Bool)] = []
        var i = cleaned.startIndex
        while i < cleaned.endIndex {
            let j = cleaned.index(i, offsetBy: 2)
            let pair = String(cleaned[i..<j])
            if pair == "??" { out.append((0, false)) }
            else if let b = UInt8(pair, radix: 16) { out.append((b, true)) }
            else { throw .invalidArgument(field: "pattern", message: "invalid byte '\(pair)'") }
            i = j
        }
        return out
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "read_bytes", title: "Read bytes",
            description: "Read raw bytes at an address (max 4096) as hex.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address,
                                        "length": Schema.integer("Byte count.", min: 1, max: 4096, default: 64)], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            let n = try args.int("length", default: 64, min: 1, max: 4096)
            guard let b = s.image.bytes(at: a, count: n) else { throw .notFound("\(a.hex)+\(n) is not file-backed memory") }
            let hex = b.map { String(format: "%02x", $0) }.joined()
            return ToolOutput(["address": .string(a.hex), "length": .int(Int64(n)), "hex": .string(hex),
                               "section": s.image.section(containing: a).map { .string($0.fullName) } ?? .null], summary: "\(n) bytes at \(a.hex)")
        },
        ToolSpec(
            name: "read_string", title: "Read string",
            description: "Read a NUL-terminated string (or a known CFString / UTF-16 literal) at an address.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address,
                                        "max_length": Schema.integer("Maximum bytes.", min: 1, max: 65536, default: 4096)], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            if let lit = s.program.string(at: a) {
                return ToolOutput(["address": .string(a.hex), "value": .string(lit.value), "encoding": .string(lit.encoding.rawValue)], summary: "\(lit.length) bytes")
            }
            guard let str = s.image.cString(at: a, limit: try args.int("max_length", default: 4096, min: 1, max: 65536)) else {
                throw .notFound("no readable string at \(a.hex)")
            }
            return ToolOutput(["address": .string(a.hex), "value": .string(str), "encoding": "utf8"], summary: "\(str.utf8.count) bytes")
        },
        ToolSpec(
            name: "list_strings", title: "List strings",
            description: "String literals (C strings, CFStrings, UTF-16, ObjC names) with reference counts. Filter with a substring or a regular expression.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "query": Schema.string("Case-insensitive substring filter."),
                                        "regex": Schema.string("Regular expression filter (overrides query)."),
                                        "referenced_only": Schema.boolean("Only strings referenced from code.", default: false),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let (off, lim) = try args.page()
            var strs = p.strings()
            if let r = args.optionalString("regex") {
                guard let re = try? NSRegularExpression(pattern: r) else { throw .invalidArgument(field: "regex", message: "invalid regular expression") }
                strs = strs.filter { re.firstMatch(in: $0.value, range: NSRange($0.value.startIndex..., in: $0.value)) != nil }
            } else if let q = args.optionalString("query")?.lowercased() {
                strs = strs.filter { $0.value.lowercased().contains(q) }
            }
            var items = strs.map { StringDTO(address: $0.address.hex, value: String($0.value.prefix(512)), length: $0.length,
                                             encoding: $0.encoding.rawValue, section: $0.section, references: p.xrefs(to: $0.address).count) }
            if args.bool("referenced_only", default: false) { items = items.filter { $0.references > 0 } }
            let (v, next) = paginate(items, offset: off, limit: lim, key: "strings")
            return ToolOutput(v, summary: "\(items.count) strings", nextCursor: next)
        },
        ToolSpec(
            name: "find_bytes", title: "Find bytes",
            description: "Search file-backed memory for a byte pattern; ?? matches any byte (e.g. \"ff 43 ?? d1\").",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "pattern": Schema.string("Hex bytes with optional ?? wildcards."),
                                        "limit": Schema.integer("Maximum matches.", min: 1, max: 1000, default: 100)], required: ["binary_id", "pattern"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let pat = try parsePattern(try args.string("pattern"))
            let limit = try args.int("limit", default: 100, min: 1, max: 1000)
            var hits: [JSONValue] = []
            outer: for seg in s.image.segments where seg.fileSize > 0 && seg.name != "__LINKEDIT" {
                guard let b = s.image.bytes(at: seg.vmaddr, count: Int(seg.fileSize)) else { continue }
                let n = b.count - pat.count
                guard n >= 0 else { continue }
                let first = pat.first { $0.1 }
                var i = 0
                while i <= n {
                    if let f = first, let idx = pat.firstIndex(where: { $0.1 }) {
                        // memchr-style skip to next occurrence of the first fixed byte
                        guard let p = memchr(b.baseAddress! + i + idx, Int32(f.0), n - i + 1) else { break }
                        i = b.baseAddress!.distance(to: UnsafeRawPointer(p)) - idx
                    }
                    var ok = true
                    for (k, (byte, fixed)) in pat.enumerated() where fixed && b[i + k] != byte { ok = false; break }
                    if ok {
                        let a = seg.vmaddr + UInt64(i)
                        hits.append(["address": .string(a.hex), "label": .string(s.program.label(for: a))])
                        if hits.count >= limit { break outer }
                    }
                    i += 1
                }
            }
            return ToolOutput(["matches": .array(hits), "truncated": .bool(hits.count >= limit)], summary: "\(hits.count) matches")
        },
        ToolSpec(
            name: "find_instructions", title: "Find instructions",
            description: "Search analysed code for instructions whose text (mnemonic + operands) matches a regular expression, optionally within one function.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "regex": Schema.string("Regular expression, e.g. \"^svc\" or \"x16\"."),
                                        "function": Schema.address, "limit": Schema.integer("Maximum matches.", min: 1, max: 1000, default: 100)],
                                       required: ["binary_id", "regex"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            guard let re = try? NSRegularExpression(pattern: try args.string("regex"), options: [.caseInsensitive]) else {
                throw .invalidArgument(field: "regex", message: "invalid regular expression")
            }
            let limit = try args.int("limit", default: 100, min: 1, max: 1000)
            var fns = p.functions().filter { $0.kind == .normal }
            if let fa = try args.optionalAddress("function", in: s) {
                guard let f = p.function(at: fa) ?? p.function(containing: fa) else { throw .notFound("no function at \(fa.hex)") }
                fns = [f]
            }
            var hits: [JSONValue] = []
            for f in fns {
                for i in p.disassemble(function: f) {
                    let t = i.text
                    if re.firstMatch(in: t, range: NSRange(t.startIndex..., in: t)) != nil {
                        hits.append(["address": .string(i.address.hex), "text": .string(t), "function": .string(p.name(at: f.address) ?? f.address.hex)])
                        if hits.count >= limit { break }
                    }
                }
                if hits.count >= limit { break }
            }
            return ToolOutput(["matches": .array(hits), "truncated": .bool(hits.count >= limit)], summary: "\(hits.count) matches")
        },
    ]
}
