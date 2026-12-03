import SeeCore
import SeeAnalysis
import Foundation

/// Scanners: YARA rules (docs/yara.md) and FindCrypt-style crypto constants (docs/analysis.md).
enum ScanTools {
    static let analysisTimeout: TimeInterval = 300

    /// Function containing an address, for hit reports (empty until analysis has run).
    static func functionResolver(_ s: Session) -> (Address) -> (Address, String)? {
        let p = s.program
        return { a in
            guard let f = p.function(containing: a) ?? p.function(at: a) else { return nil }
            return (f.address, p.name(at: f.address) ?? "sub_" + String(f.address, radix: 16))
        }
    }

    static func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

    /// Printable form of matched bytes (dots for the rest), for quick reading.
    static func text(_ b: [UInt8]) -> String { String(b.map { $0 >= 0x20 && $0 < 0x7f ? Character(UnicodeScalar($0)) : "." }) }

    /// Rule sources from `rules` (text), `rules_path` (files or directories of .yar/.yara) and `bundled`.
    static func ruleSources(_ args: ToolArguments) throws(SeeError) -> [(namespace: String, source: String)] {
        try ruleSourcesAndFiles(args).sources
    }

    /// Rule sources plus the file each namespace came from (for `include`).
    static func ruleSourcesAndFiles(_ args: ToolArguments) throws(SeeError) -> (sources: [(namespace: String, source: String)], files: [String: URL]) {
        var out: [(String, String)] = []
        var fileMap: [String: URL] = [:]
        if let text = args.optionalString("rules") { out.append(("inline", text)) }
        var paths: [String] = []
        if let p = args.optionalString("rules_path") { paths.append(p) }
        if let list = args.raw["rules_paths"]?.arrayValue { paths += list.compactMap(\.stringValue) }
        for path in paths {
            let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) else { throw .notFound("no rule file at \(url.path)") }
            let files: [URL]
            if isDir.boolValue {
                files = ((try? FileManager.default.contentsOfDirectory(at: url, includingPropertiesForKeys: nil)) ?? [])
                    .filter { ["yar", "yara"].contains($0.pathExtension.lowercased()) }.sorted { $0.path < $1.path }
            } else {
                files = [url]
            }
            for f in files {
                guard let s = try? String(contentsOf: f, encoding: .utf8) else { throw .invalidArgument(field: "rules_path", message: "cannot read \(f.path) as UTF-8") }
                out.append((f.deletingPathExtension().lastPathComponent, s))
                fileMap[f.deletingPathExtension().lastPathComponent] = f
            }
        }
        var bundled: [String] = []
        if let b = args.raw["bundled"]?.arrayValue { bundled = b.compactMap(\.stringValue) }
        else if let b = args.optionalString("bundled") { bundled = b.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespaces) } }
        if !bundled.isEmpty {
            do throws(YARAError) { out += try YARABundledRules.sources(bundled) } catch { throw .invalidArgument(field: "bundled", message: error.description) }
        }
        guard !out.isEmpty else {
            throw .invalidArgument(field: "rules", message: "pass rules (YARA source), rules_path, or bundled (\(YARABundledRules.sets.map(\.name).joined(separator: ", ")), all)")
        }
        return (out, fileMap)
    }

    static func cryptoJSON(_ h: CryptoHit) -> JSONValue {
        var o: [String: JSONValue] = [
            "address": .string(h.address.hex), "name": .string(h.name), "algorithm": .string(h.algorithm),
            "description": .string(h.summary), "size": .int(Int64(h.size)), "endianness": .string(h.endianness),
            "kind": .string(h.kind), "confidence": .string(h.confidence), "section": .string(h.section),
        ]
        if let f = h.fileOffset { o["file_offset"] = .string("0x" + String(f, radix: 16)) }
        if let f = h.functionAddress { o["function"] = .string(f.hex) }
        if let n = h.functionName { o["function_name"] = .string(n) }
        return .object(o)
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "yara_scan", title: "YARA scan",
            description: """
            Scan an open binary with YARA rules (See's native engine: text strings with nocase/wide/ascii/fullword/xor/base64, \
            hex strings with wildcards/jumps/alternatives, regexes; conditions with counts, offsets, at/in, of, for…of, for…in, \
            filesize, entrypoint, intN/uintN reads, and the pe, elf and math modules). Rules come from `rules` (source text), \
            `rules_path` (a .yar file or a directory of them) and/or `bundled` (\(YARABundledRules.sets.map(\.name).joined(separator: ", ")) or all). \
            mode "file" scans the file bytes (offsets are file offsets, like the yara CLI); "sections" scans the memory map \
            (offsets are virtual addresses; adjacent sections are joined and zero-fill reads as zeros). `include` resolves \
            next to the including file. Every hit reports address, file offset, section and containing function. \
            Pass list_bundled: true to list the bundled sets instead.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "rules": Schema.string("YARA rule source text."),
                "rules_path": Schema.string("Path of a .yar/.yara file, or a directory of them (each file is its own namespace)."),
                "bundled": Schema.array("Bundled rule sets to include.", items: Schema.enumeration("Set name.", YARABundledRules.sets.map(\.name) + ["all"])),
                "mode": Schema.enumeration("What to scan.", YARAImageScan.Mode.allCases.map(\.rawValue)),
                "sections": Schema.array("Sections mode: only these sections (name or segment,name).", items: Schema.string("section")),
                "start": Schema.string("File mode: first file offset to scan (hex or decimal)."),
                "end": Schema.string("File mode: file offset to stop at (exclusive)."),
                "include_private": Schema.boolean("Also report private rules.", default: false),
                "strict": Schema.boolean("Reject rules with strings their condition never uses, as YARA does.", default: false),
                "max_matches_per_string": Schema.integer("Matches reported per string (conditions such as #a see every match).", min: 1, max: 1_000_000, default: 10_000),
                "limit": Schema.integer("Maximum string hits listed.", min: 1, max: 100_000, default: 1000),
                "list_bundled": Schema.boolean("List the bundled rule sets and their rules, then stop.", default: false),
            ]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            if args.bool("list_bundled", default: false) {
                var sets: [JSONValue] = []
                for set in YARABundledRules.sets {
                    let rules = (try? YARARules.compile(set.source, namespace: set.name))?.rules ?? []
                    sets.append(["name": .string(set.name), "description": .string(set.summary),
                                 "rules": .array(rules.map { r in
                                     ["name": .string(r.name), "tags": .array(r.tags.map { .string($0) }),
                                      "description": .string(r.meta.first { $0.key == "description" }?.value ?? "")]
                                 })])
                }
                return ToolOutput(["bundled": .array(sets)], summary: "\(YARABundledRules.sets.count) bundled rule sets")
            }
            let s = try args.session()
            let (sources, files) = try ruleSourcesAndFiles(args)
            let rules: YARARules
            do throws(YARAError) { rules = try YARARules.compile(sources, strict: args.bool("strict", default: false), files: files) } catch { throw .invalidArgument(field: "rules", message: "YARA compile error: \(error.description)") }
            _ = await args.workspace.waitForAnalysis(s, timeout: analysisTimeout)
            var req = YARAImageScan.Request(mode: .file)
            if let m = args.optionalString("mode") {
                guard let mode = YARAImageScan.Mode(rawValue: m) else { throw .invalidArgument(field: "mode", message: "file or sections") }
                req.mode = mode
            }
            req.sections = (args.raw["sections"]?.arrayValue ?? []).compactMap(\.stringValue)
            func offset(_ k: String) throws(SeeError) -> Int? {
                guard let t = args.optionalString(k) else { return nil }
                let v = t.hasPrefix("0x") ? Int(t.dropFirst(2), radix: 16) : Int(t)
                guard let v, v >= 0 else { throw .invalidArgument(field: k, message: "expected a file offset") }
                return v
            }
            if let a = try offset("start") ?? (args.optionalString("end") != nil ? 0 : nil) {
                let b = try offset("end") ?? Int.max
                guard b > a else { throw .invalidArgument(field: "end", message: "must be after start") }
                req.fileRange = a..<b
            }
            req.options.includePrivate = args.bool("include_private", default: false)
            req.options.maxMatchesPerString = try args.int("max_matches_per_string", default: 10_000, min: 1, max: 1_000_000)
            let limit = try args.int("limit", default: 1000, min: 1, max: 100_000)
            let t0 = Date()
            let r = YARAImageScan.scan(rules, image: s.image, request: req, function: functionResolver(s))
            let elapsed = Date().timeIntervalSince(t0)
            let matches: [JSONValue] = r.matches.map { m in
                let hits = r.hits.filter { $0.rule == m.rule && $0.namespace == m.namespace }
                var meta: [String: JSONValue] = [:]
                for e in m.meta { meta[e.key] = .string(e.value) }
                return ["rule": .string(m.rule), "namespace": .string(m.namespace), "tags": .array(m.tags.map { .string($0) }),
                        "meta": .object(meta), "string_hits": .int(Int64(hits.count))]
            }
            let hits: [JSONValue] = r.hits.prefix(limit).map { h in
                var o: [String: JSONValue] = [
                    "rule": .string(h.rule), "string": .string(h.identifier), "offset": .string(h.offset.hex),
                    "length": .int(Int64(h.length)), "data_hex": .string(hex(h.data)), "data_text": .string(text(h.data)),
                ]
                if let a = h.address { o["address"] = .string(a.hex) }
                if let f = h.fileOffset { o["file_offset"] = .string("0x" + String(f, radix: 16)) }
                if let sec = h.section { o["section"] = .string(sec) }
                if let f = h.functionAddress { o["function"] = .string(f.hex) }
                if let n = h.functionName { o["function_name"] = .string(n) }
                return .object(o)
            }
            let out: JSONValue = [
                "mode": .string(r.mode.rawValue), "rules_evaluated": .int(Int64(r.rulesEvaluated)),
                "bytes_scanned": .int(Int64(r.bytesScanned)), "elapsed_seconds": .double((elapsed * 1000).rounded() / 1000),
                "matches": .array(matches), "hits": .array(hits), "total_hits": .int(Int64(r.hits.count)),
                "warnings": .array(r.warnings.map { .string($0) }),
            ]
            let names = r.matches.map(\.rule)
            return ToolOutput(out, summary: names.isEmpty ? "no rule matched (\(r.rulesEvaluated) rules)"
                              : "\(names.count) of \(r.rulesEvaluated) rules matched: \(names.prefix(10).joined(separator: ", "))\(names.count > 10 ? ", …" : "")",
                              untrusted: true)
        },
        ToolSpec(
            name: "find_crypto", title: "Find crypto constants",
            description: """
            FindCrypt-style scan for crypto, hash and compression constants: AES S-boxes and T-tables, DES S-boxes, \
            SHA-1/SHA-224/256/384/512 and MD5 IVs and round constants, CRC32/CRC32C tables, ChaCha/Salsa20 sigma, Blowfish \
            P-array and S-box, RC5/RC6 and TEA magic, Base64 alphabets and zlib/deflate tables. Tables are matched in little- \
            and big-endian form; IVs loaded by code are found as nearby immediates/literal-pool words in executable sections. \
            With apply (default) tables get labels and every hit a bookmark tagged `crypto` (one undo step); the \
            `crypto-constants` analyzer does the same during auto-analysis.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "apply": Schema.boolean("Label tables and add `crypto` bookmarks.", default: true),
                "code_constants": Schema.boolean("Also look for constants in code.", default: true),
                "low_confidence": Schema.boolean("Include single magic numbers such as the TEA delta.", default: false),
                "algorithm": Schema.string("Only report this algorithm family (case-insensitive substring, e.g. \"aes\", \"sha\")."),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            _ = await args.workspace.waitForAnalysis(s, timeout: analysisTimeout)
            var opts = CryptoScanner.Options()
            opts.codeConstants = args.bool("code_constants", default: true)
            opts.lowConfidence = args.bool("low_confidence", default: false)
            var hits = CryptoAnalysis.scan(s.program, options: opts)
            if let a = args.optionalString("algorithm")?.lowercased() {
                hits = hits.filter { $0.algorithm.lowercased().contains(a) || $0.name.lowercased().contains(a) }
            }
            var applied = (labels: 0, bookmarks: 0)
            if args.bool("apply", default: true), !hits.isEmpty {
                applied = CryptoAnalysis.apply(hits, to: s.program, recordUndo: true)
            }
            let algos = Set(hits.map(\.algorithm)).sorted()
            let out: JSONValue = [
                "hits": .array(hits.map(cryptoJSON)), "count": .int(Int64(hits.count)),
                "algorithms": .array(algos.map { .string($0) }),
                "labels_added": .int(Int64(applied.labels)), "bookmarks_added": .int(Int64(applied.bookmarks)),
            ]
            return ToolOutput(out, summary: hits.isEmpty ? "no crypto constants found"
                              : "\(hits.count) crypto constants (\(algos.joined(separator: ", "))); \(applied.labels) labels, \(applied.bookmarks) bookmarks added")
        },
    ]
}
