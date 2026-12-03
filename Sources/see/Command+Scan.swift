import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see yara`: scan with YARA rules (the `yara_scan` tool).
struct Yara: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "yara",
        abstract: "Scan a binary with YARA rules (native engine) and report matches with addresses and functions.",
        discussion: """
        Examples:
          see yara bin --rules rules/packers.yar
          see yara bin --bundled packers --bundled compilers
          see yara bin --rule-text 'rule r { strings: $a = "usage:" condition: $a }' --mode sections
          see yara bin --rules dir/ --mode sections --section __TEXT,__cstring
        Bundled sets: packers, compilers, crypto (or all). docs/yara.md describes the dialect.
        """
    )
    @OptionGroup var common: Common
    @Option(name: .customLong("rules"), help: "A .yar/.yara file or a directory of them (repeatable).") var rulePaths: [String] = []
    @Option(name: .customLong("rule-text"), help: "YARA source text.") var ruleText: String?
    @Option(help: "Bundled rule set (repeatable): packers, compilers, crypto, all.") var bundled: [String] = []
    @Option(help: "file (file offsets, like the yara CLI) or sections (virtual addresses).") var mode = "file"
    @Option(name: .customLong("section"), help: "Sections mode: only this section (repeatable).") var sections: [String] = []
    @Option(help: "File mode: first file offset to scan.") var start: String?
    @Option(help: "File mode: file offset to stop at.") var end: String?
    @Flag(help: "Also report private rules.") var includePrivate = false
    @Flag(help: "Reject rules with strings their condition never uses, as YARA does.") var strict = false
    @Option(help: "Maximum string hits printed.") var limit = 1000

    func run() async throws {
        let ctx = try await Context(common)
        var args: [String: JSONValue] = ["mode": .string(mode), "limit": .int(Int64(limit)), "include_private": .bool(includePrivate), "strict": .bool(strict)]
        if let ruleText { args["rules"] = .string(ruleText) }
        if !rulePaths.isEmpty { args["rules_paths"] = .array(rulePaths.map { .string($0) }) }
        if !bundled.isEmpty { args["bundled"] = .array(bundled.map { .string($0) }) }
        if !sections.isEmpty { args["sections"] = .array(sections.map { .string($0) }) }
        if let start { args["start"] = .string(start) }
        if let end { args["end"] = .string(end) }
        if ruleText == nil && rulePaths.isEmpty && bundled.isEmpty { args["bundled"] = .array([.string("all")]) }
        let out = await ctx.call("yara_scan", args)
        emit(out, format: common.format, listKey: "hits") { v in
            var lines: [String] = []
            let hits = v["hits"]?.arrayValue ?? []
            for m in v["matches"]?.arrayValue ?? [] {
                let tags = (m["tags"]?.arrayValue ?? []).compactMap(\.stringValue)
                let desc = s(m["meta"]?["description"])
                lines.append("\(s(m["namespace"])):\(s(m["rule"]))" + (tags.isEmpty ? "" : " [\(tags.joined(separator: ","))]") + (desc.isEmpty ? "" : "  \(desc)"))
                for h in hits where s(h["rule"]) == s(m["rule"]) {
                    let fn = s(h["function_name"])
                    lines.append("  \(pad(s(h["string"]), 10)) \(pad(s(h["address"]).isEmpty ? "-" : s(h["address"]), 14)) file \(pad(s(h["file_offset"]), 10)) "
                                 + "\(pad(s(h["section"]), 18)) \(s(h["data_text"]).prefix(40))" + (fn.isEmpty ? "" : "  in \(fn)"))
                }
            }
            if lines.isEmpty { lines.append("no rule matched (\(v["rules_evaluated"]?.intValue ?? 0) rules)") }
            for w in v["warnings"]?.arrayValue ?? [] { lines.append("warning: \(s(w))") }
            return lines.joined(separator: "\n")
        }
    }
}

/// `see crypto`: FindCrypt-style crypto constant scan (the `find_crypto` tool).
struct Crypto: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "crypto",
        abstract: "Find crypto, hash and compression constants and tables (AES, DES, SHA, MD5, CRC32, ChaCha, Blowfish, …).",
        discussion: """
        Examples:
          see crypto bin
          see crypto bin --algorithm aes --format json
          see crypto bin --apply            # label tables and add `crypto` bookmarks to the project
        """
    )
    @OptionGroup var common: Common
    @Flag(help: "Label tables and bookmark hits in the project (needs annotations, i.e. not --ephemeral).") var apply = false
    @Flag(help: "Skip constants in code (tables only).") var noCode = false
    @Flag(help: "Include single magic numbers such as the TEA delta.") var lowConfidence = false
    @Option(help: "Only this algorithm family (substring).") var algorithm: String?

    func run() async throws {
        let ctx = try await Context(common)
        var args: [String: JSONValue] = ["apply": .bool(apply), "code_constants": .bool(!noCode), "low_confidence": .bool(lowConfidence)]
        if let algorithm { args["algorithm"] = .string(algorithm) }
        let out = await ctx.call("find_crypto", args)
        if apply { ctx.session.store?.flush() }
        emit(out, format: common.format, listKey: "hits") { v in
            var lines: [String] = []
            for h in v["hits"]?.arrayValue ?? [] {
                let fn = s(h["function_name"])
                lines.append("\(pad(s(h["address"]), 14)) \(pad(s(h["name"]), 20)) \(pad(s(h["algorithm"]), 14)) \(pad(s(h["kind"]), 5)) "
                             + "\(pad(s(h["endianness"]), 6)) \(pad(s(h["section"]), 18)) \(s(h["description"]))" + (fn.isEmpty ? "" : "  in \(fn)"))
            }
            if lines.isEmpty { lines.append("no crypto constants found") }
            return lines.joined(separator: "\n")
        }
    }
}
