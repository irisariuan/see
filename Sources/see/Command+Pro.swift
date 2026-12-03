import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see tags`: function tags (the tag_function / list_function_tags / list_functions_by_tag /
/// rename_function_tag tools). Tags persist in the binary's project unless --ephemeral.
struct Tags: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "tags",
        abstract: "List, add, remove or find user tags on functions.",
        discussion: """
        Examples:
          see tags bin                                   # every tag with its function count
          see tags bin --function main --add entry --add todo
          see tags bin --function f1 --function f2 --remove todo
          see tags bin --function main --set crypto,net  # replace
          see tags bin --find crypto                     # functions tagged crypto
          see tags bin --rename todo=reviewed
        """
    )
    @OptionGroup var common: Common
    @Option(help: "Function to change or show (repeatable).") var function: [String] = []
    @Option(help: "Tag to add (repeatable or comma-separated).") var add: [String] = []
    @Option(help: "Tag to remove (repeatable or comma-separated).") var remove: [String] = []
    @Option(help: "Replace the tags (comma-separated; empty clears).") var set: String?
    @Option(help: "List functions carrying all of these tags (repeatable or comma-separated).") var find: [String] = []
    @Option(help: "Rename a tag everywhere: old=new.") var rename: String?

    private func list(_ items: [String]) -> JSONValue {
        .array(items.flatMap { $0.split(separator: ",") }.map { .string($0.trimmingCharacters(in: .whitespaces)) })
    }

    func run() async throws {
        let ctx = try await Context(common)
        var targets: [String: JSONValue] = [:]
        if let first = function.first { targets["address"] = .string(first) }
        if function.count > 1 { targets["functions"] = .array(function.dropFirst().map { .string($0) }) }
        func show(_ out: ToolOutput) {
            emit(out, format: common.format, listKey: "functions") { v in
                (v["functions"]?.arrayValue ?? []).map { f in
                    "\(pad(s(f["address"]), 14)) \(pad(s(f["name"]), 32)) " + (f["tags"]?.arrayValue ?? []).compactMap(\.stringValue).joined(separator: ", ")
                }.joined(separator: "\n")
            }
        }
        if let rename {
            let parts = rename.split(separator: "=", maxSplits: 1).map(String.init)
            guard parts.count == 2 else { throw ValidationError("--rename expects old=new") }
            let out = await ctx.call("rename_function_tag", ["old": .string(parts[0]), "new": .string(parts[1])])
            emit(out, format: common.format) { _ in out.summary }
        }
        if let set {
            guard !function.isEmpty else { throw ValidationError("--set needs --function") }
            show(await ctx.call("tag_function", targets.merging(["mode": "set", "tags": list(set.isEmpty ? [] : [set])]) { a, _ in a }))
        }
        if !add.isEmpty {
            guard !function.isEmpty else { throw ValidationError("--add needs --function") }
            show(await ctx.call("tag_function", targets.merging(["mode": "add", "tags": list(add)]) { a, _ in a }))
        }
        if !remove.isEmpty {
            guard !function.isEmpty else { throw ValidationError("--remove needs --function") }
            show(await ctx.call("tag_function", targets.merging(["mode": "remove", "tags": list(remove)]) { a, _ in a }))
        }
        let changed = set != nil || !add.isEmpty || !remove.isEmpty || rename != nil
        if !find.isEmpty {
            show(await ctx.call("list_functions_by_tag", ["tags": list(find), "limit": 1000]))
        } else if !changed, function.count == 1 {
            let out = await ctx.call("list_function_tags", targets)
            emit(out, format: common.format) { v in "\(s(v["address"])): " + (v["tags"]?.arrayValue ?? []).compactMap(\.stringValue).joined(separator: ", ") }
        } else if !changed {
            let out = await ctx.call("list_function_tags", [:])
            emit(out, format: common.format, listKey: "tags") { v in
                let rows = (v["tags"]?.arrayValue ?? []).map { "\(pad(s($0["tag"]), 24)) \($0["count"]?.intValue ?? 0)" }
                return rows.isEmpty ? "no function tags" : rows.joined(separator: "\n")
            }
        }
        if changed { ctx.session.store?.flush() }
    }
}

/// `see template`: run a binary template (010 Editor .bt subset) over a binary; `--apply`
/// defines the fields as data.
struct Template: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "template",
        abstract: "Parse bytes with a binary template and print the field tree (or apply it as data).",
        discussion: """
        Bundled templates: png, zip, macho-header, elf-header (`see templates` lists them with user .bt files).
        Examples:
          see template /bin/ls --template macho-header
          see template image.png --template png --no-analysis
          see template bin --source my.bt --scope memory --address 0x100008000
          see template bin --template macho-header --apply --prefix hdr
        """
    )
    @OptionGroup var common: Common
    @Option(help: "Template name, or a path to a .bt file.") var template: String?
    @Option(help: "Template source file (alternative to --template).") var source: String?
    @Option(help: "file (raw file bytes from offset 0) or memory (mapped bytes from --address).") var scope: String?
    @Option(help: "Memory scope start address (default: image base).") var address: String?
    @Option(help: "Deepest level to print.") var depth: Int = 32
    @Flag(help: "Define the fields as data items (undoable; saved in the project).") var apply = false
    @Option(help: "With --apply: name top-level fields <prefix>_<field>.") var prefix: String?

    func run() async throws {
        let ctx = try await Context(common)
        var args: [String: JSONValue] = [:]
        if let template { args["template"] = .string(template) }
        if let source {
            guard let text = try? String(contentsOfFile: source, encoding: .utf8) else { throw ValidationError("cannot read \(source)") }
            args["source"] = .string(text)
        }
        guard args["template"] != nil || args["source"] != nil else { throw ValidationError("pass --template or --source") }
        if let scope { args["scope"] = .string(scope) }
        if let address { args["address"] = .string(address) }
        if apply {
            if let prefix { args["name_prefix"] = .string(prefix) }
            let out = await ctx.call("apply_template", args)
            ctx.session.store?.flush()
            emit(out, format: common.format) { v in
                ([out.summary] + (v["skipped"]?.arrayValue ?? []).prefix(20).compactMap(\.stringValue).map { "  skipped " + $0 }).joined(separator: "\n")
            }
            return
        }
        args["depth"] = .int(Int64(depth))
        args["limit"] = 100_000
        let out = await ctx.call("run_template", args)
        emit(out, format: common.format, listKey: "fields") { v in
            var lines: [String] = []
            func walk(_ f: JSONValue, _ indent: Int) {
                let where_ = f["address"]?.stringValue ?? s(f["offset"])
                lines.append(pad(where_, 14) + String(repeating: "  ", count: indent) + pad(s(f["name"]), max(1, 28 - indent * 2)) + " "
                             + pad(s(f["type"]), 18) + " " + s(f["value"]))
                for c in f["children"]?.arrayValue ?? [] { walk(c, indent + 1) }
            }
            for f in v["fields"]?.arrayValue ?? [] { walk(f, 0) }
            for m in v["messages"]?.arrayValue ?? [] { lines.append("# " + s(m)) }
            if let e = v["error"]?.stringValue { lines.append("error: " + e) }
            return lines.joined(separator: "\n")
        }
    }
}

/// `see templates`: bundled and user binary templates.
struct Templates: AsyncParsableCommand {
    static let configuration = CommandConfiguration(abstract: "List binary templates (bundled and user .bt files).")
    func run() async throws {
        for t in BundledTemplates.all() { print("\(pad(t.name, 16)) \(pad(t.scope.rawValue, 7)) \(t.title)") }
        print("user templates: \(BundledTemplates.userDirectory.path)")
    }
}

/// `see il`: the native decompiler's IR of a function at one stage (lifted, ssa, mlil).
struct IL: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "il",
        abstract: "Show a function's native IR as three-address code (lifted, ssa or mid-level).",
        discussion: "Example: see il bin --function main --stage ssa"
    )
    @OptionGroup var common: Common
    @Option(help: "Function (name or address).") var function: String
    @Option(help: "lifted, ssa or mlil (default).") var stage = "mlil"

    func run() async throws {
        let ctx = try await Context(common)
        let out = await ctx.call("get_il", ["address": .string(function), "stage": .string(stage), "limit": 100_000])
        emit(out, format: common.format, listKey: "lines") { v in s(v["text"]) }
    }
}
