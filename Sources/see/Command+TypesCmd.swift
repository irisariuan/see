import ArgumentParser
import Foundation
import SeeCore
import SeeTools

struct TypesCmd: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "types",
        abstract: "Define C types, set signatures and recover structures.",
        discussion: """
        Types, signatures and variable types are kept in the project database (like renames) unless
        --ephemeral is given, so `see types define` followed by `see decompile` shows the typed code.
        Builtin Darwin/libc types (size_t, FILE, struct stat, …) are always available.
        """,
        subcommands: [List.self, Define.self, Show.self, Sig.self, Recover.self]
    )

    struct List: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "List types in the binary's archive.")
        @OptionGroup var common: Common
        @Option(help: "Name substring filter.") var filter: String?
        @Flag(help: "Include builtin Darwin/libc types.") var builtin = false
        @Option(help: "Maximum types to list.") var limit = 500
        @Flag(help: "List the builtin and type-library function prototypes (with the imports they match) instead of types.") var prototypes = false
        @Flag(help: "With --prototypes: only those matching an import.") var imported = false
        func run() async throws {
            var c = common; c.noAnalysis = !prototypes
            let ctx = try await Context(c)
            var a: [String: JSONValue] = ["include_builtin": .bool(builtin), "limit": .int(Int64(limit))]
            if let filter { a["filter"] = .string(filter) }
            if prototypes {
                a["prototypes"] = .bool(true)
                a["only_imported"] = .bool(imported)
                let out = await ctx.call("list_types", a)
                emit(out, format: common.format, listKey: "prototypes") { v in
                    (v["prototypes"]?.arrayValue ?? []).map { p in
                        let at = (p["imports"]?.arrayValue ?? []).count
                        let typed = (p["typed"]?.arrayValue ?? []).count
                        let state = at > 0 ? "\(typed)/\(at) typed" : "-"
                        return "\(pad(s(p["source"]), 12)) \(pad(state, 10)) \(s(p["c"]))"
                    }.joined(separator: "\n")
                }
                return
            }
            let out = await ctx.call("list_types", a)
            emit(out, format: common.format, listKey: "types") { v in
                let rows = (v["types"]?.arrayValue ?? []).map { t in
                    "\(pad(s(t["kind"]), 8)) \(pad(s(t["size"]), 6)) \(pad(s(t["origin"]), 10)) \(s(t["name"]))"
                }
                return (rows + ["\(s(v["signatures"])) signatures, \(s(v["globals"])) globals, \(s(v["variables"])) variable types"])
                    .joined(separator: "\n")
            }
        }
    }

    struct Define: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "Define the types (and prototypes) declared in a C header.")
        @OptionGroup var common: Common
        @Argument(help: "C header file ('-' reads stdin).") var header: String
        @Flag(help: "Do not apply prototypes to functions with the same name.") var noPrototypes = false
        @Option(name: [.customShort("I"), .customLong("include")], help: "Directory searched for #include (repeatable). The header's own directory is always searched.")
        var includePaths: [String] = []
        @Option(name: [.customShort("D"), .customLong("define")], help: "Macro definition: NAME, NAME=VALUE (repeatable).")
        var defines: [String] = []
        @Flag(help: "Resolve #include <…> against the active macOS SDK (xcrun --show-sdk-path).") var sdk = false
        @Option(help: "Predefined macro set: arm64, x86_64, i386, armv7 (default: the binary's architecture).") var target: String?
        func run() async throws {
            let text: String
            var paths = includePaths
            if header == "-" {
                text = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
            } else {
                guard let t = try? String(contentsOfFile: header, encoding: .utf8) else { throw ValidationError("cannot read \(header)") }
                text = t
                paths.insert(URL(fileURLWithPath: header).deletingLastPathComponent().path, at: 0)
            }
            var c = common; c.noAnalysis = noPrototypes
            let ctx = try await Context(c)
            var args: [String: JSONValue] = [
                "c_source": .string(text), "apply_prototypes": .bool(!noPrototypes), "sdk": .bool(sdk),
                "include_paths": .array(paths.map { .string($0) }), "defines": .array(defines.map { .string($0) }),
            ]
            if let target { args["target"] = .string(target) }
            let out = await ctx.call("define_types", args)
            emit(out, format: common.format) { v in
                var lines: [String] = []
                for k in ["defined", "replaced"] where !(v[k]?.arrayValue ?? []).isEmpty {
                    lines.append("\(k): " + (v[k]?.arrayValue ?? []).map { s($0) }.joined(separator: ", "))
                }
                for sig in v["signatures_applied"]?.arrayValue ?? [] { lines.append("signature: \(s(sig["name"])) @ \(s(sig["address"]))") }
                for w in v["warnings"]?.arrayValue ?? [] { lines.append("warning: \(s(w))") }
                return lines.isEmpty ? out.summary : lines.joined(separator: "\n")
            }
            ctx.session.store?.flush()
        }
    }

    struct Show: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "Show a type's layout and C declaration.")
        @OptionGroup var common: Common
        @Argument(help: "Type name.") var name: String
        func run() async throws {
            var c = common; c.noAnalysis = true
            let ctx = try await Context(c)
            let out = await ctx.call("get_type", ["name": .string(name)])
            emit(out, format: common.format) { v in
                var lines = ["\(s(v["kind"])) \(s(v["name"]))  size \(s(v["size"]))  (\(s(v["origin"])))"]
                if let members = v["members"]?.arrayValue, !members.isEmpty {
                    lines.append("  offset  size  name                  type")
                    for m in members {
                        let off = Int(s(m["offset"])).map { "0x" + String($0, radix: 16) } ?? s(m["offset"])
                        let bits = m["bit_size"].map { " :\(s($0))" } ?? ""
                        lines.append("  \(pad(off, 7)) \(pad(s(m["size"]), 5)) \(pad(s(m["name"]), 21)) \(s(m["type"]))\(bits)")
                    }
                }
                lines.append("")
                lines.append(s(v["c"]))
                return lines.joined(separator: "\n")
            }
        }
    }

    struct Sig: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "Set a function signature, e.g. 'size_t strlen(const char *s)'.")
        @OptionGroup var common: Common
        @Argument(help: "Function (address or name).") var function: String
        @Argument(help: "C prototype (omit for the builtin libc prototype of an import).") var prototype: String?
        @Flag(help: "Remove the signature.") var clear = false
        func run() async throws {
            let ctx = try await Context(common)
            var a: [String: JSONValue] = ["address": .string(function), "clear": .bool(clear)]
            if let prototype { a["prototype"] = .string(prototype) }
            let out = await ctx.call("set_function_signature", a)
            emit(out, format: common.format) { _ in out.summary }
            ctx.session.store?.flush()
        }
    }

    struct Recover: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "Recover a structure from the accesses through a pointer variable.")
        @OptionGroup var common: Common
        @Argument(help: "Function (address or name).") var function: String
        @Argument(help: "Pointer variable (e.g. param_1).") var variable: String
        @Option(help: "Name of the new structure.") var name: String?
        @Flag(help: "Create the struct and type the variable.") var apply = false
        @Flag(help: "Do not follow the pointer into callees.") var noCallees = false
        func run() async throws {
            let ctx = try await Context(common)
            var a: [String: JSONValue] = ["function": .string(function), "variable": .string(variable),
                                          "apply": .bool(apply), "follow_callees": .bool(!noCallees)]
            if let name { a["name"] = .string(name) }
            let out = await ctx.call("recover_struct", a)
            emit(out, format: common.format) { v in
                var lines = [s(v["c"]), "", "\(v["accesses"]?.arrayValue?.count ?? 0) accesses:"]
                for x in v["accesses"]?.arrayValue ?? [] {
                    let off = Int(s(x["offset"])).map { "+0x" + String($0, radix: 16) } ?? s(x["offset"])
                    var flags = ""
                    if x["float"] != nil { flags += " float" }
                    if x["pointer"] != nil { flags += " pointer" }
                    lines.append("  \(s(x["address"]))  \(pad(s(x["kind"]), 6)) \(pad(off, 7)) size \(s(x["size"]))\(flags)")
                }
                lines.append(out.summary)
                return lines.joined(separator: "\n")
            }
            ctx.session.store?.flush()
        }
    }
}
