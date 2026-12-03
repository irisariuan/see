import ArgumentParser
import Foundation
import SeeCore
import SeeTools

struct Patch: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "patch",
        abstract: "Assemble, patch and export patched binaries.",
        discussion: """
        Patches are kept in the project database (like renames) unless --ephemeral is given, so
        `see patch apply` followed by `see patch export` works across invocations.
        Numeric branch / adr / adrp targets in assembly are absolute addresses.
        """,
        subcommands: [Assemble.self, Apply.self, List.self, Revert.self, Export.self]
    )

    static func printInsns(_ v: JSONValue?, prefix: String = "  ") {
        for i in v?.arrayValue ?? [] {
            print("\(prefix)\(s(i["address"]))  \(pad(s(i["bytes"]), 20)) \(s(i["text"]))")
        }
    }

    struct Assemble: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "Assemble instructions for an address (preview; nothing is written).")
        @Argument(help: "Assembly text; statements separated by newlines or ';'.") var assembly: String
        @Option(help: "Address the code runs at.") var at: String
        @Option(help: "Architecture: arm64, x86_64, x86, arm, thumb, mips, mipsel, mips64, micromips, ppc, ppc64le, riscv32, riscv64, sparc, avr8, msp430, … or a SLEIGH language id.") var arch: String = "arm64"
        @Flag(help: "32-bit ARM: assemble Thumb.") var thumb = false
        @Option(help: "x86 syntax: intel or att.") var syntax: String = "intel"
        @Option(help: "Encoder: auto, llvm or sleigh.") var backend: String = "auto"
        @Option(help: "Output format.") var format: OutputFormat = .text
        func run() async throws {
            let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
            do {
                var arguments: [String: JSONValue] = ["address": .string(at), "assembly": .string(assembly), "architecture": .string(arch),
                                                      "syntax": .string(syntax), "backend": .string(backend)]
                if thumb { arguments["thumb"] = .bool(true) }
                let out = try await r.call("assemble", arguments: arguments)
                emit(out, format: format) { v in
                    Patch.printInsns(v["instructions"])
                    return "bytes: \(s(v["bytes"]))"
                }
            } catch { Context.fail(error) }
        }
    }

    struct Apply: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "Apply one patch (assembly, bytes, NOPs or a branch edit), optionally exporting a patched copy.")
        @OptionGroup var common: Common
        @Option(help: "Patch address (hex or symbol).") var at: String
        @Option(help: "Assembly to write.") var asm: String?
        @Option(help: "Hex bytes to write.") var bytes: String?
        @Option(help: "Replace N instructions with NOPs.") var nop: Int?
        @Flag(help: "Invert the conditional branch at the address.") var invert = false
        @Flag(help: "Make the conditional branch at the address unconditional.") var unconditional = false
        @Flag(help: "Do not pad partial instructions with NOPs.") var noFill = false
        @Option(help: "Encoder for --asm: auto, llvm or sleigh.") var backend: String = "auto"
        @Option(help: "Also write a patched copy here.") var out: String?
        @Flag(help: "Replace --out if it exists.") var overwrite = false
        func run() async throws {
            let modes = [asm != nil, bytes != nil, nop != nil, invert, unconditional].filter { $0 }.count
            guard modes == 1 else { throw ValidationError("pass exactly one of --asm, --bytes, --nop, --invert, --unconditional") }
            let ctx = try await Context(common)
            let result: ToolOutput
            if let asm {
                result = await ctx.call("patch_instruction", ["address": .string(at), "assembly": .string(asm), "fill_nops": .bool(!noFill),
                                                              "backend": .string(backend)])
            } else if let bytes {
                result = await ctx.call("patch_bytes", ["address": .string(at), "bytes": .string(bytes), "fill_nops": .bool(!noFill)])
            } else if let nop {
                result = await ctx.call("nop_instruction", ["address": .string(at), "count": .int(Int64(nop))])
            } else {
                result = await ctx.call("patch_branch", ["address": .string(at), "mode": .string(invert ? "invert" : "unconditional")])
            }
            emit(result, format: common.format) { v in
                print("before:"); Patch.printInsns(v["before"])
                print("after:"); Patch.printInsns(v["after"])
                return result.summary
            }
            if let out {
                let e = await ctx.call("export_patched_binary", ["output": .string(out), "overwrite": .bool(overwrite)])
                FileHandle.standardError.write(Data((e.summary + "\n").utf8))
            }
            ctx.session.store?.flush()
        }
    }

    struct List: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "List patches stored for a binary.")
        @OptionGroup var common: Common
        func run() async throws {
            var c = common; c.noAnalysis = true
            let ctx = try await Context(c)
            let out = await ctx.call("list_patches", ["limit": 1000])
            emit(out, format: common.format, listKey: "patches") { v in
                (v["patches"]?.arrayValue ?? []).map { "\(s($0["address"]))  \(pad(s($0["size"]), 5)) \(s($0["original"])) → \(s($0["patched"]))" }
                    .joined(separator: "\n")
            }
        }
    }

    struct Revert: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "Revert the patch covering an address, or all patches.")
        @OptionGroup var common: Common
        @Option(help: "Address inside the patch to revert (omit to revert all).") var at: String?
        func run() async throws {
            let ctx = try await Context(common)
            var a: [String: JSONValue] = ["all": .bool(at == nil)]
            if let at { a["address"] = .string(at) }
            let out = await ctx.call("revert_patch", a)
            emit(out, format: common.format) { _ in out.summary }
            ctx.session.store?.flush()
        }
    }

    struct Export: AsyncParsableCommand {
        static let configuration = CommandConfiguration(abstract: "Write a patched copy of the binary (re-signed ad hoc when the original was signed).")
        @OptionGroup var common: Common
        @Option(help: "Destination path.") var out: String
        @Flag(help: "Replace the destination if it exists.") var overwrite = false
        @Flag(help: "Do not re-sign.") var noResign = false
        func run() async throws {
            var c = common; c.noAnalysis = true
            let ctx = try await Context(c)
            var a: [String: JSONValue] = ["output": .string(out), "overwrite": .bool(overwrite)]
            if noResign { a["resign"] = false }
            let res = await ctx.call("export_patched_binary", a)
            emit(res, format: common.format) { _ in res.summary }
        }
    }
}
