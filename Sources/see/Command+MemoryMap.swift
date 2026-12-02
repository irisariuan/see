import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see memmap FILE`: show and edit the memory map (blocks are saved in the binary's project).
struct MemoryMapCmd: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "memmap",
        abstract: "Show or edit the memory map: add blocks, load files at addresses, import an SVD peripheral map.",
        discussion: """
        Edits apply in this order — --delete, --add, --load, --svd — and are saved in the binary's project \
        (use --ephemeral to try without saving). Examples:
          see memmap fw.bin --language arm --base 0x8000000 --add SRAM@0x20000000:0x20000:rw-
          see memmap app.bin --language arm --base 0x8004000 --load boot.bin@0x8000000
          see memmap fw.bin --language arm --base 0x8000000 --svd STM32F4.svd
        Other edits (split, merge, move, overlay, context): `see call FILE edit_memory_block --args '{…}'`.
        """)
    @OptionGroup var common: Common
    @Option(name: .customLong("add"), help: "Add an uninitialised block NAME@ADDR:SIZE[:PERMS] (e.g. SRAM@0x20000000:0x20000:rw-).") var add: [String] = []
    @Flag(help: "Blocks from --add are volatile (memory-mapped I/O).") var volatile = false
    @Option(name: .customLong("load"), help: "Load another file PATH@ADDR into the address space.") var load: [String] = []
    @Option(help: "Import a CMSIS-SVD peripheral map.") var svd: String?
    @Option(name: .customLong("delete"), help: "Delete the block with this name (or containing this address).") var delete: [String] = []

    func run() async throws {
        var c = common
        c.noAnalysis = add.isEmpty && load.isEmpty && svd == nil && delete.isEmpty ? true : c.noAnalysis
        let ctx = try await Context(c)
        for d in delete { _ = await ctx.call("delete_memory_block", ["block": .string(d)]) }
        for spec in add {
            let (name, rest) = try split(spec, "@")
            let parts = rest.split(separator: ":").map(String.init)
            guard parts.count >= 2, let size = AddressParser.parse(parts[1]) else { throw ValidationError("--add expects NAME@ADDR:SIZE[:PERMS]") }
            var a: [String: JSONValue] = ["name": .string(name), "address": .string(parts[0]), "size": .int(Int64(size)),
                                          "volatile": .bool(volatile), "reanalyze": .bool(false)]
            if parts.count >= 3 { a["permissions"] = .string(parts[2]) }
            _ = await ctx.call("add_memory_block", a)
        }
        for spec in load {
            let (path, addr) = try split(spec, "@", fromEnd: true)
            _ = await ctx.call("load_file_at", ["path": .string(path), "address": .string(addr)])
        }
        if let svd {
            let out = await ctx.call("import_svd", ["path": .string(svd)])
            FileHandle.standardError.write(Data("\(out.summary)\n".utf8))
        }
        emit(await ctx.call("list_memory_blocks", [:]), format: common.format, listKey: "blocks") { v in
            (v["blocks"]?.arrayValue ?? []).map { b in
                var line = "\(pad(s(b["name"]), 18)) \(s(b["start"]))-\(s(b["end"])) \(s(b["permissions"])) \(pad(s(b["kind"]), 13))"
                if b["volatile"]?.boolValue == true { line += " volatile" }
                if let o = b["overlay_of"]?.stringValue { line += " overlay of \(o)" }
                if let src = b["source"]?["origin"]?.stringValue { line += "  ← \(src)" }
                return line
            }.joined(separator: "\n")
        }
    }

    private func split(_ s: String, _ sep: Character, fromEnd: Bool = false) throws -> (String, String) {
        guard let i = fromEnd ? s.lastIndex(of: sep) : s.firstIndex(of: sep) else { throw ValidationError("expected …\(sep)… in \(s)") }
        return (String(s[..<i]), String(s[s.index(after: i)...]))
    }
}
