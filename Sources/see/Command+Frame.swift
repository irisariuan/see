import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see frame`: print a function's stack frame (the get_stack_frame tool). Edits go through
/// `see call set_stack_variable` / `delete_stack_variable`. See docs/stack-frames.md.
struct Frame: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "frame",
        abstract: "Show a function's stack frame: members by entry-relative offset, gaps and accesses."
    )
    @OptionGroup var common: Common
    @Option(help: "Function name or address.") var function: String
    @Flag(help: "Merge the stack variables Ghidra places (decompiles the function).") var useDecompiler = false
    @Flag(help: "List the instructions that access each member.") var accesses = false

    func run() async throws {
        let ctx = try await Context(common)
        let out = await ctx.call("get_stack_frame", ["function": .string(function), "use_decompiler": .bool(useDecompiler),
                                                     "include_accesses": .bool(accesses || common.format != .text)])
        emit(out, format: common.format, listKey: "members") { v in
            var lines = ["\(s(v["name"])) @ \(s(v["function"]))  frame size \(v["frame_size"]?.intValue ?? 0)"
                         + (v["frame_register"]?.stringValue.map { "  frame register \($0) = entry\(s(v["frame_register_offset"]))" } ?? "")
                         + ((v["incomplete"]?.boolValue ?? false) ? "  (stack pointer lost in places)" : "")]
            var rows: [(Int64, String)] = []
            for m in v["members"]?.arrayValue ?? [] {
                let off = s(m["offset"])
                var l = "  \(pad(off, 8)) \(pad(String(m["size"]?.intValue ?? 0), 5)) \(pad(s(m["type"]), 18)) \(pad(s(m["name"]), 20)) \(s(m["role"]))"
                l += "  r\(m["reads"]?.intValue ?? 0) w\(m["writes"]?.intValue ?? 0)"
                if m["address_taken"]?.boolValue == true { l += " &" }
                if let c = m["comment"]?.stringValue { l += "  ; \(c)" }
                if accesses {
                    for a in m["accesses"]?.arrayValue ?? [] { l += "\n           \(s(a["address"])) \(s(a["kind"]))" }
                }
                rows.append((Self.parse(off), l))
            }
            for g in v["gaps"]?.arrayValue ?? [] {
                rows.append((Self.parse(s(g["offset"])), "  \(pad(s(g["offset"]), 8)) \(pad(String(g["size"]?.intValue ?? 0), 5)) (gap)"))
            }
            lines += rows.sorted { $0.0 < $1.0 }.map(\.1)
            return lines.joined(separator: "\n")
        }
    }

    static func parse(_ t: String) -> Int64 {
        let neg = t.hasPrefix("-")
        let body = t.drop { $0 == "-" }.dropFirst(2)
        let v = Int64(UInt64(body, radix: 16) ?? 0)
        return neg ? -v : v
    }
}
