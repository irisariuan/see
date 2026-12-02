import ArgumentParser
import SeeTools

struct Cpp: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "cpp", abstract: "C++ classes from RTTI, one class's vtables, or the vtable at an address.")
    @OptionGroup var common: Common
    @Option(help: "Class name to show (demangled, e.g. ns::Widget).") var `class`: String?
    @Option(help: "Address to identify (vtable, slot, virtual function, typeinfo).") var at: String?
    func run() async throws {
        var c = common; c.noAnalysis = true
        let ctx = try await Context(c)
        if let addr = at {
            emit(await ctx.call("cpp_vtable_at", ["address": .string(addr)]), format: common.format, listKey: "roles") { v in
                var lines = (v["roles"]?.arrayValue ?? []).map { "\(pad(s($0["kind"]), 18)) \(s($0["class"]))  \(s($0["detail"]))" }
                for slot in v["vtable"]?["slots"]?.arrayValue ?? [] {
                    lines.append("  [\(pad(s(slot["index"]), 3))] \(pad(s(slot["target"]), 14)) \(slot["name"]?.stringValue ?? slot["import_name"]?.stringValue ?? "")")
                }
                return lines.joined(separator: "\n")
            }
        } else if let cls = `class` {
            emit(await ctx.call("cpp_class", ["name": .string(cls)]), format: common.format, listKey: "vtables") { v in
                var lines = ["\(s(v["name"]))" + ((v["bases"]?.arrayValue ?? []).isEmpty ? "" : " : " + (v["bases"]?.arrayValue ?? []).map { s($0["name"]) }.joined(separator: ", "))]
                for t in v["vtables"]?.arrayValue ?? [] {
                    lines.append("\(s(t["kind"])) vtable \(s(t["address_point"]))" + (t["base"]?.stringValue.map { " for \($0)" } ?? ""))
                    for slot in t["slots"]?.arrayValue ?? [] {
                        lines.append("  [\(pad(s(slot["index"]), 3))] \(pad(s(slot["target"]), 14)) \(slot["name"]?.stringValue ?? slot["import_name"]?.stringValue ?? "")")
                    }
                }
                for m in v["methods"]?.arrayValue ?? [] { lines.append("method \(pad(s(m["address"]), 14)) \(s(m["name"]))") }
                return lines.joined(separator: "\n")
            }
        } else {
            emit(await ctx.call("cpp_classes", ["limit": 1000]), format: common.format, listKey: "classes") { v in
                (v["classes"]?.arrayValue ?? []).map { c in
                    let bases = (c["bases"]?.arrayValue ?? []).map { s($0) }
                    return "\(pad(s(c["typeinfo"]), 14)) \(pad(s(c["virtual_functions"]), 4)) \(s(c["name"]))" + (bases.isEmpty ? "" : " : " + bases.joined(separator: ", "))
                }.joined(separator: "\n")
            }
        }
    }
}
