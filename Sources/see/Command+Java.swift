import ArgumentParser
import SeeTools

struct Java: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "java", abstract: "Classes of a Java class file, JAR, Android DEX or APK (java_info, list_classes).")
    @OptionGroup var common: Common
    @Option(help: "Show the fields and methods of classes whose name contains this text.") var `class`: String?
    func run() async throws {
        var c = common; c.noAnalysis = true
        let ctx = try await Context(c)
        if let cls = `class` {
            emit(await ctx.call("list_classes", ["query": .string(cls), "members": true, "limit": 1000]), format: common.format, listKey: "classes") { v in
                (v["classes"]?.arrayValue ?? []).map { c in
                    var lines = ["\(s(c["modifiers"])) class \(s(c["name"]))" + (c["superclass"]?.stringValue.map { " extends \($0)" } ?? "")]
                    for f in c["fields"]?.arrayValue ?? [] { lines.append("  field  \(pad(s(f["address"]), 10)) \(s(f["type"])) \(s(f["name"]))") }
                    for m in c["methods"]?.arrayValue ?? [] { lines.append("  method \(pad(m["address"]?.stringValue ?? "-", 10)) \(s(m["name"]))") }
                    return lines.joined(separator: "\n")
                }.joined(separator: "\n\n")
            }
        } else {
            let info = await ctx.call("java_info", [:])
            emit(info, format: common.format, listKey: "units") { v in
                "\(s(v["kind"])): \(s(v["classes"])) classes, \(s(v["methods"])) methods (\(s(v["methods_with_code"])) with code), \(s(v["fields"])) fields\n"
                    + (v["units"]?.arrayValue ?? []).map { "  unit \(s($0["name"])) \($0["class_file_version"]?.stringValue ?? $0["dex_version"]?.stringValue.map { "dex " + $0 } ?? "")" }.joined(separator: "\n")
            }
            emit(await ctx.call("list_classes", ["limit": 1000]), format: common.format, listKey: "classes") { v in
                (v["classes"]?.arrayValue ?? []).map { "\(pad(s($0["method_count"]), 4)) \(s($0["name"]))  [\(s($0["unit"]))]" }.joined(separator: "\n")
            }
        }
    }
}
