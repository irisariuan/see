public import SeeCore
public import SeeLoaders
public import SeeSleigh
import Foundation

/// Turns a user's language choice (short name such as `mips`, or a SLEIGH language id with an
/// optional compiler spec) into the architecture a loader is told to use.
public enum LanguageSelection {
    public static func architecture(language: String, compiler: String? = nil) throws(SeeError) -> CPUArchitecture {
        let registry = LanguageRegistry.shared
        var id = language
        if let short = CPUArchitecture(rawValue: language), !short.isLanguageID {
            if compiler == nil { return short }
            id = short.languageID
        }
        let pair = try registry.resolve(language: id, compiler: compiler)
        return CPUArchitecture(language: pair.fullID)
    }
}

struct LanguageDTO: Codable {
    var id: String
    var processor: String
    var endian: String
    var size: Int
    var variant: String
    var description: String
    var compilers: [String]
    var default_compiler: String
    var short_name: String?
}

enum LanguageTools {
    static func dto(_ l: LanguageInfo) -> LanguageDTO {
        let short = CPUArchitecture(language: l.id)
        return LanguageDTO(id: l.id, processor: l.processor, endian: l.endian, size: l.size, variant: l.variant,
                           description: l.description, compilers: l.compilers.map(\.id), default_compiler: l.defaultCompiler,
                           short_name: short.isLanguageID ? nil : short.rawValue)
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "list_languages", title: "List processor languages",
            description: "List the bundled SLEIGH processor languages (id processor:endian:size:variant, compiler specs, short name). Pass an id (optionally :compiler) or a short name as open_binary `language` to load a raw binary, or to override the language a loader picked. `query` matches every word against id, processor and description.",
            inputSchema: Schema.object([
                "query": Schema.string("Words to match, e.g. \"mips little\", \"riscv 64\", \"msp430\"."),
                "limit": Schema.limit, "cursor": Schema.cursor,
            ]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let (offset, limit) = try args.page(defaultLimit: 200, maxLimit: 1000)
            let matching = LanguageRegistry.shared.search(args.optionalString("query") ?? "")
            let page = offset < matching.count ? Array(matching[offset..<min(matching.count, offset + limit)]) : []
            let next = offset + page.count < matching.count ? String(offset + page.count) : nil
            let families = Set(matching.map(\.processor)).count
            let out: JSONValue = ["languages": .from(page.map(dto)), "total": .int(Int64(matching.count)),
                                  "offset": .int(Int64(offset)), "returned": .int(Int64(page.count)),
                                  "next_cursor": next.map { .string($0) } ?? .null]
            return ToolOutput(out, summary: "\(page.count) of \(matching.count) languages (\(families) processors)", nextCursor: next)
        },
    ]
}
