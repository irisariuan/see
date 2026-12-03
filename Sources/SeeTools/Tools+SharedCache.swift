import SeeCore
import SeeLoaders
import Foundation

struct CacheImageDTO: Encodable {
    var index: Int
    var path: String
    var address: String
    var uuid: String?
    var textSize: UInt64?
    var subcache: String
    var alias: Bool
}

struct CacheMappingDTO: Encodable {
    var address: String
    var end: String
    var size: UInt64
    var file: String
    var protection: String
    var kind: String
    var slideInfoVersion: Int?
}

struct CacheSubDTO: Encodable {
    var suffix: String
    var uuid: String
    var vmOffset: String
}

enum SharedCacheTools {
    static func cache(_ args: ToolArguments) throws(SeeError) -> DyldSharedCache {
        guard let p = args.optionalString("cache_path") else { return try DyldSharedCache.open() }
        let url = URL(fileURLWithPath: (p as NSString).expandingTildeInPath).standardizedFileURL
        guard FileManager.default.fileExists(atPath: url.path) else { throw .notFound("no file at \(url.path)") }
        return try DyldSharedCache.open(url: url)
    }

    static func fileName(_ c: DyldSharedCache, _ index: Int) -> String {
        index == 0 ? c.url.lastPathComponent : c.subCaches.first { $0.fileIndex == index }?.suffix ?? "?"
    }

    static func protection(_ p: UInt32) -> String {
        (p & 1 != 0 ? "r" : "-") + (p & 2 != 0 ? "w" : "-") + (p & 4 != 0 ? "x" : "-")
    }

    static let cachePath = Schema.string("dyld shared cache main file. Defaults to this machine's system cache (/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_<arch>).")

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "list_cache_images", title: "List shared cache images",
            description: "List dylibs inside a dyld shared cache (install name, header address, UUID, subcache). Open one with open_binary {cache_image: <install name or unique suffix>}. Symlink aliases are hidden unless include_aliases is true.",
            inputSchema: Schema.object([
                "cache_path": cachePath,
                "filter": Schema.string("Case-insensitive substring of the install name."),
                "include_aliases": Schema.boolean("Also list alias entries that share a mach header with an earlier entry.", default: false),
                "limit": Schema.limit, "cursor": Schema.cursor,
            ]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let c = try cache(args)
            let (offset, limit) = try args.page(defaultLimit: 100, maxLimit: 1000)
            let filter = args.optionalString("filter")?.lowercased()
            let aliases = args.bool("include_aliases", default: false)
            let matching = c.images.filter { e in
                (aliases || !e.isAlias) && (filter.map { e.path.lowercased().contains($0) } ?? true)
            }
            let page = offset < matching.count ? Array(matching[offset..<min(matching.count, offset + limit)]) : []
            let items = page.map { e in
                CacheImageDTO(index: e.index, path: e.path, address: e.address.hex, uuid: e.uuid, textSize: e.textSize,
                              subcache: c.mapping(containing: e.address).map { fileName(c, $0.fileIndex) } ?? "?", alias: e.isAlias)
            }
            let next = offset + items.count < matching.count ? String(offset + items.count) : nil
            let out: JSONValue = ["cache": .string(c.url.path), "images": .from(items), "total": .int(Int64(matching.count)),
                                  "offset": .int(Int64(offset)), "returned": .int(Int64(items.count)),
                                  "next_cursor": next.map { .string($0) } ?? .null]
            return ToolOutput(out, summary: "\(items.count) of \(matching.count) images" + (filter.map { " matching '\($0)'" } ?? ""),
                              untrusted: true, nextCursor: next)
        },
        ToolSpec(
            name: "shared_cache_info", title: "Shared cache info",
            description: "Describe a dyld shared cache: architecture, UUID, OS version, image count, subcache files with UUIDs, mappings (address range, file, protection, kind, slide-info version) and whether a .symbols file with local symbols is present.",
            inputSchema: Schema.object([
                "cache_path": cachePath,
                "include_mappings": Schema.boolean("Include the mapping table (about 100 rows on split caches).", default: true),
            ]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let c = try cache(args)
            var out: [String: JSONValue] = [
                "path": .string(c.url.path), "magic": .string(c.magic), "architecture": .string(c.architecture.rawValue),
                "uuid": .string(c.uuid), "platform": c.platform.map { .string($0) } ?? .null,
                "os_version": c.osVersion.map { .string($0) } ?? .null, "format_version": .int(Int64(c.formatVersion)),
                "base_address": .string(c.baseAddress.hex), "shared_region_size": .int(Int64(c.sharedRegionSize)),
                "images": .int(Int64(c.images.count)), "unique_images": .int(Int64(c.images.filter { !$0.isAlias }.count)),
                "subcaches": .from(c.subCaches.map { CacheSubDTO(suffix: $0.suffix, uuid: $0.uuid, vmOffset: $0.vmOffset.hex) }),
                "symbols_file": c.symbolsFileURL.map { .string($0.path) } ?? .null,
                "local_symbols": .bool(c.hasLocalSymbols),
                "objc_optimization": c.objcOptsAddress.map { .string($0.hex) } ?? .null,
                "slide_info_versions": .array(Set(c.mappings.compactMap(\.slideInfoVersion)).sorted().map { .int(Int64($0)) }),
            ]
            if args.bool("include_mappings", default: true) {
                out["mappings"] = .from(c.mappings.map { m in
                    CacheMappingDTO(address: m.address.hex, end: (m.address + m.size).hex, size: m.size, file: fileName(c, m.fileIndex),
                                    protection: protection(m.initProtection), kind: m.kindDescription, slideInfoVersion: m.slideInfoVersion)
                })
            }
            return ToolOutput(.object(out), summary: "\(c.architecture.rawValue) cache \(c.uuid): \(c.images.count) images, \(c.subCaches.count) subcaches, \(c.mappings.count) mappings")
        },
        ToolSpec(
            name: "cache_objc_lookup", title: "Shared cache ObjC lookup",
            description: "Look up Objective-C names in a dyld shared cache's preoptimised hash tables: which image defines a class or protocol (several when duplicated) and whether a selector is in the shared selector table. Give at least one of class, protocol, selector.",
            inputSchema: Schema.object([
                "cache_path": cachePath,
                "class": Schema.string("Class name, e.g. NSObject."),
                "protocol": Schema.string("Protocol name, e.g. NSCopying."),
                "selector": Schema.string("Selector, e.g. initWithFrame:."),
            ]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let c = try cache(args)
            let cls = args.optionalString("class"), proto = args.optionalString("protocol"), sel = args.optionalString("selector")
            guard cls != nil || proto != nil || sel != nil else { throw .invalidArgument(field: "class", message: "give class, protocol or selector") }
            func rows(_ r: [(address: Address, image: Int?)]) -> JSONValue {
                .array(r.map { .object(["address": .string($0.address.hex), "image": $0.image.map { .string(c.images[$0].path) } ?? .null]) })
            }
            var out: [String: JSONValue] = ["cache": .string(c.url.path)]
            var found = 0
            if let cls { let r = c.objcPreoptimizedClasses(named: cls); found += r.count; out["classes"] = rows(r) }
            if let proto { let r = c.objcPreoptimizedProtocols(named: proto); found += r.count; out["protocols"] = rows(r) }
            if let sel {
                let a = c.objcPreoptimizedSelectors()[sel]
                if a != nil { found += 1 }
                out["selector"] = a.map { .string($0.hex) } ?? .null
            }
            return ToolOutput(.object(out), summary: "\(found) match\(found == 1 ? "" : "es") in the preoptimised ObjC tables", untrusted: true)
        },
    ]
}
