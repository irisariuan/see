import SeeCore
import SeeLoaders
import Foundation

/// Container member listing and WebAssembly inspection (docs/formats.md).
enum FormatTools {
    static func fileURL(_ args: ToolArguments) throws(SeeError) -> URL {
        let p = try args.string("path")
        let url = URL(fileURLWithPath: (p as NSString).expandingTildeInPath).standardizedFileURL
        guard FileManager.default.fileExists(atPath: url.path) else { throw .notFound("no file at \(url.path)") }
        return url
    }

    struct MemberDTO: Encodable {
        var index: Int
        var name: String
        var kind: String
        var format: String?
        var size: Int
        var offset: String
        var address: String?
        var detail: String?
        var loadable: Bool
    }

    struct WasmFunctionDTO: Encodable {
        var index: Int
        var name: String
        var signature: String
        var offset: String
        var size: Int
        var exported: Bool
    }

    static func wasm(_ args: ToolArguments) throws(SeeError) -> (MappedFile, WasmModule) {
        let file = try MappedFile(url: try fileURL(args))
        guard WasmModule.isWasm(file.bytes) else { throw .invalidArgument(field: "path", message: "\(file.url.lastPathComponent) is not a WebAssembly module") }
        return (file, try WasmModule.parse(file.bytes))
    }

    /// JSON for `pe_info`: addresses as hex strings, id-keyed tables as string-keyed objects.
    static func peInfoJSON(_ m: PEMetadata, limit: Int) -> [String: JSONValue] {
        func hex(_ a: Address?) -> JSONValue { a.map { .string($0.hex) } ?? .null }
        func hexes(_ a: [Address]) -> JSONValue { .array(a.prefix(limit).map { .string($0.hex) }) }
        var out: [String: JSONValue] = [
            "machine": .string(String(format: "0x%04x", m.machine)),
            "time_date_stamp": .int(Int64(m.timeDateStamp)),
            "checksum": .string(String(format: "0x%08x", m.checksum)),
            "dll_characteristics": .from(m.dllCharacteristicNames),
            "bound_imports": .array(m.boundImports.map { ["dll": .string($0.dll), "time_date_stamp": .int(Int64($0.timeDateStamp)), "forwarders": .from($0.forwarders)] }),
            "delay_imports": .array(m.delayImports.map { ["dll": .string($0.dll), "iat": hex($0.iat), "module_handle": hex($0.moduleHandle), "count": .int(Int64($0.count))] }),
            "tls_callbacks": hexes(m.tlsCallbacks),
            "certificates": .array(m.certificates.map { ["file_offset": .string(String(format: "0x%x", $0.fileOffset)), "length": .int(Int64($0.length)),
                                                          "revision": .string(String(format: "0x%04x", $0.revision)),
                                                          "type": .string($0.type == 2 ? "PKCS7_SIGNED_DATA" : $0.type == 1 ? "X509" : "\($0.type)")] }),
            "resources": .array(m.resources.prefix(limit).map {
                ["type": .string($0.type), "name": .string($0.name), "language": .int(Int64($0.language)), "address": hex($0.address),
                 "size": .int(Int64($0.size)), "code_page": .int(Int64($0.codePage))]
            }),
            "resource_count": .int(Int64(m.resources.count)),
            "icons": .array(m.icons.prefix(limit).map {
                ["group": .string($0.group), "id": .int(Int64($0.id)), "width": .int(Int64($0.width)), "height": .int(Int64($0.height)),
                 "bit_count": .int(Int64($0.bitCount)), "size": .int(Int64($0.size))]
            }),
            "strings": .object(Dictionary(uniqueKeysWithValues: m.strings.sorted { $0.key < $1.key }.prefix(limit).map { (String($0.key), JSONValue.string($0.value)) })),
            "messages": .object(Dictionary(uniqueKeysWithValues: m.messages.sorted { $0.key < $1.key }.prefix(limit).map { (String(format: "0x%x", $0.key), JSONValue.string($0.value)) })),
        ]
        if let r = m.rich {
            out["rich_header"] = ["key": .string(String(format: "0x%08x", r.key)), "checksum_valid": .bool(r.checksumValid),
                                  "entries": .array(r.entries.map { ["product_id": .int(Int64($0.productID)), "build": .int(Int64($0.build)),
                                                                     "count": .int(Int64($0.count)), "product": $0.product.map { .string($0) } ?? .null] })]
        }
        if let v = m.version {
            out["version_info"] = ["file_version": v.fileVersion.map { .string($0) } ?? .null, "product_version": v.productVersion.map { .string($0) } ?? .null,
                                   "file_flags": .int(Int64(v.fileFlags)), "file_os": .int(Int64(v.fileOS)), "file_type": .int(Int64(v.fileType)),
                                   "string_table": v.stringTable.map { .string($0) } ?? .null, "strings": .from(v.strings),
                                   "translations": .array(v.translations.map { .string(String(format: "%08x", $0)) })]
        }
        if let mf = m.manifest { out["manifest"] = .string(mf) }
        if let lc = m.loadConfig {
            out["load_config"] = [
                "size": .int(Int64(lc.size)), "security_cookie": hex(lc.securityCookie), "guard_flags": .from(lc.guardFlagNames),
                "guard_cf_check_function_pointer": hex(lc.guardCFCheckFunctionPointer), "guard_cf_dispatch_function_pointer": hex(lc.guardCFDispatchFunctionPointer),
                "guard_xfg_check_function_pointer": hex(lc.guardXFGCheckFunctionPointer), "guard_xfg_dispatch_function_pointer": hex(lc.guardXFGDispatchFunctionPointer),
                "guard_cf_functions": hexes(lc.guardCFFunctions), "guard_cf_function_count": .int(Int64(lc.guardCFFunctions.count)),
                "guard_address_taken_iat_entries": hexes(lc.guardAddressTakenIATEntries), "guard_long_jump_targets": hexes(lc.guardLongJumpTargets),
                "guard_eh_continuation_targets": hexes(lc.guardEHContinuationTargets), "se_handlers": hexes(lc.seHandlers),
                "chpe_metadata": hex(lc.chpeMetadata), "dynamic_value_reloc_table": hex(lc.dynamicValueRelocTable),
                "volatile_metadata": hex(lc.volatileMetadata), "enclave_configuration": hex(lc.enclaveConfiguration),
            ]
        }
        if let h = m.hybrid {
            out["hybrid"] = [
                "kind": .string(h.kind), "version": .int(Int64(h.version)),
                "code_ranges": .array(h.codeRanges.map { ["start": hex($0.start), "end": hex($0.end), "kind": .string($0.kind.rawValue)] }),
                "fields": .object(h.fields.mapValues { JSONValue.string($0.hex) }),
                "entry_points": .array(h.entryPoints.sorted { $0.key < $1.key }.prefix(limit).map { ["range": hex($0.key), "entry": hex($0.value)] }),
                "redirections": .array(h.redirections.sorted { $0.key < $1.key }.prefix(limit).map { ["from": hex($0.key), "to": hex($0.value)] }),
            ]
        }
        return out
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "pe_info", title: "PE metadata",
            description: "Decode a PE (Windows) image's metadata beyond imports and exports: resources (.rsrc: list, version info, manifest, string and message tables, icon groups), the load-config directory (security cookie, CFG function / address-taken IAT / long-jump / EH-continuation tables, SafeSEH handlers, XFG and CFG check slots), ARM64EC/ARM64X hybrid metadata (code ranges, dispatch slots, entry points, redirections), bound and delay imports, TLS callbacks, DLL characteristics and the Rich header (with checksum check). Addresses are at the preferred image base.",
            inputSchema: Schema.object([
                "path": Schema.string("Absolute or ~-relative path to the .exe/.dll/.sys."),
                "limit": Schema.integer("Maximum entries per list.", min: 1, max: 100000, default: 500),
            ], required: ["path"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let file = try MappedFile(url: try fileURL(args))
            guard let m = PELoader.metadata(file: file) else {
                throw .invalidArgument(field: "path", message: "\(file.url.lastPathComponent) is not a PE image")
            }
            let limit = try args.int("limit", default: 500, min: 1, max: 100000)
            var parts = ["\(m.resources.count) resources"]
            if let v = m.version?.fileVersion { parts.append("version \(v)") }
            if let lc = m.loadConfig { parts.append("load config (\(lc.guardCFFunctions.count) CFG targets)") }
            if let h = m.hybrid { parts.append(h.kind) }
            if let r = m.rich { parts.append("Rich header (\(r.entries.count) tools)") }
            return ToolOutput(.object(peInfoJSON(m, limit: limit)), summary: "PE: " + parts.joined(separator: ", "))
        },
        ToolSpec(
            name: "detect_base", title: "Detect firmware base address",
            description: "Rank likely load addresses for a raw firmware blob (no header, so no base): absolute pointers that land on string starts and function prologues at a candidate base vote for it, and an ARM Cortex-M vector table (initial SP, Thumb reset and exception handlers) adds its own candidate. Pass the processor as arch or language. Open the file at the best base with open_binary {path, language, base}.",
            inputSchema: Schema.object([
                "path": Schema.string("Absolute or ~-relative path to the raw image."),
                "arch": Schema.string("Architecture short name (arm, thumb, mips, ppc, riscv32, …); see list_languages."),
                "language": Schema.string("SLEIGH language id instead of arch (\"ARM:LE:32:Cortex\")."),
                "alignment": Schema.string("Granularity of candidate bases, a power of two (default 0x1000; 0x100 for 16-bit processors)."),
                "limit": Schema.integer("Maximum candidates to return.", min: 1, max: 100, default: 10),
            ], required: ["path"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let url = try fileURL(args)
            let arch: CPUArchitecture
            if let l = args.optionalString("language") {
                arch = try LanguageSelection.architecture(language: l)
            } else if let a = args.optionalString("arch") {
                arch = try LanguageSelection.architecture(language: a)
            } else {
                throw .invalidArgument(field: "arch", message: "detect_base needs the processor: pass arch (e.g. thumb, mips) or language")
            }
            var alignment: UInt64?
            if let s = args.optionalString("alignment") {
                guard let v = AddressParser.parse(s), v > 0, v & (v - 1) == 0 else {
                    throw .invalidArgument(field: "alignment", message: "alignment must be a power of two such as 0x1000")
                }
                alignment = v
            }
            let limit = try args.int("limit", default: 10, min: 1, max: 100)
            let r = try BaseDetector.detect(url: url, architecture: arch, alignment: alignment, limit: limit)
            let cands: [JSONValue] = r.candidates.map { c in
                .object(["base": .string(c.base.hex), "score": .int(Int64(c.score)), "string_hits": .int(Int64(c.stringHits)),
                         "function_hits": .int(Int64(c.functionHits)), "vector_table": .bool(c.vectorTable), "notes": .from(c.notes)])
            }
            var out: [String: JSONValue] = [
                "architecture": .string(arch.rawValue),
                "alignment": .string(r.alignment.hex),
                "strings": .int(Int64(r.stringCount)),
                "prologues": .int(Int64(r.functionCount)),
                "pointers": .int(Int64(r.pointerCount)),
                "candidates": .array(cands),
            ]
            if let c = r.confidence { out["confidence"] = .double(c) }
            let summary = r.candidates.first.map { "best base \($0.base.hex) (score \($0.score)) of \(r.candidates.count) candidates" }
                ?? "no candidate base: no pointer lands on a string or prologue"
            return ToolOutput(.object(out), summary: summary)
        },
        ToolSpec(
            name: "list_members", title: "List container members",
            description: "List what a container file holds: ar archive members (.a, .lib, MSVC import libraries, universal static libraries — arch picks the slice), MH_FILESET kernel collection entries (kernel and kexts) and IMG4/IM4P kernelcache entries (the payload is decompressed). Open one with open_binary {path, member}.",
            inputSchema: Schema.object([
                "path": Schema.string("Absolute or ~-relative path to the container."),
                "arch": Schema.enumeration("Slice of a universal static library.", CPUArchitecture.allCases.map(\.rawValue)),
                "query": Schema.string("Case-insensitive substring filter on member names."),
                "limit": Schema.integer("Maximum members to return.", min: 1, max: 5000, default: 500),
            ], required: ["path"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let url = try fileURL(args)
            var arch: CPUArchitecture?
            if let a = args.optionalString("arch") {
                guard let v = CPUArchitecture(rawValue: a) else { throw .invalidArgument(field: "arch", message: "unknown architecture") }
                arch = v
            }
            let listing = try Containers.members(of: url, architecture: arch)
            let q = args.optionalString("query")?.lowercased()
            let limit = try args.int("limit", default: 500, min: 1, max: 5000)
            let all = listing.members.enumerated().map { i, m in
                MemberDTO(index: i + 1, name: m.name, kind: m.kind, format: m.format, size: m.size, offset: String(format: "0x%x", m.offset),
                          address: m.address?.hex, detail: m.detail, loadable: m.loadable)
            }
            let filtered = all.filter { q == nil || $0.name.lowercased().contains(q!) }
            var out: [String: JSONValue] = [
                "container": .string(listing.kind.rawValue),
                "total": .int(Int64(all.count)),
                "matched": .int(Int64(filtered.count)),
                "members": .from(Array(filtered.prefix(limit))),
            ]
            if let a = listing.architecture { out["architecture"] = .string(a) }
            if let a = listing.architectures { out["architectures"] = .from(a) }
            if let p = listing.payload { out["payload"] = .string(p) }
            return ToolOutput(.object(out), summary: "\(listing.kind.rawValue): \(all.count) members\(q == nil ? "" : ", \(filtered.count) match")")
        },
        ToolSpec(
            name: "wasm_info", title: "WebAssembly module info",
            description: "Parse a WebAssembly module: sections, types, imports, exports, functions (names from the names section), globals, memories, tables and data segments. See has no SLEIGH processor for Wasm; disassemble functions with wasm_disassemble.",
            inputSchema: Schema.object([
                "path": Schema.string("Absolute or ~-relative path to the .wasm module."),
                "limit": Schema.integer("Maximum functions and data segments to list.", min: 1, max: 20000, default: 1000),
            ], required: ["path"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, m) = try wasm(args)
            let limit = try args.int("limit", default: 1000, min: 1, max: 20000)
            let exported = Set(m.exports.filter { $0.kind == "func" }.map(\.index))
            let funcs = m.functions.prefix(limit).map { f in
                WasmFunctionDTO(index: f.index, name: m.functionName(f.index), signature: m.type(ofFunction: f.index)?.description ?? "?",
                                offset: String(format: "0x%x", f.bodyOffset), size: f.bodySize, exported: exported.contains(f.index))
            }
            var out: [String: JSONValue] = [
                "version": .int(Int64(Int(m.version))),
                "sections": .from(m.sections),
                "types": .from(m.types.map(\.description)),
                "imports": .from(m.imports),
                "exports": .from(m.exports),
                "functions": .from(Array(funcs)),
                "function_count": .int(Int64(m.functions.count)),
                "imported_function_count": .int(Int64(m.importedFunctionCount)),
                "globals": .from(m.globals),
                "memories": .from(m.memories),
                "tables": .from(m.tables),
                "data": .from(Array(m.data.prefix(limit))),
            ]
            if let s = m.start { out["start"] = .string(m.functionName(s)) }
            if let n = m.moduleName { out["module_name"] = .string(n) }
            return ToolOutput(.object(out), summary: "wasm: \(m.functions.count) functions, \(m.imports.count) imports, \(m.exports.count) exports, \(m.data.count) data segments")
        },
        ToolSpec(
            name: "wasm_disassemble", title: "Disassemble WebAssembly function",
            description: "Decode one WebAssembly function body with See's native Wasm decoder: offset, bytes, block depth and instruction text (calls, globals and locals named).",
            inputSchema: Schema.object([
                "path": Schema.string("Absolute or ~-relative path to the .wasm module."),
                "function": Schema.string("Function name (names section or export), \"funcN\" or the function index."),
                "limit": Schema.integer("Maximum instructions.", min: 1, max: 100000, default: 2000),
            ], required: ["path", "function"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (file, m) = try wasm(args)
            let want = try args.string("function")
            guard let f = m.function(named: want) else {
                if let i = Int(want), i < m.importedFunctionCount { throw .invalidArgument(field: "function", message: "function \(i) is imported (\(m.functionName(i))); it has no body") }
                throw .notFound("no defined function '\(want)' (\(m.functions.count) functions; list them with wasm_info)")
            }
            let limit = try args.int("limit", default: 2000, min: 1, max: 100000)
            let insns = WasmDisassembler.disassemble(f, in: m, bytes: file.bytes)
            let shown = insns.prefix(limit)
            let out: [String: JSONValue] = [
                "index": .int(Int64(f.index)),
                "name": .string(m.functionName(f.index)),
                "signature": .string(m.type(ofFunction: f.index)?.description ?? "?"),
                "locals": .from(f.locals.map { "\($0.count) x \($0.type)" }),
                "instruction_count": .int(Int64(insns.count)),
                "truncated": .bool(insns.count > limit),
                "instructions": .from(shown.map { i in
                    ["offset": JSONValue.string(String(format: "0x%x", i.offset)), "depth": .int(Int64(i.depth)), "text": .string(i.text),
                     "bytes": .string(i.bytes.map { String(format: "%02x", $0) }.joined())]
                }),
            ]
            return ToolOutput(.object(out), summary: "\(m.functionName(f.index)): \(insns.count) instructions")
        },
    ]
}
