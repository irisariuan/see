import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeEmulator
import SeePatch
import SeeTypes
import Foundation

/// Emulator workflows: string decryption over call sites and memory dumping for unpacking.
enum EmulatorWorkflowTools {
    static func resolve(_ s: Session, _ text: String, field: String) throws(SeeError) -> Address {
        if let a = s.program.resolve(text) { return a }
        if let imp = s.image.imports.first(where: { $0.site == .stub && ($0.name == text || $0.name == "_" + text) }) { return imp.address }
        throw .invalidArgument(field: field, message: "'\(text)' is neither an address nor a known symbol")
    }

    static func hooks(_ args: ToolArguments, _ s: Session, into o: inout EmulatorOptions) throws(SeeError) {
        for h in args.raw["call_hooks"]?.arrayValue ?? [] {
            guard let at = h["address"]?.stringValue, let action = h["action"]?.stringValue else {
                throw .invalidArgument(field: "call_hooks", message: "each hook needs address and action")
            }
            let a = try resolve(s, at, field: "call_hooks")
            switch action {
            case "skip": o.callHooks[a] = .skip(returnValue: h["return_value"] == nil ? nil : try EmulatorTools.parseValue(h["return_value"], field: "call_hooks.return_value"))
            case "step_into": o.callHooks[a] = .stepInto
            default: throw .invalidArgument(field: "call_hooks.action", message: "skip or step_into")
            }
        }
    }

    static let hooksSchema = Schema.array("Per-target call overrides.", items: Schema.object([
        "address": Schema.string("Call target address or name."),
        "action": Schema.enumeration("skip or step_into.", ["skip", "step_into"]),
        "return_value": EmulatorTools.valueSchema,
    ], required: ["address", "action"]), maxItems: 256)

    /// Escape a decrypted string for a one-line comment.
    static func quoted(_ s: String) -> String {
        var out = "\""
        for c in s.unicodeScalars.prefix(512) {
            switch c {
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            default: out.unicodeScalars.append(c)
            }
        }
        return out + (s.unicodeScalars.count > 512 ? "…\"" : "\"")
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "emulate_decrypt_strings", title: "Decrypt strings by emulation",
            description: """
            Run a string-decryption function once per call site with the arguments that site passes, and record the plaintext. For each site the arguments are recovered by emulating up to the call, trying in order: the containing function from its start stepping into its calls (helpers that build keys or buffers run, imports are modelled), the same with every call skipped, the call's basic block, and each caller of the containing function stepping into it (arguments forwarded from the caller); the first attempt that yields printable text wins. Then the call is executed into the decryptor until it returns. The plaintext is read from the return value (a pointer) or from an argument buffer that changed (`output`: auto, return, or arg0…argN). The library model is on by default (malloc'd output buffers work).
            `annotate`: comment (default; a comment at each call site: decrypted: "…"), define (when the plaintext was decrypted in place in the image, patch the image bytes with it and define a string there; otherwise comment), both, or none (report only). Edits are undoable. Sites default to every call/jump xref to the decryptor (max_sites).
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "decryptor": Schema.string("The decryption function (address or name)."),
                "call_sites": Schema.array("Call sites to process (default: every call to the decryptor).", items: Schema.string("Address of a call instruction."), maxItems: 4096),
                "output": Schema.string("Where the plaintext is: auto (default), return, or argN (0-based argument pointing at the output buffer)."),
                "annotate": Schema.enumeration("How results are written back.", ["comment", "define", "both", "none"]),
                "argument_count": Schema.integer("Arguments recovered per call site.", min: 1, max: 16, default: 4),
                "max_length": Schema.integer("Longest plaintext read, in bytes.", min: 1, max: 1 << 16, default: 4096),
                "max_steps": Schema.integer("Instruction budget per site, for the prelude and for the decryptor each.", min: 1, max: 10_000_000, default: 200_000),
                "max_sites": Schema.integer("Most call sites processed when call_sites is not given.", min: 1, max: 4096, default: 512),
                "call_policy": Schema.enumeration("Calls made by the decryptor without a hook.", CallPolicy.allCases.map(\.rawValue)),
                "call_hooks": hooksSchema,
                "calling_convention": Schema.string("Calling convention (see list_calling_conventions)."),
                "lenient_memory": Schema.boolean("Treat unmapped memory as zero-filled.", default: true),
            ].merging(EmulatorTools.osSchema(modelDefault: true)) { a, _ in a }, required: ["binary_id", "decryptor"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let decryptor = try resolve(s, try args.string("decryptor"), field: "decryptor")
            var o = StringDecryptionOptions()
            switch args.optionalString("output") ?? "auto" {
            case "auto": o.output = .auto
            case "return": o.output = .returnValue
            case let t where t.hasPrefix("arg") && Int(t.dropFirst(3)) != nil: o.output = .argument(Int(t.dropFirst(3))!)
            default: throw .invalidArgument(field: "output", message: "auto, return or argN (e.g. arg1)")
            }
            o.argumentCount = try args.int("argument_count", default: 4, min: 1, max: 16)
            o.maxLength = try args.int("max_length", default: 4096, min: 1, max: 1 << 16)
            o.maxSteps = try args.int("max_steps", default: 200_000, min: 1, max: 10_000_000)
            var eo = o.emulator
            try EmulatorTools.applyOS(args, &eo, modelDefault: true)
            eo.lenientMemory = args.bool("lenient_memory", default: true)
            eo.callingConvention = args.optionalString("calling_convention")
            if let cp = args.optionalString("call_policy") {
                guard let v = CallPolicy(rawValue: cp) else { throw .invalidArgument(field: "call_policy", message: "one of \(CallPolicy.allCases.map(\.rawValue))") }
                eo.callPolicy = v
            }
            try hooks(args, s, into: &eo)
            o.emulator = eo
            let annotate = args.optionalString("annotate") ?? "comment"
            guard ["comment", "define", "both", "none"].contains(annotate) else { throw .invalidArgument(field: "annotate", message: "comment, define, both or none") }

            var sites: [Address] = []
            if let list = args.raw["call_sites"]?.arrayValue {
                for v in list {
                    guard let t = v.stringValue else { throw .invalidArgument(field: "call_sites", message: "expected strings") }
                    sites.append(try resolve(s, t, field: "call_sites"))
                }
            } else {
                let maxSites = try args.int("max_sites", default: 512, min: 1, max: 4096)
                sites = Array(Set(p.xrefs(to: decryptor).filter { $0.kind == .call || $0.kind == .jump }.map(\.from)).sorted().prefix(maxSites))
            }
            guard !sites.isEmpty else { throw .notFound("no calls to \(p.label(for: decryptor)) (pass call_sites)") }

            let results = try EmulatorWorkflows.decryptStrings(program: p, decryptor: decryptor, sites: sites, options: o)
            var items: [JSONValue] = []
            var written = 0, defined = 0
            for r in results {
                var item: [String: JSONValue] = [
                    "site": .string(r.site.hex),
                    "function": r.function.map { .string(p.label(for: $0)) } ?? .null,
                    "arguments": .array(r.arguments.map { .string($0.hex) }),
                    "steps": .int(Int64(r.steps)),
                ]
                if let src = r.source { item["source"] = .string(src) }
                if let ptr = r.pointer { item["pointer"] = .string(ptr.hex); item["in_image"] = .bool(r.inImage) }
                if let t = r.text { item["text"] = .string(t); item["encoding"] = .string(r.encoding ?? "utf8") }
                else if !r.bytes.isEmpty { item["hex"] = .string(EmulatorTools.hex(Array(r.bytes.prefix(256)))) }
                if let e = r.error { item["error"] = .string(e) }
                if let t = r.text, annotate != "none" {
                    var didDefine = false
                    if annotate == "define" || annotate == "both", r.inImage, let ptr = r.pointer {
                        let term = [UInt8](repeating: 0, count: r.encoding == "utf16" ? 2 : 1)
                        do {
                            let newBytes = r.bytes + term
                            if p.image.bytes(at: ptr, count: newBytes.count).map(Array.init) != newBytes {
                                let plan = try Patcher.plan(bytes: newBytes, at: ptr, in: p, fillToBoundary: false)
                                _ = try Patcher.apply(plan, to: p)
                            }
                            let d = DataItems.forProgram(p)
                            _ = try d.define(try d.parse(r.encoding == "utf16" ? "utf16" : "string", at: ptr), at: ptr)
                            didDefine = true
                            defined += 1
                            item["defined"] = .bool(true)
                        } catch {
                            item["define_error"] = .string("\(error)")
                        }
                    }
                    if annotate == "comment" || annotate == "both" || (annotate == "define" && !didDefine) {
                        ListingAnnotationEditor.setComment(p, at: r.site, kind: .regular, text: "decrypted: " + quoted(t))
                        written += 1
                        item["commented"] = .bool(true)
                    }
                }
                items.append(.object(item))
            }
            let ok = results.filter { $0.text != nil }.count
            return ToolOutput(["decryptor": .string(p.label(for: decryptor)), "sites": .int(Int64(sites.count)), "decrypted": .int(Int64(ok)),
                               "comments_written": .int(Int64(written)), "strings_defined": .int(Int64(defined)), "results": .array(items)],
                              summary: "decrypted \(ok)/\(sites.count) strings via \(p.label(for: decryptor))", untrusted: true)
        },
        ToolSpec(
            name: "emulate_dump", title: "Emulate and dump memory",
            description: """
            Unpacking: run from an address (default: the entry point) until an OEP condition and export the memory the program wrote. Stop conditions: `stop_at` addresses (a known OEP), `stop_on_written_code` (default true: stop before executing bytes written during the run, the classic jump to unpacked code), or max_steps. The library model and decode-from-memory are on, so VirtualAlloc/mmap'd buffers and self-modifying stubs work; set `syscalls` for raw syscall stubs.
            Written ranges (stack excluded unless include_stack) are grouped into page-aligned regions (page_aligned=false keeps exact ranges). Export: `add_blocks` adds each region outside the current memory map as a new initialised memory block (r-x when the final PC is inside it, else rw-) patches regions inside file-backed image memory with the bytes that changed, and moves written bytes with no file backing (BSS, zero-fill) into a block of their own split out of the containing block (replaced_blocks); `output_dir` writes one .bin file per region plus manifest.json (load them with load_file_at). Without either, regions are only reported (hex preview). Reports the OEP (where execution stopped) so you can define a function there.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "address": Schema.string("Start address or name (default: the entry point)."),
                "arguments": Schema.array("Integer arguments in ABI order.", items: EmulatorTools.valueSchema, maxItems: 16),
                "stop_at": Schema.array("Stop before executing any of these addresses (an OEP).", items: Schema.string("Address or name."), maxItems: 256),
                "stop_on_written_code": Schema.boolean("Stop before executing written bytes.", default: true),
                "max_steps": Schema.integer("Maximum instructions.", min: 1, max: 200_000_000, default: 5_000_000),
                "call_policy": Schema.enumeration("Calls without a hook.", CallPolicy.allCases.map(\.rawValue)),
                "call_hooks": hooksSchema,
                "calling_convention": Schema.string("Calling convention (see list_calling_conventions)."),
                "lenient_memory": Schema.boolean("Treat unmapped memory as zero-filled.", default: false),
                "include_stack": Schema.boolean("Dump written stack memory too.", default: false),
                "page_aligned": Schema.boolean("Group written ranges into whole pages.", default: true),
                "add_blocks": Schema.boolean("Add the regions to the memory map (new blocks / image patches). Undoable.", default: false),
                "output_dir": Schema.string("Directory to write region files and manifest.json into (created if needed)."),
                "reanalyze": Schema.boolean("Analyse added blocks afterwards.", default: true),
                "preview_bytes": Schema.integer("Hex bytes shown per region.", min: 0, max: 4096, default: 64),
            ].merging(EmulatorTools.osSchema(modelDefault: true)) { a, _ in a }, required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let start: Address
            if let t = args.optionalString("address") { start = try resolve(s, t, field: "address") }
            else if let e = s.image.entryPoints.first?.address { start = e }
            else { throw .invalidArgument(field: "address", message: "the binary has no entry point; pass address") }
            var o = EmulatorOptions()
            o.maxSteps = try args.int("max_steps", default: 5_000_000, min: 1, max: 200_000_000)
            o.stopOnWrittenCode = args.bool("stop_on_written_code", default: true)
            o.lenientMemory = args.bool("lenient_memory", default: false)
            o.callingConvention = args.optionalString("calling_convention")
            o.maxMemoryReportBytes = 0
            try EmulatorTools.applyOS(args, &o, modelDefault: true)
            if let cp = args.optionalString("call_policy") {
                guard let v = CallPolicy(rawValue: cp) else { throw .invalidArgument(field: "call_policy", message: "one of \(CallPolicy.allCases.map(\.rawValue))") }
                o.callPolicy = v
            }
            for t in args.raw["stop_at"]?.arrayValue ?? [] {
                guard let str = t.stringValue else { throw .invalidArgument(field: "stop_at", message: "expected strings") }
                o.stopAddresses.insert(try resolve(s, str, field: "stop_at"))
            }
            try hooks(args, s, into: &o)
            let arguments = try (args.raw["arguments"]?.arrayValue ?? []).map { v throws(SeeError) in try EmulatorTools.parseValue(v, field: "arguments") }
            let d = try EmulatorWorkflows.dump(program: p, start: start, options: o, arguments: arguments,
                                               pageAligned: args.bool("page_aligned", default: true),
                                               includeStack: args.bool("include_stack", default: false))
            let preview = try args.int("preview_bytes", default: 64, min: 0, max: 4096)
            var out: [String: JSONValue] = [
                "start": .string(start.hex),
                "stop_reason": EmulatorTools.json(d.run.stop),
                "steps": .int(Int64(d.run.steps)),
                "final_pc": .string(d.run.finalPC.hex),
                "oep": d.oep.map { .string($0.hex) } ?? .null,
                "regions": .array(d.regions.map {
                    ["address": .string($0.address.hex), "end": .string($0.end.hex), "size": .int(Int64($0.bytes.count)),
                     "kind": .string($0.kind.rawValue), "written_bytes": .int(Int64($0.writtenBytes)),
                     "contains_final_pc": .bool($0.containsFinalPC), "preview": .string(EmulatorTools.hex(Array($0.bytes.prefix(preview))))]
                }),
            ]
            out.merge(EmulatorTools.osJSON(d.run)) { a, _ in a }

            if let dir = args.optionalString("output_dir") {
                let url = URL(fileURLWithPath: (dir as NSString).expandingTildeInPath, isDirectory: true)
                do {
                    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
                    var manifest: [JSONValue] = []
                    for r in d.regions {
                        let name = "region_\(String(r.address, radix: 16)).bin"
                        try Data(r.bytes).write(to: url.appendingPathComponent(name))
                        manifest.append(["file": .string(name), "address": .string(r.address.hex), "size": .int(Int64(r.bytes.count)),
                                         "kind": .string(r.kind.rawValue), "contains_final_pc": .bool(r.containsFinalPC)])
                    }
                    let m: JSONValue = ["language": .string(s.image.languageID),
                                        "start": .string(start.hex), "oep": d.oep.map { .string($0.hex) } ?? .null,
                                        "stop_reason": .string(d.run.stop.code), "regions": .array(manifest)]
                    try Data(m.jsonString(pretty: true).utf8).write(to: url.appendingPathComponent("manifest.json"))
                    out["output_dir"] = .string(url.path)
                } catch {
                    throw .io("cannot write dump to \(url.path): \(error.localizedDescription)")
                }
            }

            if args.bool("add_blocks", default: false) {
                var map = s.image.memoryMap
                var added: [JSONValue] = []
                var patched: [JSONValue] = []
                var skipped: [JSONValue] = []
                var replaced: [JSONValue] = []
                for r in d.regions where r.kind != .stack {
                    let range = r.address..<r.end
                    if !map.blocks.contains(where: { $0.overlay == nil && $0.range.overlaps(range) }) {
                        let backing = s.image.registerBytesBacking(Data(r.bytes), origin: "emulate_dump")
                        let name = MemoryMapOps.uniqueName("emu_\(String(r.address, radix: 16))", in: map)
                        let (m, b) = try MemoryMapOps.add(to: map, image: s.image, name: name, start: r.address, size: UInt64(r.bytes.count),
                                                          permissions: r.containsFinalPC ? [.read, .execute] : [.read, .write],
                                                          source: .backing(backing, offset: 0),
                                                          comment: "written by emulation from \(start.hex) (\(d.run.stop.code))")
                        map = m
                        added.append(MemoryMapTools.blockJSON(b, map))
                        continue
                    }
                    // Inside the image: patch the bytes that differ, run by run. Runs that cannot be
                    // patched (BSS and other bytes with no file backing) get a block of their own.
                    var failed: [(Int, Int, String)] = []
                    var i = 0
                    while i < r.bytes.count {
                        let a = r.address + UInt64(i)
                        let old = { (k: Int) -> UInt8? in p.image.bytes(at: r.address + UInt64(k), count: 1)?.first }
                        let backed = old(i) != nil                    // nil: zero-filled, no file bytes
                        guard (old(i) ?? 0) != r.bytes[i] else { i += 1; continue }
                        var j = i + 1
                        while j < r.bytes.count, j - i < 65536, (old(j) != nil) == backed, (old(j) ?? 0) != r.bytes[j] { j += 1 }
                        if !backed { failed.append((i, j, "no file bytes to patch")); i = j; continue }
                        do {
                            let plan = try Patcher.plan(bytes: Array(r.bytes[i..<j]), at: a, in: p, fillToBoundary: false)
                            _ = try Patcher.apply(plan, to: p)
                            patched.append(["address": .string(a.hex), "size": .int(Int64(j - i))])
                        } catch {
                            failed.append((i, j, "\(error)"))
                        }
                        i = j
                    }
                    guard let first = failed.first, let last = failed.last else { continue }
                    let page = UInt64(0x1000)
                    var lo = max((r.address + UInt64(first.0)) & ~(page - 1), r.address)
                    var hi = min((r.address + UInt64(last.1) + page - 1) & ~(page - 1), r.end)
                    guard let b = map.blocks.first(where: { $0.overlay == nil && $0.range.contains(lo) }) else {
                        for f in failed {
                            skipped.append(["address": .string((r.address + UInt64(f.0)).hex), "size": .int(Int64(f.1 - f.0)), "reason": .string(f.2)])
                        }
                        continue
                    }
                    lo = max(lo, b.start)
                    hi = min(hi, b.end)
                    var m = map
                    if lo > b.start { m = try MemoryMapOps.split(m, block: b.id, at: lo, name: MemoryMapOps.uniqueName("emu_\(String(lo, radix: 16))", in: m)) }
                    guard let mid = m.blocks.first(where: { $0.overlay == nil && $0.start == lo }) else { continue }
                    if hi < mid.end { m = try MemoryMapOps.split(m, block: mid.id, at: hi) }
                    let backing = s.image.registerBytesBacking(Data(r.bytes[Int(lo - r.address)..<Int(hi - r.address)]), origin: "emulate_dump")
                    guard let k = m.blocks.firstIndex(where: { $0.id == mid.id }) else { continue }
                    if !m.backings.contains(where: { $0.id == backing.id }) { m.backings.append(backing) }
                    m.blocks[k].backing = backing.id
                    m.blocks[k].backingOffset = 0
                    m.blocks[k].initializedSize = hi - lo
                    m.blocks[k].comment = "written by emulation from \(start.hex) (\(d.run.stop.code)); was \(b.name)"
                    map = m
                    replaced.append(MemoryMapTools.blockJSON(m.blocks[k], m))
                }
                if !added.isEmpty || !replaced.isEmpty {
                    let c = try await MemoryMapTools.commit(s, map, reanalyze: args.bool("reanalyze", default: true))
                    out["memory_map"] = .object(c)
                }
                out["added_blocks"] = .array(added)
                out["patched"] = .array(patched)
                if !replaced.isEmpty { out["replaced_blocks"] = .array(replaced) }
                if !skipped.isEmpty { out["not_patched"] = .array(skipped) }
            }
            let oep = d.oep.map { " oep \($0.hex)" } ?? ""
            return ToolOutput(.object(out), summary: "\(d.run.stop.code) after \(d.run.steps) steps\(oep); \(d.regions.count) written regions",
                              untrusted: true)
        },
    ]
}
