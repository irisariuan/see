import SeeCore
import SeeLoaders
import SeeAnalysis
import Foundation

/// The editable memory map (Ghidra's Memory Map, IDA's Segments): list, add, edit, split,
/// merge and delete blocks, load another file into the address space, and import a CMSIS-SVD
/// peripheral map. Every edit is one undo step, persisted with the project; analysis of the
/// changed range runs afterwards unless `reanalyze` is false.
enum MemoryMapTools {
    static func blockJSON(_ b: MemoryBlock, _ map: MemoryMap) -> JSONValue {
        var o: [String: JSONValue] = [
            "id": .string(b.id), "name": .string(b.name),
            "start": .string(b.start.hex), "end": .string(b.end.hex), "size": .int(Int64(bitPattern: b.size)),
            "permissions": .string(b.permissions.description), "volatile": .bool(b.isVolatile),
            "kind": .string(b.kindDescription),
        ]
        if let ov = b.overlay {
            o["overlay_of"] = .string(ov.hex)
            o["overlay_end"] = .string((ov + b.size).hex)
        }
        if let backing = map.backing(b.backing) {
            var src: [String: JSONValue] = ["type": .string(backing.kind.rawValue), "offset": .string(b.backingOffset.hex),
                                            "initialized_size": .int(Int64(bitPattern: b.initializedSize))]
            if let origin = backing.origin { src["origin"] = .string(origin) }
            if backing.kind == .fill { src["fill"] = .string("0x" + String(backing.fill, radix: 16)) }
            o["source"] = .object(src)
        }
        if !b.context.isEmpty { o["context"] = .object(b.context.mapValues { .int(Int64($0)) }) }
        if let c = b.comment { o["comment"] = .string(c) }
        if let la = b.loaderAddress { o["loader_address"] = .string(la.hex) }
        return .object(o)
    }

    /// A block by id, name, or an address inside it.
    static func block(_ args: ToolArguments, _ s: Session, key: String = "block") throws(SeeError) -> MemoryBlock {
        let text = try args.string(key)
        let map = s.image.memoryMap
        if let b = map.block(id: text) ?? map.block(named: text) { return b }
        if let a = AddressParser.parse(text) ?? s.program.resolve(text), let b = map.block(containing: a) { return b }
        throw .notFound("no memory block \(text) (use a block id, name or an address inside it; see list_memory_blocks)")
    }

    static func permissions(_ text: String?, default d: Protection) throws(SeeError) -> Protection {
        guard let t = text?.lowercased() else { return d }
        var p: Protection = []
        for c in t {
            switch c {
            case "r": p.insert(.read)
            case "w": p.insert(.write)
            case "x": p.insert(.execute)
            case "-": break
            default: throw .invalidArgument(field: "permissions", message: "use letters r, w, x (e.g. \"r-x\")")
            }
        }
        return p
    }

    static func context(_ args: ToolArguments) throws(SeeError) -> [String: UInt32]? {
        guard let raw = args.raw["context"] else { return nil }
        guard let obj = raw.objectValue else { throw .invalidArgument(field: "context", message: "an object of SLEIGH context variable → value, e.g. {\"TMode\": 1}") }
        var out: [String: UInt32] = [:]
        for (k, v) in obj {
            guard let n = v.intValue, n >= 0, n <= Int64(UInt32.max) else { throw .invalidArgument(field: "context", message: "\(k) needs a non-negative integer") }
            out[k] = UInt32(n)
        }
        return out
    }

    /// Apply a new map, then (optionally) re-analyse what changed and wait briefly for it.
    static func commit(_ s: Session, _ map: MemoryMap, reanalyze: Bool) async throws(SeeError) -> [String: JSONValue] {
        let old = s.image.memoryMap
        try s.program.setMemoryMap(map)
        let changed = Program.changedRanges(from: old, to: map).filter { r in map.blocks.contains { $0.range.overlaps(r) } }
        var out: [String: JSONValue] = ["changed": .array(changed.map { .string("\($0.lowerBound.hex)-\($0.upperBound.hex)") })]
        if reanalyze, !changed.isEmpty {
            let report = await s.reanalyze(scope: .ranges(changed)).value
            out["reanalysis"] = .from(report.changes)
        }
        return out
    }

    static let reanalyzeArg = Schema.boolean("Re-analyse the changed address range afterwards.", default: true)

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "list_memory_blocks", title: "List memory blocks",
            description: """
            The memory map (Ghidra Memory Map / IDA segments): every block in address order with its range, \
            permissions (rwx), volatile (MMIO) flag, kind (initialized, uninitialized, partial), where its bytes \
            come from (the loaded file, another file, a fill byte), overlay origin, SLEIGH context values and \
            comment. edited is true once the map differs from what the loader produced.
            """,
            inputSchema: Schema.object(["binary_id": Schema.binaryID], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let map = s.image.memoryMap
            return ToolOutput(["edited": .bool(s.image.isMemoryMapEdited), "language": .string(s.image.languageID),
                               "blocks": .array(map.blocks.map { blockJSON($0, map) })],
                              summary: "\(map.blocks.count) memory blocks", untrusted: true)
        },
        ToolSpec(
            name: "add_memory_block", title: "Add memory block",
            description: """
            Add a block to the memory map. source: "uninitialized" (default; RAM, BSS, MMIO), "fill" (every byte \
            fill_value), "file_range" (bytes of the loaded file from file_offset) or "file" (bytes of another \
            file at path, from file_offset; kept in the project). volatile marks memory-mapped I/O (the decompiler \
            keeps every access). overlay places the block in its own address space at address (a bank sharing \
            addresses with other memory): its bytes get a window of free address space, reported as start, with \
            overlay_of = address. context sets SLEIGH context variables over the block, e.g. {"TMode": 1} for a \
            Thumb region on ARM. Blocks may not overlap (except overlays). Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "name": Schema.string("Block name (unique)."),
                "address": Schema.string("Start address (hex)."),
                "size": Schema.integer("Size in bytes (default: the source's length for file sources).", min: 1),
                "source": Schema.enumeration("Where the bytes come from.", ["uninitialized", "fill", "file_range", "file"]),
                "fill_value": Schema.integer("Byte for source fill.", min: 0, max: 255, default: 0),
                "file_offset": Schema.string("Offset into the loaded file (file_range) or the other file (file); hex or decimal with #."),
                "path": Schema.string("Other file (source file)."),
                "permissions": Schema.string("r, w, x letters, e.g. \"rw-\" (default rw- for uninitialized/fill, r-x for file sources)."),
                "volatile": Schema.boolean("Memory-mapped I/O.", default: false),
                "overlay": Schema.boolean("Own address space (bank).", default: false),
                "context": ["type": "object", "description": "SLEIGH context variable → value over the block (e.g. {\"TMode\": 1})."],
                "comment": Schema.string("Comment."),
                "reanalyze": reanalyzeArg,
            ], required: ["binary_id", "name", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let image = s.image
            guard let start = AddressParser.parse(try args.string("address")) else { throw .invalidArgument(field: "address", message: "expected a hex address") }
            let offset = args.optionalString("file_offset").map { AddressParser.parse($0) } ?? 0
            guard let offset else { throw .invalidArgument(field: "file_offset", message: "expected a hex offset") }
            let kind = args.optionalString("source") ?? "uninitialized"
            let source: MemoryMapOps.Source
            var defaultSize: UInt64?
            var defaultPerms: Protection = [.read, .write]
            switch kind {
            case "uninitialized": source = .uninitialized
            case "fill": source = .fill(UInt8(try args.int("fill_value", default: 0, min: 0, max: 255)))
            case "file_range":
                source = .imageRange(offset: offset)
                defaultSize = UInt64(image.sliceSize) > offset ? UInt64(image.sliceSize) - offset : nil
                defaultPerms = [.read, .execute]
            case "file":
                let backing = try loadBacking(try args.string("path"), image: image)
                source = .backing(backing, offset: offset)
                defaultSize = backing.length > offset ? backing.length - offset : nil
                defaultPerms = [.read, .execute]
            default: throw .invalidArgument(field: "source", message: "uninitialized, fill, file_range or file")
            }
            let size: UInt64
            if args.raw["size"] != nil { size = UInt64(try args.int("size", default: 1, min: 1)) }
            else if let d = defaultSize { size = d }
            else { throw .invalidArgument(field: "size", message: "size is required for this source") }
            let (map, block) = try MemoryMapOps.add(to: image.memoryMap, image: image, name: try args.string("name"), start: start, size: size,
                                                    permissions: try permissions(args.optionalString("permissions"), default: defaultPerms),
                                                    source: source, isVolatile: args.bool("volatile", default: false),
                                                    overlay: args.bool("overlay", default: false), context: try context(args) ?? [:],
                                                    comment: args.optionalString("comment"))
            var out = try await commit(s, map, reanalyze: args.bool("reanalyze", default: kind != "uninitialized"))
            out["block"] = blockJSON(block, map)
            return ToolOutput(.object(out), summary: "added \(block.name) at \(block.start.hex)–\(block.end.hex)")
        },
        ToolSpec(
            name: "edit_memory_block", title: "Edit memory block",
            description: """
            Change a block (by id, name or an address inside it): rename (name), move/rebase it (address: its new \
            start; the bytes and loader sections move with it, analysis at the old range is dropped), permissions, \
            volatile, overlay (true moves it into its own address space, false back to its origin), context \
            (replaces the SLEIGH context values; {} clears them) and comment. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "block": Schema.string("Block id, name, or an address inside it."),
                "name": Schema.string("New name."),
                "address": Schema.string("New start address (move/rebase)."),
                "permissions": Schema.string("r, w, x letters."),
                "volatile": Schema.boolean("Memory-mapped I/O."),
                "overlay": Schema.boolean("Own address space."),
                "context": ["type": "object", "description": "SLEIGH context variable → value (replaces; {} clears)."],
                "comment": Schema.string("Comment (empty clears)."),
                "reanalyze": reanalyzeArg,
            ], required: ["binary_id", "block"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let old = try block(args, s)
            var map = s.image.memoryMap
            guard let i = map.blocks.firstIndex(where: { $0.id == old.id }) else { throw .notFound("block vanished") }
            var b = old
            if let n = args.optionalString("name") { b.name = n }
            if let p = args.optionalString("permissions") { b.permissions = try permissions(p, default: b.permissions) }
            if args.raw["volatile"] != nil { b.isVolatile = args.bool("volatile", default: b.isVolatile) }
            if let c = try context(args) { b.context = c }
            if args.raw["comment"] != nil { b.comment = args.raw["comment"]?.stringValue.flatMap { $0.isEmpty ? nil : $0 } }
            if let text = args.optionalString("address") {
                guard let a = AddressParser.parse(text) else { throw .invalidArgument(field: "address", message: "expected a hex address") }
                if b.isOverlay { b.overlay = a } else { b.start = a }
            }
            if args.raw["overlay"] != nil {
                let want = args.bool("overlay", default: b.isOverlay)
                if want, !b.isOverlay {
                    var others = map
                    others.blocks.remove(at: i)
                    b.overlay = b.start
                    b.start = try freeWindow(s.image, others, size: b.size)
                } else if !want, let origin = b.overlay {
                    b.start = origin
                    b.overlay = nil
                }
            }
            map.blocks[i] = b
            var out = try await commit(s, map, reanalyze: args.bool("reanalyze", default: true))
            out["block"] = blockJSON(b, s.image.memoryMap)
            return ToolOutput(.object(out), summary: "edited \(b.name)")
        },
        ToolSpec(
            name: "split_memory_block", title: "Split memory block",
            description: "Split a block at an address strictly inside it. The second half is named name (default <block>.split). Undoable.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "block": Schema.string("Block id, name, or an address inside it (default: the block containing address)."),
                "address": Schema.string("Where the second block starts."),
                "name": Schema.string("Name of the second block."),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            guard let a = AddressParser.parse(try args.string("address")) else { throw .invalidArgument(field: "address", message: "expected a hex address") }
            let b: MemoryBlock
            if args.raw["block"] != nil { b = try block(args, s) }
            else if let found = s.image.memoryMap.block(containing: a) { b = found }
            else { throw .notFound("no block contains \(a.hex)") }
            let map = try MemoryMapOps.split(s.image.memoryMap, block: b.id, at: a, name: args.optionalString("name"))
            var out = try await commit(s, map, reanalyze: false)
            out["blocks"] = .array(map.blocks.filter { $0.id == b.id || $0.start == a }.map { blockJSON($0, map) })
            return ToolOutput(.object(out), summary: "split \(b.name) at \(a.hex)")
        },
        ToolSpec(
            name: "merge_memory_blocks", title: "Merge memory blocks",
            description: "Merge adjacent blocks (no gaps) into the first. Bytes from different sources are copied into the project. Undoable.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "blocks": Schema.array("Block ids, names or addresses (at least two).", items: Schema.string("block"), maxItems: 256),
            ], required: ["binary_id", "blocks"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            var ids: [String] = []
            for v in args.raw["blocks"]?.arrayValue ?? [] {
                guard let t = v.stringValue else { continue }
                ids.append(try block(ToolArguments(["block": .string(t)], workspace: args.workspace), s).id)
            }
            let map = try MemoryMapOps.merge(s.image.memoryMap, image: s.image, blocks: ids)
            var out = try await commit(s, map, reanalyze: false)
            if let merged = map.blocks.first(where: { ids.contains($0.id) }) { out["block"] = blockJSON(merged, map) }
            return ToolOutput(.object(out), summary: "merged \(ids.count) blocks")
        },
        ToolSpec(
            name: "delete_memory_block", title: "Delete memory block",
            description: "Remove a block from the memory map. Functions, strings and references inside it are dropped; undo brings the block and them back.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "block": Schema.string("Block id, name, or an address inside it."),
            ], required: ["binary_id", "block"]),
            annotations: .init(readOnly: false, destructive: true, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let b = try block(args, s)
            var map = s.image.memoryMap
            map.blocks.removeAll { $0.id == b.id }
            map.pruneBackings()
            let out = try await commit(s, map, reanalyze: false)
            return ToolOutput(.object(out), summary: "deleted \(b.name) (\(b.start.hex)–\(b.end.hex))")
        },
        ToolSpec(
            name: "load_file_at", title: "Load file at address",
            description: """
            Load another file's bytes into this program's address space (bootloader + application, ROM + RAM \
            dump): a new initialised block at address, from offset/length of the file (default: all of it). \
            The bytes are kept in the project, so the file is not needed again. overlay puts it in its own \
            address space. Analysis of the new block runs afterwards unless reanalyze is false. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "path": Schema.string("File to load."),
                "address": Schema.string("Load address (hex)."),
                "name": Schema.string("Block name (default: the file name)."),
                "offset": Schema.string("First byte of the file to load (hex)."),
                "length": Schema.integer("Bytes to load (default: to the end of the file).", min: 1),
                "size": Schema.integer("Block size, if larger than length (the rest is uninitialised).", min: 1),
                "permissions": Schema.string("r, w, x letters (default r-x)."),
                "overlay": Schema.boolean("Own address space.", default: false),
                "reanalyze": reanalyzeArg,
            ], required: ["binary_id", "path", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let path = try args.string("path")
            guard let start = AddressParser.parse(try args.string("address")) else { throw .invalidArgument(field: "address", message: "expected a hex address") }
            let offset = args.optionalString("offset").map { AddressParser.parse($0) } ?? 0
            guard let offset else { throw .invalidArgument(field: "offset", message: "expected a hex offset") }
            let length = args.raw["length"] == nil ? nil : UInt64(try args.int("length", default: 1, min: 1))
            let backing = try loadBacking(path, image: s.image, offset: offset, length: length)
            let size = args.raw["size"] == nil ? backing.length : max(backing.length, UInt64(try args.int("size", default: 1, min: 1)))
            let name = MemoryMapOps.uniqueName(args.optionalString("name") ?? URL(fileURLWithPath: path).lastPathComponent, in: s.image.memoryMap)
            let (map, block) = try MemoryMapOps.add(to: s.image.memoryMap, image: s.image, name: name, start: start, size: size,
                                                    permissions: try permissions(args.optionalString("permissions"), default: [.read, .execute]),
                                                    source: .backing(backing, offset: 0), overlay: args.bool("overlay", default: false),
                                                    comment: "loaded from \(path)")
            var out = try await commit(s, map, reanalyze: args.bool("reanalyze", default: true))
            out["block"] = blockJSON(block, map)
            return ToolOutput(.object(out), summary: "loaded \(backing.length) bytes of \(URL(fileURLWithPath: path).lastPathComponent) at \(block.start.hex)")
        },
        ToolSpec(
            name: "import_svd", title: "Import SVD peripheral map",
            description: """
            Import a CMSIS-SVD file (the XML peripheral description of a microcontroller): a volatile, \
            uninitialised memory block per peripheral (where nothing is mapped yet), a struct type per peripheral \
            layout (registers as volatile fields, padding between them) applied at the peripheral's base, a label \
            per peripheral, and a comment per register listing its fields. register_labels also names every \
            register address. peripherals limits the import to those names. One undo step.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "path": Schema.string("SVD file."),
                "peripherals": Schema.array("Only these peripherals (names).", items: Schema.string("peripheral"), maxItems: 1024),
                "create_blocks": Schema.boolean("Create volatile memory blocks.", default: true),
                "create_types": Schema.boolean("Define and apply a struct per peripheral.", default: true),
                "register_labels": Schema.boolean("Label every register address.", default: false),
                "comments": Schema.boolean("Comment each register with its fields.", default: true),
            ], required: ["binary_id", "path"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let path = (try args.string("path") as NSString).expandingTildeInPath
            guard let data = FileManager.default.contents(atPath: path) else { throw .notFound("cannot read \(path)") }
            let device = try SVDParser.parse(data)
            var o = SVDImportOptions()
            o.createBlocks = args.bool("create_blocks", default: true)
            o.createTypes = args.bool("create_types", default: true)
            o.registerLabels = args.bool("register_labels", default: false)
            o.comments = args.bool("comments", default: true)
            o.peripherals = args.raw["peripherals"]?.arrayValue?.compactMap(\.stringValue) ?? []
            let r = try SVDImport.apply(device, to: s.program, options: o)
            return ToolOutput([
                "device": .string(r.device), "peripherals": .int(Int64(r.peripherals)),
                "blocks_created": .array(r.blocksCreated.map { .string($0) }), "types": .array(r.types.map { .string($0) }),
                "labels": .int(Int64(r.labels)), "comments": .int(Int64(r.comments)),
                "warnings": .array(r.warnings.prefix(100).map { .string($0) }),
            ], summary: "\(r.device): \(r.peripherals) peripherals, \(r.blocksCreated.count) blocks, \(r.types.count) types")
        },
    ]

    /// Read a file (or part of it) into a backing kept with the project.
    static func loadBacking(_ path: String, image: LoadedImage, offset: UInt64 = 0, length: UInt64? = nil) throws(SeeError) -> MemoryBacking {
        let full = (path as NSString).expandingTildeInPath
        guard let data = FileManager.default.contents(atPath: full) else { throw .notFound("cannot read \(full)") }
        guard offset < UInt64(data.count) else {
            throw .invalidArgument(field: "offset", message: "\(offset.hex) is past the end of \(full) (\(data.count) bytes)")
        }
        let end = length.map { min(UInt64(data.count), offset + $0) } ?? UInt64(data.count)
        guard end > offset else { throw .invalidArgument(field: "length", message: "nothing to load") }
        guard end - offset <= 1 << 30 else { throw .invalidArgument(field: "length", message: "at most 1 GiB can be loaded into the project") }
        let slice = data.subdata(in: Int(offset)..<Int(end))
        return image.registerBytesBacking(slice, origin: full)
    }

    /// Free address space for an overlay window, searched with the block itself out of the way.
    static func freeWindow(_ image: LoadedImage, _ others: MemoryMap, size: UInt64) throws(SeeError) -> Address {
        image.freeWindow(size: size, in: others)
    }
}
