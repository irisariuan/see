import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeTypes
@testable import SeeTools

/// The editable memory map: blocks over a raw image, loading files at addresses, overlays,
/// split/merge/move with undo, persistence, the tools, SVD import and volatile decompilation.
@Suite(.serialized) struct MemoryMapTests {
    static let base: Address = 0x0800_0000
    static let mmio: Address = 0x4002_0000

    /// ARM (A32): f() reads the same MMIO word twice and returns the sum; then filler.
    static func firmware() throws -> URL {
        var words: [UInt32] = [
            0xe300_3000, // movw r3, #0
            0xe344_3002, // movt r3, #0x4002      ; r3 = 0x40020000
            0xe593_0000, // ldr r0, [r3]
            0xe593_1000, // ldr r1, [r3]
            0xe080_0001, // add r0, r0, r1
            0xe12f_ff1e, // bx lr
        ]
        words += Array(repeating: 0xe1a0_0000, count: 58) // nop (mov r0, r0)
        return try write(words, name: "fw.bin")
    }

    /// A second image: mov r0, #2; bx lr.
    static func bootloader() throws -> URL { try write([0xe3a0_0002, 0xe12f_ff1e] + Array(repeating: 0, count: 6), name: "boot.bin") }

    static func write(_ words: [UInt32], name: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appending(path: "see-mm-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appending(path: name)
        try Data(words.flatMap { withUnsafeBytes(of: $0.littleEndian, Array.init) }).write(to: url)
        return url
    }

    static func program() throws -> Program {
        let url = try firmware()
        var o = LoadOptions(architecture: .arm, rawBase: base)
        o.member = nil
        let p = Program(id: "mm", image: try Loader.load(url: url, options: o), url: url)
        Analyzer(program: p).run()
        return p
    }

    static var svdURL: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "Examples/svd/SEEDEMO.svd")
    }

    // MARK: Model

    @Test func rawImageStartsWithLoaderMap() throws {
        let p = try Self.program()
        let map = p.image.memoryMap
        #expect(!p.image.isMemoryMapEdited)
        #expect(map.blocks.count == 1)
        let raw = try #require(map.blocks.first)
        #expect(raw.start == Self.base && raw.size == 256 && raw.backing == MemoryBacking.imageID && raw.kindDescription == "initialized")
        #expect(p.image.segments.map(\.name) == ["RAW"])
    }

    @Test func addedBlocksMapMemoryAndUndo() throws {
        let p = try Self.program()
        let image = p.image
        var (map, sram) = try MemoryMapOps.add(to: image.memoryMap, image: image, name: "SRAM", start: 0x2000_0000, size: 0x1000,
                                               permissions: [.read, .write], source: .uninitialized)
        let fill: MemoryBlock
        (map, fill) = try MemoryMapOps.add(to: map, image: image, name: "FLASHPAD", start: 0x0810_0000, size: 0x40,
                                           permissions: [.read], source: .fill(0xff))
        try p.setMemoryMap(map)
        #expect(image.isMemoryMapEdited)
        #expect(image.isMapped(0x2000_0800) && image.bytes(at: 0x2000_0000, count: 4) == nil, "uninitialised RAM has no bytes")
        #expect(image.bytes(at: fill.start, count: 4).map(Array.init) == [0xff, 0xff, 0xff, 0xff])
        #expect(image.segments.map(\.name) == ["RAW", "FLASHPAD", "SRAM"])
        #expect(image.section(containing: sram.start)?.kind == .zeroFill)
        #expect(image.section(containing: Self.base)?.kind == .code, "loader sections stay")
        #expect(image.regions.count == 3)
        // Overlapping blocks are refused.
        let (bad, _) = try MemoryMapOps.add(to: image.memoryMap, image: image, name: "X", start: 0x2000_0010, size: 4, permissions: [.read], source: .uninitialized)
        #expect(throws: SeeError.self) { try p.setMemoryMap(bad) }
        p.undo()
        #expect(!image.isMemoryMapEdited && !image.isMapped(0x2000_0000))
        p.redo()
        #expect(image.isMapped(0x2000_0000) && image.memoryMap.blocks.count == 3)
    }

    @Test func loadedFileDecodesAndPersists() throws {
        let p = try Self.program()
        let boot = try Self.bootloader()
        let data = try Data(contentsOf: boot)
        let backing = p.image.registerBytesBacking(data, origin: boot.path)
        let (map, _) = try MemoryMapOps.add(to: p.image.memoryMap, image: p.image, name: "boot", start: 0x0700_0000, size: backing.length,
                                            permissions: [.read, .execute], source: .backing(backing, offset: 0))
        let store = FileManager.default.temporaryDirectory.appending(path: "see-mm-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: store) }
        do {
            let s = try ProjectStore(url: store)
            s.attach(to: p)
            try p.setMemoryMap(map)
            s.flush()
        }
        let insn = try #require(p.instruction(at: 0x0700_0000))
        #expect(insn.mnemonic.lowercased() == "mov", "engines see the added memory: \(insn.mnemonic) \(insn.operands)")
        // A fresh load of the same file restores the block and its bytes from the project.
        let q = Program(id: "q", image: try Loader.load(url: p.url, options: LoadOptions(architecture: .arm, rawBase: Self.base)), url: p.url)
        try ProjectStore(url: store).load(into: q)
        #expect(q.image.memoryMap.block(named: "boot") != nil)
        #expect(q.image.bytes(at: 0x0700_0000, count: 4).map(Array.init) == [0x02, 0x00, 0xa0, 0xe3])
        #expect(q.instruction(at: 0x0700_0000)?.mnemonic.lowercased() == "mov")
    }

    @Test func overlayGetsItsOwnWindow() throws {
        let p = try Self.program()
        let backing = p.image.registerBytesBacking(try Data(contentsOf: try Self.bootloader()), origin: "bank1")
        let (map, bank) = try MemoryMapOps.add(to: p.image.memoryMap, image: p.image, name: "BANK1", start: Self.base, size: backing.length,
                                               permissions: [.read, .execute], source: .backing(backing, offset: 0), overlay: true)
        #expect(bank.overlay == Self.base && bank.start != Self.base)
        #expect(!(bank.start..<bank.end).overlaps(Self.base..<(Self.base + 256)))
        #expect(bank.end <= 1 << 32, "the window stays inside the 32-bit space")
        try p.setMemoryMap(map)
        // The base address still reads the main image; the window reads the bank.
        #expect(p.image.bytes(at: Self.base, count: 4).map(Array.init) == [0x00, 0x30, 0x00, 0xe3])
        #expect(p.image.bytes(at: bank.start, count: 4).map(Array.init) == [0x02, 0x00, 0xa0, 0xe3])
        #expect(p.instruction(at: bank.start)?.mnemonic.lowercased() == "mov")
    }

    @Test func splitMergeAndMoveAreUndoable() throws {
        let p = try Self.program()
        let image = p.image
        let raw = try #require(image.memoryMap.blocks.first)
        let before = Array(try #require(image.bytes(at: Self.base + 0x80, count: 8)))
        try p.setMemoryMap(try MemoryMapOps.split(image.memoryMap, block: raw.id, at: Self.base + 0x80, name: "HI"))
        #expect(image.memoryMap.blocks.map(\.name) == ["RAW", "HI"])
        #expect(Array(try #require(image.bytes(at: Self.base + 0x80, count: 8))) == before)
        #expect(image.memoryMap.block(named: "HI")?.backingOffset == 0x80)
        // Merging the halves gives back exactly the loader's block.
        try p.setMemoryMap(try MemoryMapOps.merge(image.memoryMap, image: image, blocks: image.memoryMap.blocks.map(\.id)))
        #expect(!image.isMemoryMapEdited)
        p.undo()
        #expect(image.memoryMap.blocks.count == 2)
        // Move HI: its bytes, patch and analysis follow; the old range is unmapped.
        try p.patch([0xaa], at: Self.base + 0x84)
        var m = image.memoryMap
        let i = try #require(m.blocks.firstIndex { $0.name == "HI" })
        m.blocks[i].start = 0x0900_0000
        try p.setMemoryMap(m)
        #expect(!image.isMapped(Self.base + 0x80))
        #expect(image.bytes(at: 0x0900_0004, count: 1).map(Array.init) == [0xaa])
        #expect(image.patches.first?.address == 0x0900_0004)
        #expect(image.section(containing: 0x0900_0000) != nil)
        p.undo()
        #expect(image.isMapped(Self.base + 0x80) && image.patches.first?.address == Self.base + 0x84)
        p.undo() // the patch
        p.undo() // the split
        #expect(!image.isMemoryMapEdited)
    }

    @Test func deletingDropsAnalysisAndUndoRestoresIt() throws {
        let p = try Self.program()
        #expect(p.function(at: Self.base) != nil)
        let raw = try #require(p.image.memoryMap.blocks.first)
        var m = p.image.memoryMap
        m.blocks.removeAll { $0.id == raw.id }
        try p.setMemoryMap(m)
        #expect(p.function(at: Self.base) == nil && !p.image.isMapped(Self.base))
        p.undo()
        #expect(p.function(at: Self.base) != nil && p.image.isMapped(Self.base))
    }

    @Test func blockContextSwitchesMode() throws {
        let p = try Self.program()
        // Thumb `movs r0, #1` (0x2001) decodes only with TMode = 1.
        let backing = p.image.registerBytesBacking(Data([0x01, 0x20, 0x70, 0x47]), origin: "thumb")
        let (map, _) = try MemoryMapOps.add(to: p.image.memoryMap, image: p.image, name: "T", start: 0x0a00_0000, size: 4,
                                            permissions: [.read, .execute], source: .backing(backing, offset: 0), context: ["TMode": 1])
        try p.setMemoryMap(map)
        let i = try #require(p.instruction(at: 0x0a00_0000))
        #expect(i.length == 2 && i.mnemonic.lowercased().hasPrefix("mov"), "\(i.mnemonic) \(i.operands)")
        var bad = p.image.memoryMap
        bad.blocks[bad.blocks.firstIndex { $0.name == "T" }!].context = ["NoSuchVariable": 1]
        #expect(throws: SeeError.self) { try p.setMemoryMap(bad) }
    }

    // MARK: SVD

    @Test func parsesSVD() throws {
        let d = try SVDParser.parse(try Data(contentsOf: Self.svdURL))
        #expect(d.name == "SEEDEMO")
        #expect(d.peripherals.map(\.name) == ["UART0", "GPIOA", "GPIOB"])
        let gpiob = try #require(d.peripherals.first { $0.name == "GPIOB" })
        #expect(gpiob.registers.count == 4 && gpiob.addressBlocks == [0..<0x400], "derived peripherals copy their base")
        let uart = try #require(d.peripherals.first { $0.name == "UART0" })
        #expect(uart.registers.map(\.name) == ["SR", "DR", "BRR0", "BRR1", "DMA_CR", "DMA_ADDR"])
        #expect(uart.registers.map(\.offset) == [0, 4, 8, 12, 0x20, 0x24])
        #expect(uart.registers[0].size == 16 && uart.registers[0].fields.map(\.name) == ["RXNE", "TXE"])
        let moder = try #require(d.peripherals.first { $0.name == "GPIOA" }?.registers.first)
        #expect(moder.fields.map { "\($0.name)@\($0.bitOffset)/\($0.bitWidth)" } == ["MODER0@0/2", "MODER1@2/2"])
        #expect(moder.resetValue == 0xa800_0000)
    }

    @Test func importsSVDAsOneUndoStep() throws {
        let p = try Self.program()
        let undoBefore = p.undoCount
        let r = try SVDImport.apply(try SVDParser.parse(try Data(contentsOf: Self.svdURL)), to: p)
        #expect(p.undoCount == undoBefore + 1, "one undo step")
        #expect(r.blocksCreated == ["UART0", "GPIOA"], "adjacent GPIO ports share one block: \(r.blocksCreated)")
        let gpio = try #require(p.image.memoryMap.block(named: "GPIOA"))
        #expect(gpio.isVolatile && gpio.start == 0x4002_0000 && gpio.size == 0x800 && !gpio.isInitialized)
        #expect(p.name(at: 0x4002_0400) == "GPIOB")
        #expect(p.comment(at: 0x4002_0010)?.contains("IDR0[0] Pin 0 input") == true)
        let items = DataItems.forProgram(p)
        #expect(items.item(at: 0x4002_0000)?.size == 0x400)
        #expect(items.item(at: 0x4002_0400)?.size == 0x400, "GPIOB shares GPIOA's struct")
        let archive = TypeArchive.forProgram(p)
        #expect(archive.definition(named: "GPIOA_Type") != nil && archive.definition(named: "UART0_Type") != nil)
        p.undo()
        #expect(p.image.memoryMap.block(named: "GPIOA") == nil && p.name(at: 0x4002_0000) == nil)
        #expect(items.item(at: 0x4002_0000) == nil)
        p.redo()
        #expect(p.image.memoryMap.block(named: "UART0") != nil && p.name(at: 0x4001_1000) == "UART0")
    }

    // MARK: Tools and decompiler

    @Test func toolsEditTheMapAndVolatileReadsSurvive() async throws {
        let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await r.call("open_binary", arguments: ["path": .string(try Self.firmware().path), "language": "arm",
                                                               "base": .string(Self.base.hex), "wait_seconds": 60])
        let id = JSONValue.string(try #require(open.structured["binary_id"]?.stringValue))
        func decompiled() async throws -> String {
            let out = try await r.call("decompile", arguments: ["binary_id": id, "address": .string(Self.base.hex)])
            return out.structured["code"]?.stringValue ?? out.structured.jsonString()
        }
        let plain = try await decompiled()
        let add = try await r.call("add_memory_block", arguments: ["binary_id": id, "name": "GPIO", "address": .string(Self.mmio.hex),
                                                                   "size": 0x400, "volatile": true])
        #expect(add.structured["block"]?["volatile"] == true)
        let volatileCode = try await decompiled()
        // Plain memory folds the two reads into one (`x * 2`); a volatile register keeps both.
        #expect(plain.contains("* 2"), "plain:\n\(plain)")
        #expect(!volatileCode.contains("* 2") && volatileCode.components(separatedBy: "40020000").count - 1 == 2, "volatile:\n\(volatileCode)")
        let list = try await r.call("list_memory_blocks", arguments: ["binary_id": id])
        #expect(list.structured["blocks"]?.arrayValue?.count == 2 && list.structured["edited"] == true)
        _ = try await r.call("load_file_at", arguments: ["binary_id": id, "path": .string(try Self.bootloader().path), "address": "0x7000000", "name": "boot"])
        let split = try await r.call("split_memory_block", arguments: ["binary_id": id, "address": .string((Self.base + 0x80).hex), "name": "HI"])
        #expect(split.structured["blocks"]?.arrayValue?.count == 2)
        _ = try await r.call("edit_memory_block", arguments: ["binary_id": id, "block": "HI", "permissions": "r--", "comment": "data"])
        _ = try await r.call("merge_memory_blocks", arguments: ["binary_id": id, "blocks": ["RAW", "HI"]])
        _ = try await r.call("delete_memory_block", arguments: ["binary_id": id, "block": "boot"])
        let svd = try await r.call("import_svd", arguments: ["binary_id": id, "path": .string(Self.svdURL.path), "peripherals": ["UART0"]])
        #expect(svd.structured["blocks_created"] == ["UART0"])
        let final = try await r.call("list_memory_blocks", arguments: ["binary_id": id])
        #expect(final.structured["blocks"]?.arrayValue?.compactMap { $0["name"]?.stringValue } == ["RAW", "UART0", "GPIO"])
        await #expect(throws: SeeError.self) {
            try await r.call("add_memory_block", arguments: ["binary_id": id, "name": "Y", "address": .string(Self.mmio.hex), "size": 4])
        }
    }
}
