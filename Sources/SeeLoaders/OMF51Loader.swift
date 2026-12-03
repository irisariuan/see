public import SeeCore
import Foundation

/// Intel OMF-51 object and absolute modules (8051 `.obj`/`.abs` from ASM51, PL/M-51, C51, BL51).
///
/// Records are `type (1), length (2, LE), contents, checksum` with the byte sum ≡ 0 mod 256.
/// The loader reads segment definitions (0x0E), public (0x16) and external (0x18) definitions,
/// content (0x06) and fixup (0x08) records. CODE is the 8051 program space, the SLEIGH
/// language's default space: absolute CODE segments keep their base, relocatable ones are packed
/// after the highest absolute byte. Data spaces (DATA/IDATA/BIT/XDATA) get their own synthetic
/// addresses so fixups that name them resolve (relocatable DATA/IDATA from 0x08, BIT from 0x00,
/// XDATA from 0); only CODE becomes memory. Each external referenced from code gets a stub in an
/// `EXTERNAL` block after the code. Fixups are applied as the linker would (8051 words are
/// big-endian): LOW/BYTE, HIGH, WORD, 8-bit RELATIVE, 11-bit INBLOCK (`ajmp`/`acall`) and BIT.
public enum OMF51Loader {
    static let moduleHeader: UInt8 = 0x02, moduleEnd: UInt8 = 0x04, content: UInt8 = 0x06, fixup: UInt8 = 0x08
    static let segmentDefinitions: UInt8 = 0x0e, publicDefinitions: UInt8 = 0x16, externalDefinitions: UInt8 = 0x18

    struct Record { var type: UInt8; var body: Range<Int> }

    /// Splits the file into records; nil unless it starts with a valid module header record.
    static func records(_ b: UnsafeRawBufferPointer) -> [Record]? {
        guard b.count >= 8, b[0] == moduleHeader else { return nil }
        var out: [Record] = []
        var o = 0
        while o + 3 <= b.count {
            let type = b[o], len = Int(b[o + 1]) | Int(b[o + 2]) << 8
            guard len >= 1, o + 3 + len <= b.count else { return out.isEmpty ? nil : out }
            var sum: UInt8 = 0
            for i in o..<(o + 3 + len) { sum &+= b[i] }
            guard sum == 0 else { return out.isEmpty ? nil : out }
            out.append(Record(type: type, body: (o + 3)..<(o + 3 + len - 1)))
            o += 3 + len
            if type == moduleEnd { break }
        }
        return out.count >= 2 ? out : nil
    }

    public static func isOMF51(_ b: UnsafeRawBufferPointer) -> Bool {
        guard b.count >= 8, b[0] == moduleHeader else { return false }
        let len = Int(b[1]) | Int(b[2]) << 8
        guard len >= 3, 3 + len <= b.count else { return false }
        var sum: UInt8 = 0
        for i in 0..<(3 + len) { sum &+= b[i] }
        guard sum == 0 else { return false }
        // Module name (pascal string), TRN ID (0xFD ASM51, 0xFE PL/M-51, 0xFF RL51), 0.
        let n = Int(b[3])
        guard n + 3 <= len else { return false }
        let trn = b[4 + n]
        return trn >= 0xfd
    }

    struct SegmentDef { var id: Int; var type: Int; var base: UInt64; var size: UInt64; var name: String; var absolute: Bool; var address: UInt64 = 0 }

    public static func load(file: MappedFile, options: LoadOptions) throws(SeeError) -> LoadedImage {
        let b = file.bytes
        guard let recs = records(b) else { throw .malformed("not an OMF-51 module (bad module header or checksum)") }
        func pstring(_ o: inout Int, _ end: Int) -> String {
            guard o < end else { return "" }
            let n = Int(b[o])
            let s = o + 1 + n <= end ? String(decoding: UnsafeRawBufferPointer(rebasing: b[(o + 1)..<(o + 1 + n)]), as: UTF8.self) : ""
            o += 1 + n
            return s
        }
        func u16(_ o: Int) -> UInt64 { UInt64(b[o]) | UInt64(b[o + 1]) << 8 }

        var moduleName = ""
        var segs: [Int: SegmentDef] = [:]
        var publics: [(seg: Int, offset: UInt64, name: String)] = []
        var externals: [Int: String] = [:]
        // Content chunks (segment id, offset, bytes) with the fixups that follow each.
        struct Chunk { var seg: Int; var offset: UInt64; var data: Range<Int>; var fixups: [Range<Int>] = [] }
        var chunks: [Chunk] = []
        for r in recs {
            var o = r.body.lowerBound
            let end = r.body.upperBound
            switch r.type {
            case moduleHeader:
                moduleName = pstring(&o, end)
            case segmentDefinitions:
                // SEG ID, SEG INFO (bit 7 empty, bits 2..0 space), REL TYP (0 = absolute), unused,
                // SEG BASE, SEG SIZE (0 = 64 KiB unless empty), SEG NAME.
                while o + 8 <= end {
                    let id = Int(b[o]), info = b[o + 1], relType = b[o + 2]
                    let base = u16(o + 4), sizeRaw = u16(o + 6)
                    o += 8
                    let name = pstring(&o, end)
                    let size: UInt64 = info & 0x80 != 0 ? 0 : (sizeRaw == 0 ? 0x10000 : sizeRaw)
                    segs[id] = SegmentDef(id: id, type: Int(info & 7), base: base, size: size, name: name, absolute: relType == 0)
                }
            case publicDefinitions:
                guard o < end else { break }
                let seg = Int(b[o]); o += 1
                while o + 4 <= end {
                    let off = u16(o + 1)
                    o += 4
                    publics.append((seg, off, pstring(&o, end)))
                }
            case externalDefinitions:
                while o + 4 <= end {
                    let id = Int(b[o + 1])
                    o += 4
                    externals[id] = pstring(&o, end)
                }
            case content:
                guard o + 3 <= end else { break }
                chunks.append(Chunk(seg: Int(b[o]), offset: u16(o + 1), data: (o + 3)..<end))
            case fixup:
                if !chunks.isEmpty { chunks[chunks.count - 1].fixups.append(o..<end) }
            default:
                break
            }
        }

        // Layout. Segment id 0 is absolute in CODE (content offsets are addresses).
        var codeEnd: UInt64 = 0
        for c in chunks where c.seg == 0 { codeEnd = max(codeEnd, c.offset + UInt64(c.data.count)) }
        for (_, s) in segs where s.absolute && s.type == 0 { codeEnd = max(codeEnd, s.base + s.size) }
        var cursor: [Int: UInt64] = [0: codeEnd, 1: 0, 2: 0x08, 3: 0x08, 4: 0]
        for id in segs.keys.sorted() {
            var s = segs[id]!
            if s.absolute {
                s.address = s.base
            } else {
                s.address = cursor[s.type, default: 0]
                cursor[s.type, default: 0] += s.size
            }
            segs[id] = s
        }
        func segmentAddress(_ id: Int) -> UInt64 { id == 0 ? 0 : segs[id]?.address ?? 0 }
        func isCode(_ id: Int) -> Bool { id == 0 || segs[id]?.type == 0 }

        // EXTERNAL stubs after the code (one byte apart is enough to name a call target; 2 keeps
        // targets word aligned for readability).
        let codeTop = cursor[0] ?? codeEnd
        var externalAddress: [Int: UInt64] = [:]
        for (i, id) in externals.keys.sorted().enumerated() { externalAddress[id] = codeTop + UInt64(i * 2) }
        let imageEnd = codeTop + UInt64(externals.count * 2)
        guard imageEnd <= 0x10000 else { throw .malformed("OMF-51 code (\(imageEnd) bytes) exceeds the 64 KiB 8051 code space") }

        // Build the code image and apply fixups.
        var image = [UInt8](repeating: 0xff, count: Int(imageEnd))
        var applied = 0
        for c in chunks where isCode(c.seg) {
            let at = Int(segmentAddress(c.seg) + c.offset)
            guard at + c.data.count <= image.count else { continue }
            for (k, i) in c.data.enumerated() { image[at + k] = b[i] }
            for fr in c.fixups {
                var o = fr.lowerBound
                while o + 7 <= fr.upperBound {
                    let refLoc = Int(u16(o)), refType = b[o + 2], block = b[o + 3], id = Int(b[o + 4])
                    let addend = u16(o + 5)
                    o += 7
                    let target: UInt64
                    switch block {
                    case 0, 1: target = segmentAddress(id) &+ addend // (absolute / relocatable) segment
                    case 2: guard let e = externalAddress[id] else { continue }; target = e &+ addend
                    default: continue
                    }
                    let p = at + refLoc
                    guard p >= 0, p < image.count else { continue }
                    switch refType {
                    case 0, 1: image[p] = UInt8(target & 0xff)                 // LOW, BYTE
                    case 3: image[p] = UInt8((target >> 8) & 0xff)              // HIGH
                    case 2: image[p] = UInt8(truncatingIfNeeded: target &- UInt64(p + 1)) // RELATIVE (sjmp/jz/djnz: rel is the last byte)
                    case 4: // WORD (big-endian)
                        guard p + 1 < image.count else { continue }
                        image[p] = UInt8((target >> 8) & 0xff); image[p + 1] = UInt8(target & 0xff)
                    case 5: // INBLOCK: ajmp/acall addr11 (opcode bits 7..5 = a10..a8)
                        guard p + 1 < image.count else { continue }
                        image[p] = (image[p] & 0x1f) | UInt8(((target >> 8) & 7) << 5); image[p + 1] = UInt8(target & 0xff)
                    case 6: image[p] = UInt8(target & 0xff)                     // BIT
                    default: continue
                    }
                    applied += 1
                }
            }
        }
        let mapped = try MappedFile(url: file.url, contents: image)

        // Segments: one per CODE segment with bytes, gaps merged into a ROM block.
        var segments: [Segment] = []
        var sections: [Section] = []
        let codeSize = UInt64(codeTop)
        if codeSize > 0 {
            segments.append(Segment(name: "CODE", vmaddr: 0, vmsize: codeSize, fileOffset: 0, fileSize: codeSize, protection: [.read, .execute]))
            // Sections: named relocatable CODE segments, else one "code" section.
            let named = segs.values.filter { $0.type == 0 && $0.size > 0 && $0.address + $0.size <= codeSize }.sorted { $0.address < $1.address }
            var lastEnd: UInt64 = 0
            for s in named where s.address >= lastEnd {
                if s.address > lastEnd { sections.append(Section(segment: "CODE", name: "code_\(lastEnd.hex)", address: lastEnd, size: s.address - lastEnd, fileOffset: lastEnd, kind: .code)) }
                sections.append(Section(segment: "CODE", name: s.name.isEmpty ? "seg\(s.id)" : s.name, address: s.address, size: s.size, fileOffset: s.address, kind: .code))
                lastEnd = s.address + s.size
            }
            if lastEnd < codeSize { sections.append(Section(segment: "CODE", name: lastEnd == 0 ? "code" : "code_\(lastEnd.hex)", address: lastEnd, size: codeSize - lastEnd, fileOffset: lastEnd, kind: .code)) }
        }
        var imports: [ImportRef] = []
        var importNames: [String] = []
        if !externals.isEmpty {
            let size = UInt64(externals.count * 2)
            segments.append(Segment(name: "EXTERNAL", vmaddr: codeTop, vmsize: size, fileOffset: codeSize, fileSize: size, protection: [.read, .execute]))
            var sec = Section(segment: "EXTERNAL", name: "EXTERNAL", address: codeTop, size: size, fileOffset: codeSize, kind: .symbolStubs)
            sec.reserved2 = 2
            sections.append(sec)
            for id in externals.keys.sorted() {
                importNames.append(externals[id]!)
                imports.append(ImportRef(name: externals[id]!, library: nil, address: externalAddress[id]!, site: .stub))
            }
        }
        var symbols: [ImageSymbol] = []
        for p in publics where isCode(p.seg) {
            symbols.append(ImageSymbol(name: p.name, address: segmentAddress(p.seg) &+ p.offset, kind: .function, isExported: true, size: nil))
        }
        let dataPublics = publics.filter { !isCode($0.seg) }.count
        var entries: [EntryPoint] = []
        if codeSize > 0, chunks.contains(where: { $0.seg == 0 && $0.offset == 0 }) || segs.values.contains(where: { $0.type == 0 && $0.absolute && $0.base == 0 }) {
            entries.append(EntryPoint(name: "reset", address: 0)) // 8051 reset vector
        }
        var fileType = "OMF-51 \(segs.values.contains { !$0.absolute } || !externals.isEmpty ? "object" : "absolute") module"
        if !moduleName.isEmpty { fileType += " \(moduleName)" }
        if dataPublics > 0 { fileType += " (\(dataPublics) data-space publics not mapped)" }
        _ = applied
        return LoadedImage(
            file: mapped, format: .omf, architecture: CPUArchitecture(rawValue: "8051")!, sliceOffset: 0, sliceSize: mapped.size,
            fileType: fileType, segments: segments, sections: sections, symbols: symbols, imports: imports, importNames: importNames,
            libraries: [], entryPoints: entries, functionStarts: symbols.map(\.address).sorted(), fixups: [:], uuid: nil,
            platform: nil, minOS: nil, imageBase: 0, objc: ObjCMetadata())
    }
}
