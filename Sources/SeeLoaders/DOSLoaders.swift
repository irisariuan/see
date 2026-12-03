public import SeeCore
import Foundation

/// 16-bit x86 executables behind an `MZ` header that are not PE: plain DOS executables (MZ) and
/// 16-bit Windows / OS/2 1.x "New Executables" (NE). `kind(of:)` tells them apart (PE, NE, LE/LX
/// and plain DOS all start with `MZ`).
public enum DOSExecutable {
    public enum Kind: String, Sendable { case mz, ne, pe, le }

    public static func kind(of buf: UnsafeRawBufferPointer) -> Kind? {
        guard buf.count >= 28, buf[0] == 0x4d, buf[1] == 0x5a else { return nil }
        // e_lfanew is meaningful only when the relocation table starts at 0x40 or later, as
        // every Windows-era stub does; a DOS program may keep code or relocations there.
        let lfarlc = Int(buf[0x18]) | Int(buf[0x19]) << 8
        if buf.count >= 0x40 {
            let off = Int(buf.loadUnaligned(fromByteOffset: 0x3c, as: UInt32.self).littleEndian)
            if off >= 4, off <= buf.count - 4 {
                let sig = (buf[off], buf[off + 1])
                if sig == (0x50, 0x45), buf[off + 2] == 0, buf[off + 3] == 0 { return .pe }
                if lfarlc >= 0x40 || lfarlc == 0, off >= 0x40 {
                    if sig == (0x4e, 0x45) { return .ne }
                    if sig == (0x4c, 0x45) || sig == (0x4c, 0x58) { return .le }
                }
            }
        }
        return .mz
    }
}

// MARK: - MZ (DOS)

/// Loads a DOS `MZ` executable the way DOS does: the load module (the file after the header,
/// `e_cparhdr` paragraphs) is placed at a load segment (default paragraph 0x1000, linear
/// 0x10000; `rawBase` picks another), every segment relocation adds the load segment to the
/// word it names, and execution starts at `CS:IP` relative to the load segment. Addresses are
/// linear (`segment × 16 + offset`), decoded with `x86:LE:16:Real Mode`. Segments are cut at the
/// paragraphs that relocations, `CS` and `SS` name.
public enum MZLoader {
    public static let defaultLoadSegment: UInt64 = 0x1000

    public static func load(file: MappedFile, options: LoadOptions) throws(SeeError) -> LoadedImage {
        let buf = file.bytes
        guard buf.count >= 28 else { throw .malformed("MZ header truncated (\(buf.count) bytes)") }
        func u16(_ o: Int) -> UInt16 { o >= 0 && o + 2 <= buf.count ? buf.loadUnaligned(fromByteOffset: o, as: UInt16.self).littleEndian : 0 }
        let cblp = Int(u16(2)), cp = Int(u16(4)), crlc = Int(u16(6)), cparhdr = Int(u16(8))
        let minalloc = Int(u16(0xa)), ss = UInt64(u16(0xe)), sp = u16(0x10), ip = UInt64(u16(0x14)), cs = UInt64(u16(0x16))
        let lfarlc = Int(u16(0x18))
        let headerSize = cparhdr * 16
        guard headerSize >= 28, headerSize <= buf.count else {
            throw .malformed("MZ header size \(headerSize) bytes (e_cparhdr \(cparhdr)) does not fit the \(buf.count)-byte file")
        }
        var total = cp * 512 - (cblp != 0 ? 512 - cblp : 0)
        if total <= headerSize || total > buf.count { total = buf.count }
        let imageSize = total - headerSize
        let loadSeg = options.rawBase != 0 ? options.rawBase >> 4 : defaultLoadSegment
        let base = loadSeg << 4

        // Segment relocations: add the load segment to each named word.
        var image = Array(buf[headerSize..<(headerSize + imageSize)])
        let original = image
        var paragraphs = Set<UInt64>([loadSeg, (cs + loadSeg) & 0xffff, (ss + loadSeg) & 0xffff])
        var applied = 0
        for i in 0..<min(crlc, 1 << 16) {
            let e = lfarlc + i * 4
            guard e + 4 <= buf.count else { break }
            let off = Int(u16(e)), seg = Int(u16(e + 2))
            let at = seg * 16 + off
            guard at + 2 <= imageSize else { continue }
            let v = (UInt64(image[at]) | UInt64(image[at + 1]) << 8) &+ loadSeg
            image[at] = UInt8(v & 0xff); image[at + 1] = UInt8((v >> 8) & 0xff)
            paragraphs.insert(v & 0xffff)
            applied += 1
        }
        if file.mark("mz-relocations"), image != original { _ = file.writePrivate(image, at: headerSize) }

        // Segments between consecutive paragraphs inside the image (+ zero-fill extra memory).
        let memEnd = base + UInt64(imageSize) + UInt64(minalloc) * 16
        let starts = paragraphs.map { $0 << 4 }.filter { $0 >= base && $0 < max(memEnd, base + 1) }.sorted()
        let entry = ((cs + loadSeg) & 0xffff) << 4 + ip
        var segments: [Segment] = []
        var sections: [Section] = []
        for (k, start) in starts.enumerated() {
            let end = k + 1 < starts.count ? starts[k + 1] : max(memEnd, base + UInt64(imageSize))
            guard end > start else { continue }
            let rel = start - base
            let fileSize = rel < UInt64(imageSize) ? min(end - start, UInt64(imageSize) - rel) : 0
            let name = String(format: "seg_%04x", Int(start >> 4))
            segments.append(Segment(name: name, vmaddr: start, vmsize: end - start, fileOffset: fileSize > 0 ? UInt64(headerSize) + rel : 0,
                                    fileSize: fileSize, protection: [.read, .write, .execute]))
            let isStack = start >> 4 == (ss + loadSeg) & 0xffff && !(start...end).contains(entry)
            let kind: Section.Kind = fileSize == 0 ? .zeroFill : isStack ? .data : .code
            sections.append(Section(segment: name, name: name, address: start, size: end - start,
                                    fileOffset: fileSize > 0 ? UInt64(headerSize) + rel : 0, kind: kind))
        }
        let symbols = [ImageSymbol(name: "entry", address: entry, kind: .function, isExported: true, size: nil)]
        return LoadedImage(
            file: file, format: .mz, architecture: CPUArchitecture(rawValue: "x86_16")!, sliceOffset: 0, sliceSize: file.size,
            fileType: "DOS MZ executable (\(applied) relocations, SS:SP \(String(format: "%04x:%04x", Int((ss + loadSeg) & 0xffff), Int(sp))))",
            segments: segments, sections: sections, symbols: symbols, imports: [], importNames: [], libraries: [],
            entryPoints: [EntryPoint(name: "entry", address: entry)], functionStarts: [entry], fixups: [:], uuid: nil,
            platform: "MS-DOS", minOS: nil, imageBase: base, objc: ObjCMetadata())
    }
}

// MARK: - NE (16-bit Windows, OS/2 1.x)

/// Loads a segmented New Executable. Segment `n` (1-based) is placed at selector `n`, linear
/// address `n << 16`, which is how `x86:LE:16:Protected Mode` forms addresses
/// (`selector << 16 + offset`), so near branches stay in their segment and far pointers read
/// as addresses. Per-segment relocations are applied to the private mapping: internal
/// references (fixed and movable through the entry table), imports by ordinal and by name (each
/// import gets a 4-byte stub in an `IMPORTS` segment after the last segment, named
/// `MODULE!name` or `MODULE!#ordinal`), and additive and chained fixups. The entry table and the
/// resident/non-resident name tables give exports; `CS:IP` is the entry point.
public enum NELoader {
    public static func load(file: MappedFile, options: LoadOptions) throws(SeeError) -> LoadedImage {
        let buf = file.bytes
        func u8(_ o: Int) -> UInt8 { o >= 0 && o < buf.count ? buf[o] : 0 }
        func u16(_ o: Int) -> UInt16 { o >= 0 && o + 2 <= buf.count ? buf.loadUnaligned(fromByteOffset: o, as: UInt16.self).littleEndian : 0 }
        func u32(_ o: Int) -> UInt32 { o >= 0 && o + 4 <= buf.count ? buf.loadUnaligned(fromByteOffset: o, as: UInt32.self).littleEndian : 0 }
        func pstring(_ o: Int) -> String? {
            let n = Int(u8(o))
            guard n > 0, o + 1 + n <= buf.count else { return nil }
            return String(decoding: UnsafeRawBufferPointer(rebasing: buf[(o + 1)..<(o + 1 + n)]), as: UTF8.self)
        }
        let ne = Int(u32(0x3c))
        guard ne >= 0x40, ne + 0x40 <= buf.count, u16(ne) == 0x454e else { throw .malformed("no NE header at e_lfanew") }
        let entryTab = ne + Int(u16(ne + 4)), entryLen = Int(u16(ne + 6))
        let flags = u16(ne + 0x0c)
        let ip = UInt64(u16(ne + 0x14)), csIndex = Int(u16(ne + 0x16))
        let segCount = Int(u16(ne + 0x1c)), modCount = Int(u16(ne + 0x1e))
        let nonresSize = Int(u16(ne + 0x20))
        let segTab = ne + Int(u16(ne + 0x22)), resNames = ne + Int(u16(ne + 0x26))
        let modTab = ne + Int(u16(ne + 0x28)), impNames = ne + Int(u16(ne + 0x2a))
        let nonresTab = Int(u32(ne + 0x2c))
        var shift = Int(u16(ne + 0x32))
        if shift == 0 { shift = 9 }
        guard shift < 16, segCount <= 254, segTab + segCount * 8 <= buf.count else {
            throw .malformed("NE segment table (\(segCount) segments) lies outside the file")
        }
        let targetOS = u8(ne + 0x36)

        // Names: ordinal → name (resident first entry is the module name, non-resident the description).
        var moduleName = ""
        var names: [Int: String] = [:]
        func readNames(_ start: Int, limit: Int, first: inout String) {
            var o = start, isFirst = true
            while o < min(buf.count, limit), u8(o) != 0 {
                let n = Int(u8(o))
                let s = pstring(o) ?? ""
                let ord = Int(u16(o + 1 + n))
                if isFirst { first = s; isFirst = false } else if names[ord] == nil { names[ord] = s }
                o += 1 + n + 2
            }
        }
        readNames(resNames, limit: modTab, first: &moduleName)
        var description = ""
        if nonresTab > 0, nonresTab < buf.count { readNames(nonresTab, limit: nonresTab + nonresSize, first: &description) }
        let modules: [String] = (0..<min(modCount, 1024)).map { pstring(impNames + Int(u16(modTab + $0 * 2))) ?? "MODULE\($0 + 1)" }

        // Entry table: ordinal → (segment, offset).
        var entries: [Int: (Int, UInt64)] = [:]
        do {
            var o = entryTab, ord = 1
            let end = min(buf.count, entryTab + max(entryLen, 0))
            while o + 2 <= end {
                let count = Int(u8(o)), type = u8(o + 1)
                o += 2
                if count == 0 { break }
                if type == 0 { ord += count; continue }
                for _ in 0..<count {
                    if type == 0xff {
                        guard o + 6 <= end else { break }
                        entries[ord] = (Int(u8(o + 3)), UInt64(u16(o + 4)))
                        o += 6
                    } else {
                        guard o + 3 <= end else { break }
                        entries[ord] = (Int(type), UInt64(u16(o + 1)))
                        o += 3
                    }
                    ord += 1
                }
            }
        }
        func address(_ seg: Int, _ off: UInt64) -> Address { UInt64(seg) << 16 | (off & 0xffff) }

        // Imports: one 4-byte stub per (module, name) in the IMPORTS segment.
        let importSel = segCount + 1
        var importNames: [String] = []
        var importIndex: [String: Int] = [:]
        func importAddress(module: Int, name: String) -> (UInt64, UInt64) {
            let mod = module >= 1 && module <= modules.count ? modules[module - 1] : "MODULE\(module)"
            let full = "\(mod)!\(name)"
            let idx: Int
            if let i = importIndex[full] { idx = i } else {
                idx = importNames.count
                importNames.append(full)
                importIndex[full] = idx
            }
            return (UInt64(importSel), UInt64(idx * 4))
        }

        // Segments and their relocations.
        var segments: [Segment] = []
        var sections: [Section] = []
        let firstLoad = file.mark("ne-relocations")
        var relocCount = 0
        for i in 1...max(1, segCount) where segCount > 0 {
            let e = segTab + (i - 1) * 8
            let sector = Int(u16(e)), lenRaw = Int(u16(e + 2)), sflags = u16(e + 4), minRaw = Int(u16(e + 6))
            let fileOff = sector << shift
            var len = sector == 0 ? 0 : (lenRaw == 0 ? 0x10000 : lenRaw)
            if fileOff >= buf.count { len = 0 } else { len = min(len, buf.count - fileOff) }
            let memSize = max(minRaw == 0 ? 0x10000 : minRaw, len)
            let isData = sflags & 1 != 0
            let name = "\(isData ? "DATA" : "CODE")\(i)"
            let start = address(i, 0)
            segments.append(Segment(name: name, vmaddr: start, vmsize: UInt64(memSize), fileOffset: len > 0 ? UInt64(fileOff) : 0,
                                    fileSize: UInt64(len), protection: isData ? [.read, .write] : [.read, .execute]))
            sections.append(Section(segment: name, name: name, address: start, size: UInt64(memSize), fileOffset: len > 0 ? UInt64(fileOff) : 0,
                                    kind: len == 0 ? .zeroFill : isData ? .data : .code))
            guard sflags & 0x100 != 0, len > 0 else { continue }
            var bytes = Array(buf[fileOff..<(fileOff + len)])
            let original = bytes
            let relBase = fileOff + len
            let n = Int(u16(relBase))
            for k in 0..<min(n, 1 << 14) {
                let r = relBase + 2 + k * 8
                guard r + 8 <= buf.count else { break }
                let src = u8(r), rflags = u8(r + 1)
                var off = Int(u16(r + 2))
                var target: (UInt64, UInt64)?
                switch rflags & 3 {
                case 0:
                    let seg = Int(u8(r + 4))
                    if seg == 0xff {
                        if let (s, o) = entries[Int(u16(r + 6))] { target = (UInt64(s), o) }
                    } else {
                        target = (UInt64(seg), UInt64(u16(r + 6)))
                    }
                case 1: target = importAddress(module: Int(u16(r + 4)), name: "#\(u16(r + 6))")
                case 2: target = importAddress(module: Int(u16(r + 4)), name: pstring(impNames + Int(u16(r + 6))) ?? "?")
                default: target = nil // OSFIXUP (floating-point emulation)
                }
                guard let (sel, toff) = target else { continue }
                let additive = rflags & 4 != 0
                var guardCount = 0
                while off + 1 < bytes.count || (src == 0 && off < bytes.count) {
                    guardCount += 1
                    let next = off + 1 < bytes.count ? Int(UInt16(bytes[off]) | UInt16(bytes[off + 1]) << 8) : 0xffff
                    func put16(_ at: Int, _ v: UInt64) {
                        guard at + 1 < bytes.count else { return }
                        let cur = additive ? UInt64(bytes[at]) | UInt64(bytes[at + 1]) << 8 : 0
                        let w = (cur &+ v) & 0xffff
                        bytes[at] = UInt8(w & 0xff); bytes[at + 1] = UInt8(w >> 8)
                    }
                    switch src {
                    case 0: bytes[off] = UInt8(truncatingIfNeeded: (additive ? UInt64(bytes[off]) : 0) &+ toff)
                    case 2: put16(off, sel)
                    case 3: put16(off, toff); put16(off + 2, sel)
                    case 5: put16(off, toff)
                    default: break
                    }
                    relocCount += 1
                    if additive || next == 0xffff || guardCount > 0x10000 || next == off { break }
                    off = next
                }
            }
            if firstLoad, bytes != original { _ = file.writePrivate(bytes, at: fileOff) }
        }
        // Import stubs.
        var imports: [ImportRef] = []
        if !importNames.isEmpty {
            let start = address(importSel, 0)
            let size = UInt64(importNames.count * 4)
            segments.append(Segment(name: "IMPORTS", vmaddr: start, vmsize: size, fileOffset: 0, fileSize: 0, protection: [.read, .execute]))
            var sec = Section(segment: "IMPORTS", name: "IMPORTS", address: start, size: size, fileOffset: 0, kind: .symbolStubs)
            sec.reserved2 = 4
            sections.append(sec)
            for (i, n) in importNames.enumerated() {
                imports.append(ImportRef(name: n, library: n.split(separator: "!").first.map(String.init), address: start + UInt64(i * 4), site: .stub))
            }
        }
        // Exports from the entry table.
        var symbols: [ImageSymbol] = []
        for (ord, (seg, off)) in entries.sorted(by: { $0.key < $1.key }) where seg >= 1 && seg <= segCount {
            let isCode = sections.indices.contains(seg - 1) && sections[seg - 1].kind == .code
            symbols.append(ImageSymbol(name: names[ord] ?? "Ordinal_\(ord)", address: address(seg, off), kind: isCode ? .function : .data,
                                       isExported: true, size: nil))
        }
        var entryPoints: [EntryPoint] = []
        if csIndex >= 1, csIndex <= segCount { entryPoints.append(EntryPoint(name: "entry", address: address(csIndex, ip))) }
        let isDLL = flags & 0x8000 != 0
        let os = targetOS == 1 ? "OS/2" : targetOS == 2 ? "Windows" : targetOS == 4 ? "Windows 386" : "Windows"
        var fileType = "NE \(isDLL ? "DLL" : "executable") (\(os))"
        if !moduleName.isEmpty { fileType += ", module \(moduleName)" }
        if !description.isEmpty { fileType += " — \(description)" }
        _ = relocCount
        return LoadedImage(
            file: file, format: .ne, architecture: CPUArchitecture(rawValue: "x86_16p")!, sliceOffset: 0, sliceSize: file.size,
            fileType: fileType, segments: segments, sections: sections, symbols: symbols, imports: imports, importNames: importNames,
            libraries: modules, entryPoints: entryPoints,
            functionStarts: (entryPoints.map(\.address) + symbols.filter { $0.kind == .function }.map(\.address)).sorted(),
            fixups: [:], uuid: nil, platform: os, minOS: nil, imageBase: address(1, 0), objc: ObjCMetadata())
    }
}
