import SeeCore
import Foundation

/// One file's worth of DWARF inside a `DWARFDebugInfo`: the main file, a split-DWARF `.dwo`
/// file (or one unit of a `.dwp` package), or an object file of a Mach-O debug map.
struct DWARFPart: Sendable {
    enum Kind: String, Sendable { case main, dwo, dwp, object, supplementary }
    let ctx: DWARFContext
    let kind: Kind
    /// Translates this part's addresses into the binary's (debug-map object files only).
    let addressMap: DWARFAddressMap?
}

/// Locates and opens the split-DWARF files of a main file's skeleton units.
enum DWARFSplitLoader {
    /// Paths tried for a skeleton's `.dwo` file.
    static func dwoCandidates(_ s: DWARFContext.SkeletonUnit, binaryURL: URL) -> [String] {
        guard let name = s.dwoName, !name.isEmpty else { return [] }
        let dir = binaryURL.deletingLastPathComponent().path
        var out: [String] = []
        if name.hasPrefix("/") { out.append(name) } else if let cd = s.compDir, !cd.isEmpty { out.append(LineProgram.join(cd, name)) }
        out.append(LineProgram.join(dir, name))
        out.append(LineProgram.join(dir, (name as NSString).lastPathComponent))
        var seen = Set<String>()
        return out.filter { seen.insert($0).inserted }
    }

    /// Split parts for `main`'s skeleton units, from `<binary>.dwp` when present, otherwise
    /// from each skeleton's `.dwo` file. `diagnostics` gets a line for every file not found.
    static func load(main: DWARFContext, binaryURL: URL, firstTag: Int, diagnostics: inout [DWARFDiagnostic]) -> [DWARFPart] {
        let skeletons = main.skeletonUnits
        guard !skeletons.isEmpty else { return [] }
        var tag = firstTag
        var parts: [DWARFPart] = []
        var resolved = Set<Int>()
        let dwpPath = binaryURL.path + ".dwp"
        if FileManager.default.fileExists(atPath: dwpPath) {
            parts += loadDWP(path: dwpPath, main: main, skeletons: skeletons, tag: &tag, resolved: &resolved, diagnostics: &diagnostics)
        }
        for s in skeletons where !resolved.contains(s.unitOffset) {
            let candidates = dwoCandidates(s, binaryURL: binaryURL)
            guard let path = candidates.first(where: { FileManager.default.fileExists(atPath: $0) }) else {
                diagnostics.append(DWARFDiagnostic(unitOffset: UInt64(s.unitOffset),
                                                   message: "split DWARF file \(s.dwoName ?? "?") not found (looked in \(candidates.joined(separator: ", ")))"))
                continue
            }
            guard let file = try? MappedFile(url: URL(fileURLWithPath: path)),
                  let secs = DWARFSections(elfBytes: UnsafeRawBufferPointer(start: file.base, count: file.size), path: path,
                                           architecture: main.architecture, owner: file), secs.has(.info) else {
                diagnostics.append(DWARFDiagnostic(unitOffset: UInt64(s.unitOffset), message: "\(path) is not an ELF file with split DWARF"))
                continue
            }
            secs.borrow(.addr, from: main.sections)
            secs.borrow(.ranges, from: main.sections)
            secs.borrow(.line, from: main.sections, ifMissing: true)
            secs.borrow(.lineStr, from: main.sections, ifMissing: true)
            var keyed: [UInt64: DWARFContext.SkeletonUnit] = [:]
            keyed[s.dwoID ?? 0] = s
            let ctx = DWARFContext(sections: secs, fileTag: UInt64(tag) << fileTagShift, skeletons: keyed)
            tag += 1
            parts.append(DWARFPart(ctx: ctx, kind: .dwo, addressMap: nil))
            resolved.insert(s.unitOffset)
        }
        // Type units of one file may be referenced from another (a .dwp, or -fdebug-types-section).
        var all: [UInt64: UInt64] = [:]
        for p in parts { all.merge(p.ctx.typeSignatures) { a, _ in a } }
        for p in parts { p.ctx.importSignatures(all) }
        return parts
    }

    // MARK: Supplementary (dwz) files

    /// Paths tried for a supplementary file: the link as written (absolute, or relative to the
    /// debug file's directory), then by build id under `/usr/lib/debug/.build-id` and `.dwz`.
    static func supplementaryCandidates(_ link: (path: String, buildID: [UInt8]), debugFile: String) -> [String] {
        let dir = (debugFile as NSString).deletingLastPathComponent
        var out = [link.path.hasPrefix("/") ? link.path : LineProgram.join(dir, link.path)]
        out.append(LineProgram.join(dir, (link.path as NSString).lastPathComponent))
        if link.buildID.count > 1 {
            let hex = link.buildID.map { String(format: "%02x", $0) }.joined()
            out.append("/usr/lib/debug/.build-id/\(hex.prefix(2))/\(hex.dropFirst(2)).debug")
        }
        out.append(LineProgram.join(dir, ".dwz/" + (link.path as NSString).lastPathComponent))
        return out
    }

    /// Opens the supplementary file `sections` links to. Nil (with a diagnostic) when it is not found.
    static func loadSupplementary(for sections: DWARFSections, diagnostics: inout [DWARFDiagnostic]) -> DWARFContext? {
        guard let link = sections.supplementaryLink else { return nil }
        let candidates = supplementaryCandidates(link, debugFile: sections.path)
        guard let path = candidates.first(where: { FileManager.default.fileExists(atPath: $0) }),
              let file = try? MappedFile(url: URL(fileURLWithPath: path)),
              let secs = DWARFSections(elfBytes: UnsafeRawBufferPointer(start: file.base, count: file.size), path: path,
                                       architecture: sections.architecture, owner: file), secs.has(.info) else {
            diagnostics.append(DWARFDiagnostic(unitOffset: 0, message: "supplementary DWARF file \(link.path) not found (looked in \(candidates.joined(separator: ", ")))"))
            return nil
        }
        return DWARFContext(sections: secs, fileTag: supFileTag)
    }

    // MARK: .dwp packages

    struct IndexRow {
        var signature: UInt64
        var ranges: [DWARFSectionKind: Range<Int>]
    }

    /// Rows of a `.debug_cu_index` / `.debug_tu_index` section (DWARF 5 or GNU version 2).
    static func indexRows(_ buf: DWBuf) -> [IndexRow] {
        var c = DWCursor(buf)
        guard let v = try? c.u32(), let sectionCount = try? c.u32(), let unitCount = try? c.u32(), let slotCount = try? c.u32(),
              sectionCount > 0, sectionCount < 64, unitCount < 1 << 24, slotCount < 1 << 26 else { return [] }
        let version = v & 0xffff
        let hashStart = c.pos
        let indexStart = hashStart + Int(slotCount) * 8
        let idsStart = indexStart + Int(slotCount) * 4
        let offsetsStart = idsStart + Int(sectionCount) * 4
        let sizesStart = offsetsStart + Int(unitCount) * Int(sectionCount) * 4
        guard sizesStart + Int(unitCount) * Int(sectionCount) * 4 <= buf.count else { return [] }
        func u32(_ o: Int) -> UInt32 { var k = DWCursor(buf, offset: o); return (try? k.u32()) ?? 0 }
        func u64(_ o: Int) -> UInt64 { var k = DWCursor(buf, offset: o); return (try? k.u64()) ?? 0 }
        let ids: [DWARFSectionKind?] = (0..<Int(sectionCount)).map { i in
            switch (version, u32(idsStart + i * 4)) {
            case (_, 1): .info
            case (2, 2): .types
            case (_, 3): .abbrev
            case (_, 4): .line
            case (2, 5): .loc
            case (5, 5): .loclists
            case (_, 6): .strOffsets
            case (5, 8): .rnglists
            default: nil
            }
        }
        var rows: [IndexRow] = []
        for slot in 0..<Int(slotCount) {
            let row = Int(u32(indexStart + slot * 4))
            guard row > 0, row <= Int(unitCount) else { continue }
            var ranges: [DWARFSectionKind: Range<Int>] = [:]
            for (j, kind) in ids.enumerated() {
                guard let kind else { continue }
                let o = Int(u32(offsetsStart + ((row - 1) * Int(sectionCount) + j) * 4))
                let n = Int(u32(sizesStart + ((row - 1) * Int(sectionCount) + j) * 4))
                ranges[kind] = o..<(o + n)
            }
            rows.append(IndexRow(signature: u64(hashStart + slot * 8), ranges: ranges))
        }
        return rows
    }

    static func loadDWP(path: String, main: DWARFContext, skeletons: [DWARFContext.SkeletonUnit], tag: inout Int, resolved: inout Set<Int>,
                        diagnostics: inout [DWARFDiagnostic]) -> [DWARFPart] {
        guard let file = try? MappedFile(url: URL(fileURLWithPath: path)),
              let dwp = DWARFSections(elfBytes: UnsafeRawBufferPointer(start: file.base, count: file.size), path: path,
                                      architecture: main.architecture, owner: file) else {
            diagnostics.append(DWARFDiagnostic(unitOffset: 0, message: "\(path) is not an ELF split-DWARF package"))
            return []
        }
        var byID: [UInt64: DWARFContext.SkeletonUnit] = [:]
        for s in skeletons { if let id = s.dwoID { byID[id] = s } }
        var parts: [DWARFPart] = []
        for row in indexRows(dwp[.cuIndex]) {
            guard let sk = byID[row.signature] else { continue }
            let secs = DWARFSections(slicing: dwp, ranges: row.ranges)
            secs.borrow(.addr, from: main.sections)
            secs.borrow(.ranges, from: main.sections)
            secs.borrow(.line, from: main.sections, ifMissing: true)
            secs.borrow(.lineStr, from: main.sections, ifMissing: true)
            let ctx = DWARFContext(sections: secs, fileTag: UInt64(tag) << fileTagShift, skeletons: [row.signature: sk])
            tag += 1
            parts.append(DWARFPart(ctx: ctx, kind: .dwp, addressMap: nil))
            resolved.insert(sk.unitOffset)
        }
        for row in indexRows(dwp[.tuIndex]) {
            let secs = DWARFSections(slicing: dwp, ranges: row.ranges)
            let ctx = DWARFContext(sections: secs, fileTag: UInt64(tag) << fileTagShift)
            tag += 1
            parts.append(DWARFPart(ctx: ctx, kind: .dwp, addressMap: nil))
        }
        return parts
    }
}
