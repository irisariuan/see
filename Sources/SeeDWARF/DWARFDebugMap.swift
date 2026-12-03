import SeeCore
import SeeLoaders
import Foundation

/// Translates addresses of an object file into the linked binary's, one range per symbol.
struct DWARFAddressMap: Sendable {
    struct Entry: Sendable { var objLow: UInt64; var objHigh: UInt64; var binLow: UInt64 }
    let entries: [Entry]

    init(_ entries: [Entry]) { self.entries = entries.sorted { $0.objLow < $1.objLow } }

    /// The binary address of object address `a`. `end` accepts a range's exclusive end.
    func translate(_ a: UInt64, end: Bool = false) -> UInt64? {
        // The last entry starting at or before `a` (strictly before it for an end address).
        var lo = 0, hi = entries.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if end ? entries[mid].objLow < a : entries[mid].objLow <= a { lo = mid + 1 } else { hi = mid }
        }
        guard let i = entryIndex(a, end: end) else { return nil }
        return entries[i].binLow &+ (a - entries[i].objLow)
    }

    func entryIndex(_ a: UInt64, end: Bool = false) -> Int? {
        var lo = 0, hi = entries.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if end ? entries[mid].objLow < a : entries[mid].objLow <= a { lo = mid + 1 } else { hi = mid }
        }
        guard lo > 0 else { return nil }
        let e = entries[lo - 1]
        return (end ? a <= e.objHigh : a < e.objHigh) ? lo - 1 : nil
    }

    /// Line rows of an object moved into the binary. Each symbol's run of rows is closed by an
    /// end-of-sequence row at the symbol's end, since its neighbours in the object may have
    /// been placed elsewhere or stripped.
    func translate(_ rows: [RawLineRow]) -> [RawLineRow] {
        var out: [RawLineRow] = []
        var open: (entry: Int, last: RawLineRow)?
        func close() {
            guard let o = open else { return }
            let e = entries[o.entry]
            var end = o.last
            end.address = e.binLow &+ (e.objHigh - e.objLow)
            end.endSequence = true
            out.append(end)
            open = nil
        }
        for r in rows {
            if r.endSequence {
                if let o = open, let i = entryIndex(r.address, end: true), i == o.entry {
                    var q = r
                    q.address = entries[i].binLow &+ (r.address - entries[i].objLow)
                    out.append(q)
                    open = nil
                } else { close() }
                continue
            }
            guard let i = entryIndex(r.address) else { close(); continue }
            if let o = open, o.entry != i { close() }
            var q = r
            q.address = entries[i].binLow &+ (r.address - entries[i].objLow)
            out.append(q)
            open = (i, q)
        }
        close()
        return out
    }
}

/// A Mach-O binary's debug map: the `N_OSO` stabs `ld` leaves when it links without
/// `dsymutil`. Each names an object file (or `lib.a(member.o)`) whose DWARF describes part of
/// the binary, followed by `N_FUN`/`N_STSYM`/`N_GSYM` stabs giving where each of its symbols
/// ended up.
struct MachODebugMap {
    struct Object {
        var path: String
        var modTime: UInt64
        /// Symbol name → (binary address, size if known).
        var symbols: [(name: String, address: UInt64, size: UInt64?)] = []
    }

    var objects: [Object] = []

    static let N_GSYM: UInt8 = 0x20, N_FUN: UInt8 = 0x24, N_STSYM: UInt8 = 0x26, N_LCSYM: UInt8 = 0x28
    static let N_SO: UInt8 = 0x64, N_OSO: UInt8 = 0x66

    /// Reads the stabs of `image`'s symbol table (Mach-O only).
    init?(image: LoadedImage) {
        guard image.format == .machO, image.sliceOffset >= 0, image.sliceOffset + image.sliceSize <= image.file.size else { return nil }
        let b = UnsafeRawBufferPointer(start: image.file.base.advanced(by: image.sliceOffset), count: image.sliceSize)
        func u32(_ o: Int) -> UInt32 { o >= 0 && o + 4 <= b.count ? b.loadUnaligned(fromByteOffset: o, as: UInt32.self).littleEndian : 0 }
        func u64(_ o: Int) -> UInt64 { o >= 0 && o + 8 <= b.count ? b.loadUnaligned(fromByteOffset: o, as: UInt64.self).littleEndian : 0 }
        let magic = u32(0)
        guard magic == 0xfeed_facf || magic == 0xfeed_face else { return nil }
        let is64 = magic == 0xfeed_facf
        let ncmds = Int(u32(16))
        var off = is64 ? 32 : 28
        var symoff = 0, nsyms = 0, stroff = 0, strsize = 0
        for _ in 0..<min(ncmds, 4096) {
            let cmd = u32(off), size = Int(u32(off + 4))
            guard size >= 8 else { break }
            if cmd == 2 { // LC_SYMTAB
                symoff = Int(u32(off + 8)); nsyms = Int(u32(off + 12)); stroff = Int(u32(off + 16)); strsize = Int(u32(off + 20))
            }
            off += size
        }
        let esz = is64 ? 16 : 12
        guard nsyms > 0, symoff + nsyms * esz <= b.count, stroff + strsize <= b.count else { return nil }
        func name(_ strx: UInt32) -> String {
            let o = stroff + Int(strx)
            guard strx > 0, Int(strx) < strsize else { return "" }
            return ELFDebugFile.cString(b, at: o, limit: stroff + strsize)
        }
        // External definitions, for N_GSYM stabs (which carry no address).
        var externals: [String: UInt64] = [:]
        var stabs: [(type: UInt8, name: String, value: UInt64)] = []
        for i in 0..<nsyms {
            let o = symoff + i * esz
            let type = b[o + 4]
            let value = is64 ? u64(o + 8) : UInt64(u32(o + 8))
            if type & 0xe0 != 0 {
                stabs.append((type, name(u32(o)), value))
            } else if type & 0x0e == 0x0e, type & 0x01 != 0 { // N_SECT | N_EXT
                externals[name(u32(o))] = value
            }
        }
        var current: Object?
        var pendingFun: (name: String, address: UInt64)?
        for s in stabs {
            switch s.type {
            case Self.N_OSO:
                if let c = current { objects.append(c) }
                current = Object(path: s.name, modTime: s.value)
            case Self.N_SO where s.name.isEmpty:
                if let c = current { objects.append(c) }
                current = nil
            case Self.N_FUN:
                if s.name.isEmpty {
                    if let f = pendingFun { current?.symbols.append((f.name, f.address, s.value)) }
                    pendingFun = nil
                } else {
                    pendingFun = (s.name, s.value)
                }
            case Self.N_STSYM, Self.N_LCSYM:
                current?.symbols.append((s.name, s.value, nil))
            case Self.N_GSYM:
                if let a = externals[s.name] { current?.symbols.append((s.name, a, nil)) }
            default: break
            }
        }
        if let c = current { objects.append(c) }
        guard !objects.isEmpty else { return nil }
    }

    /// Loads one object's image: a plain `.o` path, or `lib.a(member.o)`.
    static func loadObject(_ path: String, architecture: CPUArchitecture) throws(SeeError) -> LoadedImage {
        let options = LoadOptions(architecture: architecture)
        if path.hasSuffix(")"), let open = path.lastIndex(of: "(") {
            let archive = String(path[..<open])
            let member = String(path[path.index(after: open)..<path.index(before: path.endIndex)])
            let file = try MappedFile(url: URL(fileURLWithPath: archive))
            let ar = try ArArchive(UnsafeRawBufferPointer(start: file.base, count: file.size))
            guard let e = ar.entries.first(where: { $0.name == member }) else { throw .notFound("\(member) is not in \(archive)") }
            let mem = try MappedFile(url: URL(fileURLWithPath: path), contents: Array(ar.bytes(of: e)))
            return try Loader.load(file: mem, options: options)
        }
        return try Loader.load(url: URL(fileURLWithPath: path), options: options)
    }

    /// The address map of one object: each debug-map symbol's object range → binary address.
    static func addressMap(_ o: Object, object img: LoadedImage) -> DWARFAddressMap {
        var byName: [String: UInt64] = [:]
        for s in img.symbols where byName[s.name] == nil { byName[s.name] = s.address }
        let sorted = Set(img.symbols.map(\.address)).sorted()
        func sectionEnd(_ a: UInt64) -> UInt64? { img.sections.first { $0.range.contains(a) }.map { $0.address &+ $0.size } }
        var entries: [DWARFAddressMap.Entry] = []
        for s in o.symbols {
            guard let objAddr = byName[s.name] else { continue }
            var size = s.size
            if size == nil || size == 0 {
                // Data: up to the next symbol of the object, within its section.
                let limit = sectionEnd(objAddr) ?? (objAddr &+ 1)
                var lo = 0, hi = sorted.count
                while lo < hi { let m = (lo + hi) / 2; if sorted[m] <= objAddr { lo = m + 1 } else { hi = m } }
                let next = lo < sorted.count ? min(sorted[lo], limit) : limit
                size = max(1, next &- objAddr)
            }
            entries.append(.init(objLow: objAddr, objHigh: objAddr &+ size!, binLow: s.address))
        }
        return DWARFAddressMap(entries)
    }
}

extension UnitResult {
    /// Moves a debug-map object's functions and globals to their addresses in the binary,
    /// dropping those the linker discarded (dead-stripped or coalesced).
    mutating func remap(_ map: DWARFAddressMap) {
        let f: (UInt64, Bool) -> UInt64? = { map.translate($0, end: $1) }
        var fns: [DWARFFunction] = [], fchains: [[UInt64]] = []
        for (i, fn) in functions.enumerated() {
            guard let m = fn.mappingAddresses(f) else { continue }
            fns.append(m)
            fchains.append(functionChains[i])
        }
        functions = fns
        functionChains = fchains
        var gs: [DWARFGlobal] = [], gchains: [[UInt64]] = []
        for (i, g) in globals.enumerated() {
            guard let a = map.translate(g.address) else { continue }
            var h = g
            h.address = a
            gs.append(h)
            gchains.append(globalChains[i])
        }
        globals = gs
        globalChains = gchains
    }
}
