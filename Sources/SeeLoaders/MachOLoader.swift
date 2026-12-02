import SeeCore
import SeeSleigh
import Foundation

/// Native Mach-O loader (thin and universal). Parses load commands, symbols, function starts,
/// stubs/GOT via the indirect symbol table, chained fixups, classic bind opcodes, the exports
/// trie and Objective-C metadata. Zero-copy: everything reads from the mapped file.
enum MachOLoader {
    // MARK: Constants
    static let LC_SEGMENT: UInt32 = 0x1, LC_SYMTAB: UInt32 = 0x2, LC_DYSYMTAB: UInt32 = 0xb
    static let LC_LOAD_DYLIB: UInt32 = 0xc, LC_SEGMENT_64: UInt32 = 0x19, LC_UUID: UInt32 = 0x1b
    static let LC_LOAD_WEAK_DYLIB: UInt32 = 0x8000_0018, LC_REEXPORT_DYLIB: UInt32 = 0x8000_001f
    static let LC_LAZY_LOAD_DYLIB: UInt32 = 0x20, LC_LOAD_UPWARD_DYLIB: UInt32 = 0x8000_0023
    static let LC_DYLD_INFO: UInt32 = 0x22, LC_DYLD_INFO_ONLY: UInt32 = 0x8000_0022
    static let LC_FUNCTION_STARTS: UInt32 = 0x26, LC_MAIN: UInt32 = 0x8000_0028
    static let LC_BUILD_VERSION: UInt32 = 0x32, LC_VERSION_MIN_MACOSX: UInt32 = 0x24
    static let LC_DYLD_EXPORTS_TRIE: UInt32 = 0x8000_0033, LC_DYLD_CHAINED_FIXUPS: UInt32 = 0x8000_0034
    static let LC_ENCRYPTION_INFO_64: UInt32 = 0x2c, LC_ENCRYPTION_INFO: UInt32 = 0x21

    static let CPU_TYPE_X86: UInt32 = 7, CPU_TYPE_X86_64: UInt32 = 0x0100_0007
    static let CPU_TYPE_ARM: UInt32 = 12, CPU_TYPE_ARM64: UInt32 = 0x0100_000c

    struct Slice { var offset: Int; var size: Int; var arch: CPUArchitecture }

    // MARK: Entry

    static func load(file: MappedFile, options: LoadOptions) throws(SeeError) -> LoadedImage {
        let slice = try selectSlice(file: file, preferred: options.architecture)
        return try parse(file: file, slice: slice)
    }

    static func arch(cputype: UInt32, subtype: UInt32) -> CPUArchitecture? {
        switch cputype {
        case CPU_TYPE_ARM64: (subtype & 0x00ff_ffff) == 2 ? .arm64e : .arm64
        case CPU_TYPE_X86_64: .x86_64
        case CPU_TYPE_X86: .x86
        case CPU_TYPE_ARM: .arm
        default:
            // Other CPU types (PowerPC, arm64_32 …): the bundled .opinion files.
            LanguageRegistry.shared.query(loader: .machO, primary: ["\(cputype).\(subtype & 0x00ff_ffff)", String(cputype)])
                .first.map { CPUArchitecture(language: $0.fullID) }
        }
    }

    static func selectSlice(file: MappedFile, preferred: CPUArchitecture?) throws(SeeError) -> Slice {
        var r = ByteReader(file.bytes, bigEndian: true)
        let magic = try r.read(UInt32.self)
        guard magic == 0xcafebabe || magic == 0xcafebabf else {
            let lr = ByteReader(file.bytes)
            let cputype: UInt32 = try lr.peek(UInt32.self, at: 4)
            let sub: UInt32 = try lr.peek(UInt32.self, at: 8)
            guard let a = arch(cputype: cputype, subtype: sub) else {
                throw .unsupported(String(format: "Mach-O CPU type 0x%x is not supported (arm64, arm64e, x86_64, x86, arm are).", cputype))
            }
            return Slice(offset: 0, size: file.size, arch: a)
        }
        let is64 = magic == 0xcafebabf
        let n = try r.read(UInt32.self)
        guard n > 0, n < 64 else { throw .malformed("universal header lists \(n) slices") }
        var slices: [Slice] = []
        for _ in 0..<n {
            let cputype = try r.read(UInt32.self), sub = try r.read(UInt32.self)
            let off: UInt64, size: UInt64
            if is64 {
                off = try r.read(UInt64.self); size = try r.read(UInt64.self)
                try r.skip(8)
            } else {
                off = UInt64(try r.read(UInt32.self)); size = UInt64(try r.read(UInt32.self))
                try r.skip(4)
            }
            guard off + size <= UInt64(file.size) else { throw .malformed("universal slice beyond end of file") }
            if let a = arch(cputype: cputype, subtype: sub) {
                slices.append(Slice(offset: Int(off), size: Int(size), arch: a))
            }
        }
        if let p = preferred {
            if let s = slices.first(where: { $0.arch == p }) { return s }
            throw .notFound("architecture \(p.rawValue) not in universal binary (available: \(slices.map(\.arch.rawValue).joined(separator: ", ")))")
        }
        for want in [CPUArchitecture.arm64e, .arm64, .x86_64, .x86, .arm] {
            if let s = slices.first(where: { $0.arch == want }) { return s }
        }
        throw .unsupported("universal binary has no supported architecture")
    }

    // MARK: Parse

    /// `headerOffset` places the Mach-O header inside the slice (fileset entries, whose file
    /// offsets are relative to the whole collection); `extraFixups` adds fixups that live in an
    /// enclosing collection (kept when they fall inside this image's segments).
    static func parse(file: MappedFile, slice: Slice, headerOffset: Int = 0, extraFixups: [Address: Fixup] = [:]) throws(SeeError) -> LoadedImage {
        let buf = UnsafeRawBufferPointer(rebasing: file.bytes[slice.offset..<(slice.offset + slice.size)])
        var r = ByteReader(buf, offset: headerOffset)
        let magic = try r.read(UInt32.self)
        guard magic == 0xfeedfacf || magic == 0xfeedface else {
            throw .malformed(String(format: "bad Mach-O magic 0x%08x", magic))
        }
        let is64 = magic == 0xfeedfacf
        _ = try r.read(UInt32.self) // cputype
        _ = try r.read(UInt32.self) // subtype
        let filetype = try r.read(UInt32.self)
        let ncmds = try r.read(UInt32.self)
        let sizeofcmds = try r.read(UInt32.self)
        _ = try r.read(UInt32.self) // flags
        if is64 { try r.skip(4) }
        guard Int(sizeofcmds) <= r.remaining else { throw .malformed("load commands exceed file") }

        var segments: [Segment] = []
        var sections: [Section] = []
        var libraries: [String] = []
        var symtab: (symoff: UInt32, nsyms: UInt32, stroff: UInt32, strsize: UInt32)?
        var indirect: (off: UInt32, count: UInt32)?
        var functionStartsCmd: (off: UInt32, size: UInt32)?
        var chainedCmd: (off: UInt32, size: UInt32)?
        var exportsTrie: (off: UInt32, size: UInt32)?
        var dyldInfo: [UInt32]?
        var mainOffset: UInt64?
        var uuid: String?
        var platform: String?
        var minOS: String?
        var encrypted = false

        var cmdOff = r.offset
        for _ in 0..<ncmds {
            let cmd: UInt32 = try r.peek(UInt32.self, at: cmdOff)
            let cmdsize: UInt32 = try r.peek(UInt32.self, at: cmdOff + 4)
            guard cmdsize >= 8, cmdOff + Int(cmdsize) <= buf.count else { throw .malformed("bad load command size at \(cmdOff)") }
            var c = ByteReader(buf, offset: cmdOff + 8)
            switch cmd {
            case LC_SEGMENT_64, LC_SEGMENT:
                let seg64 = cmd == LC_SEGMENT_64
                let segname = c.fixedString(at: c.offset, length: 16); try c.skip(16)
                let vmaddr = seg64 ? try c.read(UInt64.self) : UInt64(try c.read(UInt32.self))
                let vmsize = seg64 ? try c.read(UInt64.self) : UInt64(try c.read(UInt32.self))
                let fileoff = seg64 ? try c.read(UInt64.self) : UInt64(try c.read(UInt32.self))
                let filesize = seg64 ? try c.read(UInt64.self) : UInt64(try c.read(UInt32.self))
                _ = try c.read(UInt32.self) // maxprot
                let initprot = try c.read(UInt32.self)
                let nsects = try c.read(UInt32.self)
                _ = try c.read(UInt32.self)
                var prot: Protection = []
                if initprot & 1 != 0 { prot.insert(.read) }
                if initprot & 2 != 0 { prot.insert(.write) }
                if initprot & 4 != 0 { prot.insert(.execute) }
                segments.append(Segment(name: segname, vmaddr: vmaddr, vmsize: vmsize, fileOffset: fileoff, fileSize: filesize, protection: prot))
                for _ in 0..<nsects {
                    let sectname = c.fixedString(at: c.offset, length: 16)
                    let sseg = c.fixedString(at: c.offset + 16, length: 16)
                    try c.skip(32)
                    let addr = seg64 ? try c.read(UInt64.self) : UInt64(try c.read(UInt32.self))
                    let size = seg64 ? try c.read(UInt64.self) : UInt64(try c.read(UInt32.self))
                    let offset = try c.read(UInt32.self)
                    try c.skip(12) // align, reloff, nreloc
                    let flags = try c.read(UInt32.self)
                    let r1 = try c.read(UInt32.self), r2 = try c.read(UInt32.self)
                    if seg64 { try c.skip(4) }
                    let kind = sectionKind(segment: sseg, name: sectname, flags: flags)
                    sections.append(Section(segment: sseg, name: sectname, address: addr, size: size, fileOffset: UInt64(offset),
                                            kind: kind, reserved1: r1, reserved2: r2))
                }
            case LC_SYMTAB:
                symtab = (try c.read(UInt32.self), try c.read(UInt32.self), try c.read(UInt32.self), try c.read(UInt32.self))
            case LC_DYSYMTAB:
                try c.skip(48)
                indirect = (try c.read(UInt32.self), try c.read(UInt32.self))
            case LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB:
                let nameOff = try c.read(UInt32.self)
                libraries.append(c.cString(at: cmdOff + Int(nameOff), limit: Int(cmdsize)) ?? "?")
            case LC_UUID:
                let bytes = (0..<16).compactMap { try? c.peek(UInt8.self, at: c.offset + $0) }
                uuid = formatUUID(bytes)
            case LC_MAIN:
                mainOffset = try c.read(UInt64.self)
            case LC_FUNCTION_STARTS:
                functionStartsCmd = (try c.read(UInt32.self), try c.read(UInt32.self))
            case LC_DYLD_CHAINED_FIXUPS:
                chainedCmd = (try c.read(UInt32.self), try c.read(UInt32.self))
            case LC_DYLD_EXPORTS_TRIE:
                exportsTrie = (try c.read(UInt32.self), try c.read(UInt32.self))
            case LC_DYLD_INFO, LC_DYLD_INFO_ONLY:
                dyldInfo = try (0..<10).map { _ throws(SeeError) in try c.read(UInt32.self) }
            case LC_BUILD_VERSION:
                let p = try c.read(UInt32.self), minos = try c.read(UInt32.self)
                platform = platformName(p)
                minOS = versionString(minos)
            case LC_VERSION_MIN_MACOSX:
                platform = "macOS"
                minOS = versionString(try c.read(UInt32.self))
            case LC_ENCRYPTION_INFO_64, LC_ENCRYPTION_INFO:
                try c.skip(8)
                encrypted = try c.read(UInt32.self) != 0
            default:
                break
            }
            cmdOff += Int(cmdsize)
        }

        let textSeg = segments.first { $0.fileOffset == 0 && $0.fileSize > 0 } ?? segments.first { $0.name == "__TEXT" }
        let imageBase = textSeg?.vmaddr ?? 0
        let ptrSize = slice.arch.pointerSize

        // Symbols
        var symbols: [ImageSymbol] = []
        var symbolNames: [String] = []  // by symbol index (for indirect table)
        var undefinedOrdinals: [Int: Int] = [:]
        if let st = symtab {
            let entSize = is64 ? 16 : 12
            symbolNames.reserveCapacity(Int(st.nsyms))
            let strBase = Int(st.stroff)
            for i in 0..<Int(st.nsyms) {
                let o = Int(st.symoff) + i * entSize
                guard o + entSize <= buf.count else { break }
                let strx: UInt32 = try r.peek(UInt32.self, at: o)
                let type: UInt8 = try r.peek(UInt8.self, at: o + 4)
                let sect: UInt8 = try r.peek(UInt8.self, at: o + 5)
                let desc: UInt16 = try r.peek(UInt16.self, at: o + 6)
                let value: UInt64 = is64 ? try r.peek(UInt64.self, at: o + 8) : UInt64(try r.peek(UInt32.self, at: o + 8))
                let name = strx < st.strsize ? (r.cString(at: strBase + Int(strx), limit: 4096) ?? "") : ""
                symbolNames.append(name)
                if type & 0xe0 != 0 { continue } // stab
                let ntype = type & 0x0e
                if ntype == 0x0e, sect != 0, !name.isEmpty {
                    let secIndex = Int(sect) - 1
                    let isCode = secIndex < sections.count && (sections[secIndex].kind == .code)
                    symbols.append(ImageSymbol(name: name, address: value, kind: isCode ? .function : .data,
                                               isExported: type & 0x01 != 0, size: nil))
                } else if ntype == 0 {
                    undefinedOrdinals[i] = Int((desc >> 8) & 0xff)
                }
            }
        }

        // Import names table (shared by stubs, chained fixups and bind opcodes)
        var importNames: [String] = []
        var importIndex: [String: Int] = [:]
        func intern(_ name: String) -> Int {
            if let i = importIndex[name] { return i }
            importNames.append(name)
            importIndex[name] = importNames.count - 1
            return importNames.count - 1
        }
        var importLibraries: [String: String] = [:]

        // Indirect symbols → stubs and pointer slots
        var imports: [ImportRef] = []
        if let ind = indirect {
            for sec in sections where sec.kind == .symbolStubs || sec.kind == .nonLazyPointers || sec.kind == .lazyPointers {
                let isStub = sec.kind == .symbolStubs
                let entry = isStub ? Int(sec.reserved2) : ptrSize
                guard entry > 0 else { continue }
                let count = Int(sec.size) / entry
                for j in 0..<count {
                    let idxOff = Int(ind.off) + (Int(sec.reserved1) + j) * 4
                    guard let symIndex: UInt32 = try? r.peek(UInt32.self, at: idxOff) else { break }
                    if symIndex & 0xc000_0000 != 0 { continue }
                    guard Int(symIndex) < symbolNames.count else { continue }
                    let name = symbolNames[Int(symIndex)]
                    guard !name.isEmpty else { continue }
                    var lib: String?
                    if let ord = undefinedOrdinals[Int(symIndex)], ord > 0, ord <= libraries.count { lib = libraries[ord - 1] }
                    if let lib { importLibraries[name] = lib }
                    _ = intern(name)
                    imports.append(ImportRef(name: name, library: lib, address: sec.address + UInt64(j * entry), site: isStub ? .stub : .pointer))
                }
            }
        }

        // Fixups
        var fixups: [Address: Fixup] = [:]
        if let ch = chainedCmd {
            parseChainedFixups(buf: buf, off: Int(ch.off), size: Int(ch.size), segments: segments, imageBase: imageBase,
                               libraries: libraries, intern: intern, importLibraries: &importLibraries, fixups: &fixups)
        } else if let info = dyldInfo {
            for (o, s) in [(info[2], info[3]), (info[4], info[5]), (info[6], info[7])] where s > 0 {
                parseBindOpcodes(buf: buf, off: Int(o), size: Int(s), segments: segments, ptrSize: ptrSize,
                                 libraries: libraries, intern: intern, importLibraries: &importLibraries, fixups: &fixups)
            }
        }
        if !extraFixups.isEmpty {
            let ranges = segments.filter { $0.vmsize > 0 }.map(\.range)
            for (a, f) in extraFixups where fixups[a] == nil && ranges.contains(where: { $0.contains(a) }) { fixups[a] = f }
        }
        // Pointer-slot imports discovered only via fixups (e.g. __auth_got without indirect entries)
        let knownSlots = Set(imports.map(\.address))
        for (addr, f) in fixups {
            if case .bind(let i, _) = f, !knownSlots.contains(addr) {
                if let sec = sections.first(where: { $0.range.contains(addr) }),
                   sec.kind == .nonLazyPointers || sec.name.contains("got") {
                    imports.append(ImportRef(name: importNames[i], library: importLibraries[importNames[i]], address: addr, site: .pointer))
                }
            }
        }

        // Exports trie (adds exported symbols missing from a stripped symtab)
        let trie = exportsTrie ?? dyldInfo.flatMap { ($0[8] > 0) ? ($0[8], $0[9]) : nil }
        if let t = trie {
            let existing = Set(symbols.map(\.address))
            for (name, addr) in parseExportTrie(buf: buf, off: Int(t.0), size: Int(t.1), imageBase: imageBase) where !existing.contains(addr) {
                let isCode = sections.first { $0.range.contains(addr) }?.kind == .code
                symbols.append(ImageSymbol(name: name, address: addr, kind: isCode ? .function : .data, isExported: true, size: nil))
            }
        }

        // Function starts
        var functionStarts: [Address] = []
        if let fs = functionStartsCmd, fs.size > 0 {
            var fr = ByteReader(UnsafeRawBufferPointer(rebasing: buf[Int(fs.off)..<min(buf.count, Int(fs.off + fs.size))]))
            var addr = imageBase
            while fr.remaining > 0 {
                guard let d = try? fr.uleb128(), d != 0 else { break }
                addr &+= d
                functionStarts.append(addr)
            }
        }

        var entries: [EntryPoint] = []
        if let m = mainOffset { entries.append(EntryPoint(name: "main", address: imageBase + m)) }

        if filetype == 1, is64 {
            // MH_OBJECT: apply relocations, give undefined symbols EXTERNAL slots (MachOObject.swift).
            MachOObject.relocate(file: file, sliceOffset: slice.offset, buf: buf, arch: slice.arch, segments: &segments,
                                 sections: &sections, symbols: &symbols, imports: &imports, fixups: &fixups, intern: intern)
        }
        let image = LoadedImage(
            file: file, format: .machO, architecture: slice.arch, sliceOffset: slice.offset, sliceSize: slice.size,
            fileType: fileTypeName(filetype) + (encrypted ? " (encrypted)" : ""), segments: segments, sections: sections,
            symbols: symbols, imports: imports.map { var i = $0; i.library = i.library ?? importLibraries[i.name]; return i },
            importNames: importNames, libraries: libraries, entryPoints: entries, functionStarts: functionStarts, fixups: fixups,
            uuid: uuid, platform: platform, minOS: minOS, imageBase: imageBase, objc: ObjCMetadata())
        // ObjC parsing needs pointer resolution through the finished image.
        let objc = ObjCParser.parse(image)
        return LoadedImage(
            file: file, format: .machO, architecture: slice.arch, sliceOffset: slice.offset, sliceSize: slice.size,
            fileType: image.fileType, segments: segments, sections: sections, symbols: image.symbols, imports: image.imports,
            importNames: importNames, libraries: libraries, entryPoints: entries, functionStarts: functionStarts, fixups: fixups,
            uuid: uuid, platform: platform, minOS: minOS, imageBase: imageBase, objc: objc)
    }

    static func sectionKind(segment: String, name: String, flags: UInt32) -> Section.Kind {
        let type = flags & 0xff
        switch type {
        case 1, 0xc, 0x12: return .zeroFill
        case 2: return name == "__objc_methname" ? .objcMethodNames : name == "__objc_classname" ? .objcClassNames : .cstrings
        case 6: return .nonLazyPointers
        case 7: return .lazyPointers
        case 8: return .symbolStubs
        default: break
        }
        if flags & 0x8000_0000 != 0 || flags & 0x400 != 0 { return .code }
        switch name {
        case "__objc_classlist": return .objcClassList
        case "__objc_selrefs": return .objcSelRefs
        case "__objc_classrefs", "__objc_superrefs": return .objcClassRefs
        case "__objc_catlist": return .objcCategoryList
        case "__objc_methname": return .objcMethodNames
        case "__objc_classname": return .objcClassNames
        case "__cfstring": return .cfStrings
        case "__ustring": return .utf16Strings
        case "__got", "__auth_got": return .nonLazyPointers
        case "__const", "__auth_ptr", "__objc_const", "__objc_data": return .constData
        default: break
        }
        if name.hasPrefix("__swift5_") { return .swiftMetadata }
        if segment == "__TEXT" && name == "__text" { return .code }
        return .data
    }

    // MARK: Chained fixups

    static func parseChainedFixups(buf: UnsafeRawBufferPointer, off: Int, size: Int, segments: [Segment], imageBase: Address,
                                   libraries: [String], intern: (String) -> Int,
                                   importLibraries: inout [String: String], fixups: inout [Address: Fixup]) {
        guard off >= 0, off + size <= buf.count, size >= 28 else { return }
        let r = ByteReader(buf)
        guard let startsOff: UInt32 = try? r.peek(UInt32.self, at: off + 4),
              let importsOff: UInt32 = try? r.peek(UInt32.self, at: off + 8),
              let symbolsOff: UInt32 = try? r.peek(UInt32.self, at: off + 12),
              let importsCount: UInt32 = try? r.peek(UInt32.self, at: off + 16),
              let importsFormat: UInt32 = try? r.peek(UInt32.self, at: off + 20) else { return }

        // Imports → global import indices
        var ordinalToImport: [Int] = []
        ordinalToImport.reserveCapacity(Int(importsCount))
        var addends: [Int64] = []
        for i in 0..<Int(importsCount) {
            var libOrdinal = 0
            var nameOffset = 0
            var addend: Int64 = 0
            switch importsFormat {
            case 1:
                guard let v: UInt32 = try? r.peek(UInt32.self, at: off + Int(importsOff) + i * 4) else { return }
                libOrdinal = Int(Int8(truncatingIfNeeded: v & 0xff)); nameOffset = Int(v >> 9)
            case 2:
                guard let v: UInt32 = try? r.peek(UInt32.self, at: off + Int(importsOff) + i * 8),
                      let a: Int32 = try? r.peek(Int32.self, at: off + Int(importsOff) + i * 8 + 4) else { return }
                libOrdinal = Int(Int8(truncatingIfNeeded: v & 0xff)); nameOffset = Int(v >> 9); addend = Int64(a)
            case 3:
                guard let v: UInt64 = try? r.peek(UInt64.self, at: off + Int(importsOff) + i * 16),
                      let a: Int64 = try? r.peek(Int64.self, at: off + Int(importsOff) + i * 16 + 8) else { return }
                libOrdinal = Int(Int16(truncatingIfNeeded: v & 0xffff)); nameOffset = Int(v >> 32); addend = a
            default:
                return
            }
            let name = r.cString(at: off + Int(symbolsOff) + nameOffset) ?? "import_\(i)"
            if libOrdinal > 0, libOrdinal <= libraries.count { importLibraries[name] = libraries[libOrdinal - 1] }
            ordinalToImport.append(intern(name))
            addends.append(addend)
        }

        // Starts in image
        let sii = off + Int(startsOff)
        guard let segCount: UInt32 = try? r.peek(UInt32.self, at: sii) else { return }
        for s in 0..<Int(segCount) {
            guard let segInfoOff: UInt32 = try? r.peek(UInt32.self, at: sii + 4 + s * 4), segInfoOff != 0 else { continue }
            let sis = sii + Int(segInfoOff)
            guard let pageSize: UInt16 = try? r.peek(UInt16.self, at: sis + 4),
                  let format: UInt16 = try? r.peek(UInt16.self, at: sis + 6),
                  let segOffset: UInt64 = try? r.peek(UInt64.self, at: sis + 8),
                  let pageCount: UInt16 = try? r.peek(UInt16.self, at: sis + 20) else { continue }
            // 7: arm64e kernel, 8: 64-bit kernel cache, 11: x86-64 kernel cache (offsets from the
            // collection's base).
            let stride: UInt64 = switch format { case 2, 6, 7, 8: 4; case 11: 1; default: 8 }
            guard [1, 2, 6, 7, 8, 9, 11, 12].contains(format) else { continue }
            for p in 0..<Int(pageCount) {
                guard let start: UInt16 = try? r.peek(UInt16.self, at: sis + 22 + p * 2) else { break }
                if start == 0xffff { continue }
                if start & 0x8000 != 0 { continue } // DYLD_CHAINED_PTR_START_MULTI (32-bit only)
                var addr = imageBase + segOffset + UInt64(p) * UInt64(pageSize) + UInt64(start)
                var guardCount = 0
                while guardCount < 1 << 16 {
                    guardCount += 1
                    guard let fo = fileOffset(addr, segments), fo + 8 <= buf.count,
                          let raw: UInt64 = try? r.peek(UInt64.self, at: fo) else { break }
                    var next: UInt64 = 0
                    switch format {
                    case 8, 11: // DYLD_CHAINED_PTR_64_KERNEL_CACHE / X86_64_KERNEL_CACHE: rebases only
                        next = (raw >> 51) & 0xfff
                        fixups[addr] = .rebase(target: imageBase + (raw & 0x3fff_ffff))
                    case 2, 6: // DYLD_CHAINED_PTR_64 / _OFFSET
                        let bind = raw >> 63 != 0
                        next = (raw >> 51) & 0xfff
                        if bind {
                            let ord = Int(raw & 0xff_ffff)
                            let addend = Int64((raw >> 24) & 0xff)
                            if ord < ordinalToImport.count { fixups[addr] = .bind(importIndex: ordinalToImport[ord], addend: addend + addends[ord]) }
                        } else {
                            let target = raw & 0xf_ffff_ffff
                            let high8 = (raw >> 36) & 0xff
                            let t = format == 6 ? imageBase + target : target
                            fixups[addr] = .rebase(target: (high8 << 56) | t)
                        }
                    default: // ARM64E variants
                        let auth = raw >> 63 != 0
                        let bind = (raw >> 62) & 1 != 0
                        next = (raw >> 51) & 0x7ff
                        if bind {
                            let ord = format == 12 ? Int(raw & 0xff_ffff) : Int(raw & 0xffff)
                            var addend: Int64 = 0
                            if !auth {
                                let a = Int64((raw >> 32) & 0x7ffff)
                                addend = (a & 0x40000) != 0 ? a | ~0x7ffff : a
                            }
                            if ord < ordinalToImport.count { fixups[addr] = .bind(importIndex: ordinalToImport[ord], addend: addend + addends[ord]) }
                        } else if auth {
                            fixups[addr] = .rebase(target: imageBase + (raw & 0xffff_ffff))
                        } else {
                            let target = raw & 0x7ff_ffff_ffff
                            let high8 = (raw >> 43) & 0xff
                            let t = format == 1 ? target : imageBase + target
                            fixups[addr] = .rebase(target: (high8 << 56) | t)
                        }
                    }
                    if next == 0 { break }
                    addr += next * stride
                }
            }
        }
    }

    static func fileOffset(_ addr: Address, _ segments: [Segment]) -> Int? {
        for s in segments where s.fileSize > 0 && addr >= s.vmaddr && addr < s.vmaddr + s.fileSize {
            return Int(s.fileOffset + (addr - s.vmaddr))
        }
        return nil
    }

    // MARK: Classic bind opcodes

    static func parseBindOpcodes(buf: UnsafeRawBufferPointer, off: Int, size: Int, segments: [Segment], ptrSize: Int,
                                 libraries: [String], intern: (String) -> Int,
                                 importLibraries: inout [String: String], fixups: inout [Address: Fixup]) {
        guard off >= 0, off + size <= buf.count else { return }
        var r = ByteReader(UnsafeRawBufferPointer(rebasing: buf[off..<(off + size)]))
        var ordinal = 0
        var symbol = ""
        var addend: Int64 = 0
        var segIndex = 0
        var segOffset: UInt64 = 0
        let ps = UInt64(ptrSize)
        func addr() -> Address? {
            guard segIndex < segments.count else { return nil }
            return segments[segIndex].vmaddr + segOffset
        }
        func bind() {
            guard let a = addr(), !symbol.isEmpty else { return }
            if ordinal > 0, ordinal <= libraries.count { importLibraries[symbol] = libraries[ordinal - 1] }
            fixups[a] = .bind(importIndex: intern(symbol), addend: addend)
        }
        while r.remaining > 0 {
            guard let byte = try? r.read(UInt8.self) else { break }
            let op = byte & 0xf0, imm = byte & 0x0f
            do {
                switch op {
                case 0x00: break // DONE (lazy streams continue)
                case 0x10: ordinal = Int(imm)
                case 0x20: ordinal = Int(try r.uleb128())
                case 0x30: ordinal = imm == 0 ? 0 : Int(Int8(bitPattern: 0xf0 | imm))
                case 0x40:
                    symbol = r.cString(at: r.offset) ?? ""
                    try r.skip(symbol.utf8.count + 1)
                case 0x50: break
                case 0x60: addend = try r.sleb128()
                case 0x70: segIndex = Int(imm); segOffset = try r.uleb128()
                case 0x80: segOffset &+= try r.uleb128()
                case 0x90: bind(); segOffset &+= ps
                case 0xa0: bind(); segOffset &+= ps &+ (try r.uleb128())
                case 0xb0: bind(); segOffset &+= ps &+ UInt64(imm) * ps
                case 0xc0:
                    let count = try r.uleb128(), skip = try r.uleb128()
                    for _ in 0..<min(count, 1 << 20) { bind(); segOffset &+= ps &+ skip }
                default: return
                }
            } catch { return }
        }
    }

    // MARK: Exports trie

    static func parseExportTrie(buf: UnsafeRawBufferPointer, off: Int, size: Int, imageBase: Address) -> [(String, Address)] {
        guard off >= 0, off + size <= buf.count, size > 0 else { return [] }
        let trie = UnsafeRawBufferPointer(rebasing: buf[off..<(off + size)])
        var out: [(String, Address)] = []
        var stack: [(Int, String)] = [(0, "")]
        var visited = Set<Int>()
        while let (nodeOff, prefix) = stack.popLast() {
            guard visited.insert(nodeOff).inserted, nodeOff < trie.count else { continue }
            var r = ByteReader(trie, offset: nodeOff)
            guard let terminalSize = try? r.uleb128() else { continue }
            let childrenOff = r.offset + Int(terminalSize)
            if terminalSize > 0, let flags = try? r.uleb128() {
                if flags & 0x08 == 0, let a = try? r.uleb128() { out.append((prefix, imageBase &+ a)) }
            }
            guard childrenOff < trie.count else { continue }
            r.offset = childrenOff
            guard let count = try? r.read(UInt8.self) else { continue }
            for _ in 0..<count {
                guard let edge = r.cString(at: r.offset) else { break }
                r.offset += edge.utf8.count + 1
                guard let child = try? r.uleb128() else { break }
                stack.append((Int(child), prefix + edge))
            }
        }
        return out
    }

    // MARK: Helpers

    static func formatUUID(_ b: [UInt8]) -> String? {
        guard b.count == 16 else { return nil }
        let hex = b.map { String(format: "%02X", $0) }
        return "\(hex[0..<4].joined())-\(hex[4..<6].joined())-\(hex[6..<8].joined())-\(hex[8..<10].joined())-\(hex[10..<16].joined())"
    }

    static func versionString(_ v: UInt32) -> String { "\(v >> 16).\((v >> 8) & 0xff).\(v & 0xff)" }

    static func platformName(_ p: UInt32) -> String {
        switch p {
        case 1: "macOS"; case 2: "iOS"; case 3: "tvOS"; case 4: "watchOS"; case 5: "bridgeOS"
        case 6: "Mac Catalyst"; case 7: "iOS Simulator"; case 8: "tvOS Simulator"; case 9: "watchOS Simulator"
        case 10: "DriverKit"; case 11: "visionOS"; case 12: "visionOS Simulator"
        default: "platform \(p)"
        }
    }

    static func fileTypeName(_ t: UInt32) -> String {
        switch t {
        case 1: "object"; case 2: "executable"; case 6: "dylib"; case 7: "dylinker"; case 8: "bundle"
        case 9: "dylib stub"; case 10: "dSYM"; case 11: "kext"; case 12: "fileset"
        default: "type \(t)"
        }
    }
}
