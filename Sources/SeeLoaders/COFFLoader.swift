import SeeCore
import Foundation

/// COFF object files (`.obj`): the regular header and the `/bigobj` extended header, on x86-64,
/// i386, ARM64 (and ARM64EC) and ARMv7 (Thumb-2). Objects have no addresses, so, like the ELF
/// relocatable loader, sections are laid out from the base (`rawBase`, default 0x10000) at their
/// alignment, followed by a `COMMON` block and an `EXTERNAL` block with one slot per undefined
/// symbol. Relocations are applied to the private mapping, so code and data read as linked.
enum COFFLoader {
    static let machineAMD64: UInt16 = 0x8664, machineI386: UInt16 = 0x014c, machineARM64: UInt16 = 0xaa64
    static let machineARM64EC: UInt16 = 0xa641, machineARM64X: UInt16 = 0xa64e, machineARMNT: UInt16 = 0x01c4
    static let machineARM: UInt16 = 0x01c0

    /// `{D1BAA1C7-BAEE-4ba9-AF20-FAF66AA4DCB8}`, the bigobj class id.
    static let bigobjClassID: [UInt8] = [0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b,
                                         0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8]

    struct Header {
        var machine: UInt16
        var sectionCount: Int
        var sectionTable: Int
        var symbolTable: Int
        var symbolCount: Int
        var bigobj: Bool
        var symbolSize: Int { bigobj ? 20 : 18 }
    }

    static let knownMachines: Set<UInt16> = [machineAMD64, machineI386, machineARM64, machineARM64EC, machineARM64X, machineARMNT, machineARM]

    /// The object header, or nil when `buf` does not look like a COFF object.
    static func header(_ buf: UnsafeRawBufferPointer) -> Header? {
        let r = ByteReader(buf)
        guard buf.count >= 20, let sig1 = try? r.peek(UInt16.self, at: 0), let sig2 = try? r.peek(UInt16.self, at: 2) else { return nil }
        if sig1 == 0, sig2 == 0xffff {
            // bigobj (an import object has version 0)
            guard buf.count >= 56, let version = try? r.peek(UInt16.self, at: 4), version >= 2,
                  Array(buf[12..<28]) == bigobjClassID,
                  let machine = try? r.peek(UInt16.self, at: 6),
                  let n = try? r.peek(UInt32.self, at: 44), let symOff = try? r.peek(UInt32.self, at: 48),
                  let nsyms = try? r.peek(UInt32.self, at: 52) else { return nil }
            let h = Header(machine: machine, sectionCount: Int(n), sectionTable: 56, symbolTable: Int(symOff), symbolCount: Int(nsyms), bigobj: true)
            return valid(h, buf.count) ? h : nil
        }
        guard knownMachines.contains(sig1),
              let n = try? r.peek(UInt16.self, at: 2), n > 0, n < 0xff00,
              let symOff = try? r.peek(UInt32.self, at: 8), let nsyms = try? r.peek(UInt32.self, at: 12),
              let optSize = try? r.peek(UInt16.self, at: 16), optSize == 0 else { return nil }
        let h = Header(machine: sig1, sectionCount: Int(n), sectionTable: 20, symbolTable: Int(symOff), symbolCount: Int(nsyms), bigobj: false)
        return valid(h, buf.count) ? h : nil
    }

    private static func valid(_ h: Header, _ size: Int) -> Bool {
        guard h.sectionTable + h.sectionCount * 40 <= size else { return false }
        if h.symbolTable == 0 { return h.symbolCount == 0 }
        return h.symbolTable + h.symbolCount * h.symbolSize <= size
    }

    static func machineName(_ m: UInt16) -> String {
        switch m {
        case machineAMD64: "x86-64"
        case machineI386: "i386"
        case machineARM64: "ARM64"
        case machineARM64EC: "ARM64EC"
        case machineARM64X: "ARM64X"
        case machineARMNT: "ARMv7 Thumb-2"
        case machineARM: "ARM"
        default: String(format: "0x%04x", m)
        }
    }

    struct SectionHeader {
        var index: Int          // 1-based
        var name: String
        var rawSize: UInt64
        var rawOffset: UInt64
        var relocOffset: Int
        var relocCount: Int
        var characteristics: UInt32
        var isCode: Bool { characteristics & 0x20 != 0 || characteristics & 0x2000_0000 != 0 }
        var isBSS: Bool { characteristics & 0x80 != 0 }
        var isWrite: Bool { characteristics & 0x8000_0000 != 0 }
        var alignment: UInt64 {
            let n = (characteristics >> 20) & 0xf
            return n == 0 ? 16 : 1 << UInt64(n - 1)
        }
        /// Linker directives, debug info and other sections the linker drops.
        var isDropped: Bool { characteristics & 0xa00 != 0 || name.hasPrefix(".debug$") || name == ".llvm_addrsig" }
    }

    struct RawSymbol {
        var name: String
        var value: UInt32
        var section: Int32
        var type: UInt16
        var storageClass: UInt8
        var auxCount: Int
    }

    // MARK: Load

    static func load(file: MappedFile, options: LoadOptions) throws(SeeError) -> LoadedImage {
        let buf = file.bytes
        guard let h = header(buf) else { throw .malformed("not a COFF object") }
        let r = ByteReader(buf)
        let arch: CPUArchitecture
        let language: String?
        switch h.machine {
        case machineAMD64: arch = .x86_64; language = "x86:LE:64:default:windows"
        case machineI386: arch = .x86; language = "x86:LE:32:default:windows"
        case machineARM64, machineARM64EC, machineARM64X: arch = .arm64; language = "AARCH64:LE:64:v8A:windows"
        case machineARMNT: arch = .arm; language = "ARM:LE:32:v8T:windows" // Thumb-2 only
        case machineARM: arch = .arm; language = nil
        default: throw .unsupported("COFF machine \(machineName(h.machine)) is not supported (x86-64, i386, ARM64, ARMv7 are)")
        }
        if let want = options.architecture, want != arch, !(want == .arm64e && arch == .arm64) {
            throw .notFound("architecture \(want.rawValue) not in this COFF object (it is \(arch.rawValue))")
        }

        // String table follows the symbol table.
        let strTab = h.symbolTable + h.symbolCount * h.symbolSize
        let strSize = h.symbolTable > 0 && strTab + 4 <= buf.count ? Int((try? r.peek(UInt32.self, at: strTab)) ?? 0) : 0
        func longName(_ off: Int) -> String? {
            guard off >= 4, off < strSize, strTab + off < buf.count else { return nil }
            return r.cString(at: strTab + off, limit: strSize - off)
        }

        // Section headers
        var shdrs: [SectionHeader] = []
        for i in 0..<h.sectionCount {
            let o = h.sectionTable + i * 40
            var name = r.fixedString(at: o, length: 8)
            if name.hasPrefix("/") {
                if name.hasPrefix("//") {
                    // base64 offset (very large string tables)
                    name = longName(Self.base64Offset(String(name.dropFirst(2)))) ?? name
                } else if let n = Int(name.dropFirst()) { name = longName(n) ?? name }
            }
            let c = try r.peek(UInt32.self, at: o + 36)
            var relocCount = Int(try r.peek(UInt16.self, at: o + 32))
            var relocOff = Int(try r.peek(UInt32.self, at: o + 24))
            if c & 0x0100_0000 != 0, relocCount == 0xffff, relocOff + 10 <= buf.count {
                // IMAGE_SCN_LNK_NRELOC_OVFL: the first entry holds the count.
                relocCount = Int(try r.peek(UInt32.self, at: relocOff)) - 1
                relocOff += 10
            }
            shdrs.append(SectionHeader(index: i + 1, name: name, rawSize: UInt64(try r.peek(UInt32.self, at: o + 16)),
                                       rawOffset: UInt64(try r.peek(UInt32.self, at: o + 20)),
                                       relocOffset: relocOff, relocCount: max(0, relocCount), characteristics: c))
        }

        // Symbols
        var syms: [RawSymbol?] = []
        syms.reserveCapacity(h.symbolCount)
        var i = 0
        while i < h.symbolCount {
            let o = h.symbolTable + i * h.symbolSize
            let name: String
            if (try r.peek(UInt32.self, at: o)) == 0 {
                name = longName(Int(try r.peek(UInt32.self, at: o + 4))) ?? ""
            } else {
                name = r.fixedString(at: o, length: 8)
            }
            let value = try r.peek(UInt32.self, at: o + 8)
            let section: Int32 = h.bigobj ? try r.peek(Int32.self, at: o + 12) : Int32(try r.peek(Int16.self, at: o + 12))
            let t = h.bigobj ? 16 : 14
            let type = try r.peek(UInt16.self, at: o + t)
            let cls = try r.peek(UInt8.self, at: o + t + 2)
            let aux = Int(try r.peek(UInt8.self, at: o + t + 3))
            syms.append(RawSymbol(name: name, value: value, section: section, type: type, storageClass: cls, auxCount: aux))
            for _ in 0..<aux where syms.count < h.symbolCount { syms.append(nil) }
            i += 1 + aux
        }

        // Layout
        let base: UInt64 = options.rawBase != 0 ? options.rawBase : 0x10000
        var cursor = base
        func align(_ v: UInt64, _ a: UInt64) -> UInt64 { (v + a - 1) / a * a }
        var sectionAddress: [Int: UInt64] = [:]
        var segments: [Segment] = []
        var sections: [Section] = []
        var usedNames: [String: Int] = [:]
        for s in shdrs where !s.isDropped && s.rawSize > 0 && s.rawSize < 1 << 32 {
            cursor = align(cursor, s.alignment)
            sectionAddress[s.index] = cursor
            var prot: Protection = [.read]
            if s.isWrite { prot.insert(.write) }
            if s.isCode { prot.insert(.execute) }
            let fileBacked = !s.isBSS && s.rawOffset > 0 && s.rawOffset + s.rawSize <= UInt64(buf.count)
            let n = (usedNames[s.name] ?? 0) + 1
            usedNames[s.name] = n
            let segName = n == 1 ? s.name : "\(s.name)#\(n)"
            segments.append(Segment(name: segName, vmaddr: cursor, vmsize: s.rawSize, fileOffset: fileBacked ? s.rawOffset : 0,
                                    fileSize: fileBacked ? s.rawSize : 0, protection: prot))
            let kind: Section.Kind = s.isCode ? .code : s.isBSS ? .zeroFill : s.isWrite ? .data : .constData
            sections.append(Section(segment: segName, name: s.name, address: cursor, size: s.rawSize,
                                    fileOffset: fileBacked ? s.rawOffset : 0, kind: kind))
            cursor += s.rawSize
        }

        // Symbols → image symbols, externals and commons
        var symbols: [ImageSymbol] = []
        var undefined: [String] = []
        var seenUndefined = Set<String>()
        var commons: [(String, UInt64)] = []
        var seenCommon = Set<String>()
        for case let s? in syms where !s.name.isEmpty {
            if s.section > 0, let a = sectionAddress[Int(s.section)] {
                // Section definitions, labels ($LN…) and file names are not useful symbols.
                if s.storageClass == 3, s.value == 0, s.auxCount > 0 { continue }
                if s.storageClass == 6 || s.storageClass == 103 || s.name.hasPrefix("$") || s.name.hasPrefix(".") { continue }
                let sec = shdrs[Int(s.section) - 1]
                let isFunc = (s.type >> 4) & 3 == 2 || sec.isCode
                symbols.append(ImageSymbol(name: s.name, address: a &+ UInt64(s.value), kind: isFunc ? .function : .data,
                                           isExported: s.storageClass == 2, size: nil))
            } else if s.section == 0, s.storageClass == 2 || s.storageClass == 105 {
                if s.value > 0, s.storageClass == 2 {
                    if seenCommon.insert(s.name).inserted { commons.append((s.name, UInt64(s.value))) }
                } else if seenUndefined.insert(s.name).inserted {
                    undefined.append(s.name)
                }
            }
        }
        var commonAddress: [String: UInt64] = [:]
        if !commons.isEmpty {
            cursor = align(cursor, 16)
            let start = cursor
            for (name, size) in commons {
                cursor = align(cursor, min(16, max(1, UInt64(1) << UInt64(63 - min(size, 1 << 12).leadingZeroBitCount))))
                commonAddress[name] = cursor
                cursor += max(size, 1)
                symbols.append(ImageSymbol(name: name, address: commonAddress[name]!, kind: .data, isExported: true, size: size))
            }
            segments.append(Segment(name: "COMMON", vmaddr: start, vmsize: cursor - start, fileOffset: 0, fileSize: 0, protection: [.read, .write]))
            sections.append(Section(segment: "COMMON", name: "COMMON", address: start, size: cursor - start, fileOffset: 0, kind: .zeroFill))
        }
        var externalAddress: [String: UInt64] = [:]
        if !undefined.isEmpty {
            cursor = align(cursor, 16)
            let start = cursor
            for name in undefined {
                externalAddress[name] = cursor
                cursor += 8
            }
            segments.append(Segment(name: "EXTERNAL", vmaddr: start, vmsize: cursor - start, fileOffset: 0, fileSize: 0, protection: [.read, .execute]))
            sections.append(Section(segment: "EXTERNAL", name: "EXTERNAL", address: start, size: cursor - start, fileOffset: 0, kind: .symbolStubs))
        }

        // Imports: `__imp_X` slots are pointers bound to X; other undefined symbols are call targets.
        var importNames: [String] = []
        var importIndex: [String: Int] = [:]
        func intern(_ n: String) -> Int {
            if let i = importIndex[n] { return i }
            importNames.append(n)
            importIndex[n] = importNames.count - 1
            return importNames.count - 1
        }
        var imports: [ImportRef] = []
        var fixups: [Address: Fixup] = [:]
        for name in undefined {
            let a = externalAddress[name]!
            if name.hasPrefix("__imp_") {
                let target = String(name.dropFirst(6))
                fixups[a] = .bind(importIndex: intern(target), addend: 0)
                imports.append(ImportRef(name: target, library: nil, address: a, site: .pointer))
            } else {
                _ = intern(name)
                imports.append(ImportRef(name: name, library: nil, address: a, site: .stub))
            }
        }

        // Resolve a symbol index to (S, section start of S, external name).
        func resolve(_ index: Int) -> (s: UInt64, secStart: UInt64, external: String?)? {
            guard index >= 0, index < syms.count, let s = syms[index] else { return nil }
            if s.section > 0 {
                guard let a = sectionAddress[Int(s.section)] else { return nil }
                return (a &+ UInt64(s.value), a, nil)
            }
            if s.section == 0 {
                if let c = commonAddress[s.name] { return (c, c, nil) }
                if let e = externalAddress[s.name] { return (e, e, s.name) }
                return nil
            }
            if s.section == -1 { return (UInt64(s.value), 0, nil) }
            return nil
        }

        // Relocations
        let codeRanges = sections.filter { $0.kind == .code }.map(\.range)
        let firstLoad = file.mark("coff-object-relocations")
        for s in shdrs where s.relocCount > 0 {
            guard let secBase = sectionAddress[s.index], let seg = segments.first(where: { $0.vmaddr == secBase }), seg.fileSize > 0 else { continue }
            let off = Int(seg.fileOffset), size = Int(seg.fileSize)
            let original: [UInt8]
            if firstLoad { original = Array(buf[off..<(off + size)]) } else {
                guard let d = file.diskBytes(at: off, count: size) else { continue }
                original = d
            }
            var b = original
            for k in 0..<s.relocCount {
                let ro = s.relocOffset + k * 10
                guard ro + 10 <= buf.count else { break }
                let va = Int(try r.peek(UInt32.self, at: ro))
                let si = Int(try r.peek(UInt32.self, at: ro + 4))
                let type = try r.peek(UInt16.self, at: ro + 8)
                guard let sym = resolve(si) else { continue }
                let p = secBase &+ UInt64(va)
                // ARMNT: addresses of code (MOV32T, ADDR32 of a function) carry the Thumb bit.
                let thumbTarget = h.machine == machineARMNT && sym.external == nil && codeRanges.contains { $0.contains(sym.s) }
                if let ptr = apply(machine: h.machine, type: type, at: va, in: &b, place: p, s: sym.s, secStart: sym.secStart, imageBase: base,
                                   thumbTarget: thumbTarget),
                   !s.isCode {
                    if let ext = sym.external {
                        fixups[p] = ext.hasPrefix("__imp_") ? .rebase(target: sym.s) : .bind(importIndex: intern(ext), addend: Int64(bitPattern: ptr &- sym.s))
                    } else {
                        fixups[p] = .rebase(target: ptr)
                    }
                }
            }
            if firstLoad, b != original { _ = file.writePrivate(b, at: off) }
        }

        var context: [ContextRange] = []
        if arch == .arm {
            for sec in sections where sec.kind == .code {
                context.append(ContextRange(name: "TMode", start: sec.address, end: sec.address + sec.size, value: 1))
            }
        }
        let functionStarts = Array(Set(symbols.filter { $0.kind == .function }.map(\.address))).sorted()
        return LoadedImage(
            file: file, format: .coff, architecture: arch, sliceOffset: 0, sliceSize: file.size,
            fileType: "COFF object (\(machineName(h.machine)))\(h.bigobj ? ", bigobj" : "")",
            segments: segments, sections: sections, symbols: symbols, imports: imports, importNames: importNames,
            libraries: [], entryPoints: [], functionStarts: functionStarts, fixups: fixups, uuid: nil, platform: "Windows",
            minOS: nil, imageBase: base, objc: ObjCMetadata(), languageOverride: language, contextRanges: context)
    }

    /// Windows ARM relocations of code: MOVW/MOVT pairs, Thumb-2 and ARM branches, REL32,
    /// SECTION/SECREL. Addends are the values already encoded in place.
    static func applyARMNT(type: UInt16, at o: Int, in b: inout [UInt8], place p: UInt64, s: UInt64, secStart: UInt64, thumbTarget: Bool) {
        typealias R = ObjectRelocator
        typealias T = ThumbEncoding
        let n = b.count
        func fits(_ w: Int) -> Bool { o >= 0 && o + w <= n }
        let t: UInt32 = thumbTarget ? 1 : 0
        switch type {
        case 0x11: // MOV32T: movw/movt rD, #(S + A) | T
            guard fits(8) else { return }
            T.setMov32(&b, o, (UInt32(truncatingIfNeeded: s) &+ T.mov32(b, o)) | t)
        case 0x10: // MOV32 (ARM mode)
            guard fits(8) else { return }
            T.setArmMov32(&b, o, UInt32(truncatingIfNeeded: s) &+ T.armMov32(b, o))
        case 0x12, 0x14, 0x15: // BRANCH20T (b<c>.w), BRANCH24T (b.w / bl), BLX23T (blx → bl to Thumb code)
            guard fits(4) else { return }
            var hi = T.r16(b, o), lo = T.r16(b, o + 2)
            let cond = type == 0x12
            let a = T.branchOffset(hi: hi, lo: lo, conditional: cond)
            let v = Int64(bitPattern: s &- (p &+ 4)) &+ a
            if type == 0x15 { lo |= 0x1000 } // BLX → BL: every target is Thumb on Windows
            (hi, lo) = T.setBranchOffset(hi: hi, lo: lo, v, conditional: cond)
            R.w16(&b, o, hi); R.w16(&b, o + 2, lo)
        case 0x03, 0x08: // BRANCH24 / BLX24 (ARM mode): imm24 << 2, PC + 8
            guard fits(4) else { return }
            let insn = R.r32(b, o)
            let a = R.signExtend(UInt64(insn & 0xff_ffff) << 2, bits: 26)
            let v = Int64(bitPattern: s &- (p &+ 8)) &+ a
            R.w32(&b, o, (insn & 0xff00_0000) | (UInt32(truncatingIfNeeded: v >> 2) & 0xff_ffff))
        case 0x0a: // REL32: S + A − (P + 4)
            guard fits(4) else { return }
            R.w32(&b, o, UInt32(truncatingIfNeeded: s &- (p &+ 4) &+ UInt64(R.r32(b, o))))
        case 0x0f: // SECREL
            guard fits(4) else { return }
            R.w32(&b, o, UInt32(truncatingIfNeeded: s &- secStart &+ UInt64(R.r32(b, o))))
        default:
            break
        }
    }

    static func base64Offset(_ s: String) -> Int {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        var v = 0
        for c in s { guard let i = alphabet.firstIndex(of: c) else { return 0 }; v = v * 64 + i }
        return v
    }

    // MARK: Relocation arithmetic (addends are stored in place)

    /// Applies one relocation to `b` (the section's bytes). Returns the pointer value written for
    /// pointer-sized absolute relocations, nil otherwise.
    static func apply(machine: UInt16, type: UInt16, at o: Int, in b: inout [UInt8], place p: UInt64, s: UInt64,
                      secStart: UInt64, imageBase: UInt64, thumbTarget: Bool = false) -> UInt64? {
        typealias R = ObjectRelocator
        let n = b.count
        func fits(_ w: Int) -> Bool { o >= 0 && o + w <= n }
        func a32() -> Int64 { R.signExtend(UInt64(R.r32(b, o)), bits: 32) }
        switch machine {
        case machineAMD64:
            switch type {
            case 1: // ADDR64
                guard fits(8) else { return nil }
                let v = s &+ R.r64(b, o)
                R.w64(&b, o, v)
                return v
            case 2, 3, 0xb: // ADDR32, ADDR32NB, SECREL
                guard fits(4) else { return nil }
                let base: UInt64 = type == 2 ? 0 : type == 3 ? imageBase : secStart
                R.w32(&b, o, UInt32(truncatingIfNeeded: s &- base &+ UInt64(bitPattern: a32())))
            case 4...9: // REL32, REL32_1 … REL32_5
                guard fits(4) else { return nil }
                let extra = UInt64(type - 4)
                R.w32(&b, o, UInt32(truncatingIfNeeded: s &+ UInt64(bitPattern: a32()) &- (p &+ 4 &+ extra)))
            default: break
            }
        case machineI386:
            switch type {
            case 6: // DIR32
                guard fits(4) else { return nil }
                let v = (s &+ UInt64(bitPattern: a32())) & 0xffff_ffff
                R.w32(&b, o, UInt32(truncatingIfNeeded: v))
                return v
            case 7, 0xb: // DIR32NB, SECREL
                guard fits(4) else { return nil }
                R.w32(&b, o, UInt32(truncatingIfNeeded: s &- (type == 7 ? imageBase : secStart) &+ UInt64(bitPattern: a32())))
            case 0x14: // REL32
                guard fits(4) else { return nil }
                R.w32(&b, o, UInt32(truncatingIfNeeded: s &+ UInt64(bitPattern: a32()) &- (p &+ 4)))
            default: break
            }
        case machineARM64, machineARM64EC, machineARM64X:
            return applyARM64(type: type, at: o, in: &b, place: p, s: s, secStart: secStart, imageBase: imageBase)
        case machineARMNT, machineARM:
            switch type {
            case 1: // ADDR32
                guard fits(4) else { return nil }
                let v = ((s &+ UInt64(bitPattern: a32())) | (thumbTarget ? 1 : 0)) & 0xffff_ffff
                R.w32(&b, o, UInt32(truncatingIfNeeded: v))
                return v
            case 2: // ADDR32NB
                guard fits(4) else { return nil }
                R.w32(&b, o, UInt32(truncatingIfNeeded: s &- imageBase &+ UInt64(bitPattern: a32())))
            default:
                applyARMNT(type: type, at: o, in: &b, place: p, s: s, secStart: secStart, thumbTarget: thumbTarget)
            }
        default: break
        }
        return nil
    }

    static func applyARM64(type: UInt16, at o: Int, in b: inout [UInt8], place p: UInt64, s: UInt64,
                           secStart: UInt64, imageBase: UInt64) -> UInt64? {
        typealias R = ObjectRelocator
        guard o >= 0 else { return nil }
        switch type {
        case 0xe: // ADDR64
            guard o + 8 <= b.count else { return nil }
            let v = s &+ R.r64(b, o)
            R.w64(&b, o, v)
            return v
        case 1, 2, 8, 0x11: // ADDR32, ADDR32NB, SECREL, REL32
            guard o + 4 <= b.count else { return nil }
            let a = UInt64(bitPattern: R.signExtend(UInt64(R.r32(b, o)), bits: 32))
            let v: UInt64 = switch type {
            case 1: s &+ a
            case 2: s &- imageBase &+ a
            case 8: s &- secStart &+ a
            default: s &+ a &- p
            }
            R.w32(&b, o, UInt32(truncatingIfNeeded: v))
            return nil
        default: break
        }
        guard o + 4 <= b.count else { return nil }
        var insn = R.r32(b, o)
        switch type {
        case 3: // BRANCH26
            let a = R.signExtend(UInt64(insn & 0x03ff_ffff) << 2, bits: 28)
            insn = (insn & 0xfc00_0000) | (UInt32(truncatingIfNeeded: (s &+ UInt64(bitPattern: a) &- p) >> 2) & 0x03ff_ffff)
        case 0xf: // BRANCH19
            let a = R.signExtend(UInt64((insn >> 5) & 0x7ffff) << 2, bits: 21)
            insn = (insn & 0xff00_001f) | ((UInt32(truncatingIfNeeded: (s &+ UInt64(bitPattern: a) &- p) >> 2) & 0x7ffff) << 5)
        case 0x10: // BRANCH14
            let a = R.signExtend(UInt64((insn >> 5) & 0x3fff) << 2, bits: 16)
            insn = (insn & 0xfff8_001f) | ((UInt32(truncatingIfNeeded: (s &+ UInt64(bitPattern: a) &- p) >> 2) & 0x3fff) << 5)
        case 4, 5: // PAGEBASE_REL21 (adrp), REL21 (adr)
            let imm0 = UInt64((insn >> 29) & 3) | UInt64((insn >> 5) & 0x7ffff) << 2
            let target = s &+ UInt64(bitPattern: R.signExtend(imm0, bits: 21))
            let v = type == 4 ? ((target >> 12) &- (p >> 12)) : target &- p
            let imm = UInt32(truncatingIfNeeded: v)
            insn = (insn & 0x9f00_001f) | ((imm & 3) << 29) | (((imm >> 2) & 0x7ffff) << 5)
        case 6: // PAGEOFFSET_12A (add)
            let imm = (UInt64((insn >> 10) & 0xfff) &+ (s & 0xfff)) & 0xfff
            insn = (insn & 0xffc0_03ff) | (UInt32(imm) << 10)
        case 7: // PAGEOFFSET_12L (ldr/str): the offset is scaled by the access size.
            var shift = UInt64(insn >> 30)
            if insn & 0x0480_0000 == 0x0480_0000 { shift = 4 } // 128-bit vector
            let cur = UInt64((insn >> 10) & 0xfff) << shift
            let imm = ((cur &+ (s & 0xfff)) & 0xfff) >> shift
            insn = (insn & 0xffc0_03ff) | (UInt32(truncatingIfNeeded: imm & 0xfff) << 10)
        default: return nil
        }
        R.w32(&b, o, insn)
        return nil
    }
}
