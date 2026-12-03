public import SeeCore
import Foundation
import SeeSleigh

/// Native PE/COFF loader (PE32 and PE32+; x86-64, i386 and ARM64). Parses the DOS/COFF/optional
/// headers and section table, imports (by name and ordinal) and delay-load imports, import thunks,
/// exports (forwarders included), base relocations, the entry point and TLS callbacks, `.pdata`
/// function starts and the CodeView (PDB) debug record. Zero-copy: everything reads from the
/// mapped file, and sections map straight onto it.
public enum PELoader {
    // MARK: Constants

    static let machineAMD64: UInt16 = 0x8664, machineI386: UInt16 = 0x014c, machineARM64: UInt16 = 0xaa64, machineARMNT: UInt16 = 0x01c4

    static let dirExport = 0, dirImport = 1, dirException = 3, dirBaseReloc = 5, dirDebug = 6
    static let dirTLS = 9, dirDelayImport = 13, dirCLR = 14

    static let scnCode: UInt32 = 0x20, scnInitData: UInt32 = 0x40, scnUninitData: UInt32 = 0x80
    static let scnExecute: UInt32 = 0x2000_0000, scnRead: UInt32 = 0x4000_0000, scnWrite: UInt32 = 0x8000_0000

    static let fileDLL: UInt16 = 0x2000

    // MARK: Entry

    public static func load(file: MappedFile, options: LoadOptions) throws(SeeError) -> LoadedImage {
        let buf = file.bytes
        let r = ByteReader(buf)
        guard try r.peek(UInt16.self, at: 0) == 0x5a4d else { throw .malformed("missing MZ signature") }
        let peOff = Int(try r.peek(UInt32.self, at: 0x3c))
        guard peOff >= 4, peOff <= buf.count - 24 else {
            throw .malformed(String(format: "e_lfanew 0x%x points outside the file (%d bytes); this is a DOS executable, not PE", peOff, buf.count))
        }
        guard try r.peek(UInt32.self, at: peOff) == 0x0000_4550 else {
            throw .unsupported(String(format: "MZ file without a PE signature at 0x%x (DOS, NE or LE executable); only PE/COFF is supported", peOff))
        }

        // COFF header
        let coff = peOff + 4
        let machine = try r.peek(UInt16.self, at: coff)
        let nsects = Int(try r.peek(UInt16.self, at: coff + 2))
        let symTabOff = Int(try r.peek(UInt32.self, at: coff + 8))
        let nsyms = Int(try r.peek(UInt32.self, at: coff + 12))
        let optSize = Int(try r.peek(UInt16.self, at: coff + 16))
        let characteristics = try r.peek(UInt16.self, at: coff + 18)

        var arch: CPUArchitecture
        var language: String
        switch machine {
        case machineAMD64: arch = .x86_64; language = "x86:LE:64:default:windows"
        case machineI386: arch = .x86; language = "x86:LE:32:default:windows"
        case machineARM64: arch = .arm64; language = "AARCH64:LE:64:v8A:windows"
        case machineARMNT: arch = .arm; language = "ARM:LE:32:v8T:windows" // Windows on ARM: Thumb-2 only
        default:
            // Other machines (MIPS, PowerPC, SuperH, ARM/Thumb …): the bundled .opinion files.
            guard let best = LanguageRegistry.shared.query(loader: .pe, primary: [String(machine), String(Int16(bitPattern: machine))]).first else {
                throw .unsupported(String(format: "PE machine 0x%04x", machine) + " (\(machineName(machine))) has no bundled SLEIGH language")
            }
            arch = CPUArchitecture(language: best.fullID); language = best.fullID
        }
        var forced = false
        // Load config, CHPE (ARM64EC/ARM64X) metadata and the rest, decoded once.
        let meta = metadata(buf: buf)
        let hybrid = meta?.hybrid
        // Hybrid images carry code of both instruction sets: an ARM64EC image (machine AMD64) can
        // be opened as arm64 and an ARM64X image (machine ARM64) as x86_64.
        var hybridView = false
        if let want = options.architecture, hybrid != nil,
           (machine == machineAMD64 && (want == .arm64 || want == .arm64e)) || (machine == machineARM64 && want == .x86_64) {
            arch = want == .x86_64 ? .x86_64 : .arm64
            language = arch == .x86_64 ? "x86:LE:64:default:windows" : "AARCH64:LE:64:v8A:windows"
            hybridView = true
        } else if let want = options.architecture, want.isLanguageID || !CPUArchitecture.originalFamilies.contains(want) {
            // An explicit language overrides the header's machine.
            arch = want; language = want.languageID; forced = true
        } else if let want = options.architecture, want != arch, !(want == .arm64e && arch == .arm64) {
            throw .notFound("architecture \(want.rawValue) not in this PE file (it is \(arch.rawValue))")
        }

        // Optional header
        let opt = coff + 20
        guard optSize >= 96 else { throw .malformed("PE optional header is \(optSize) bytes; an image needs one (this looks like a COFF object)") }
        let magic = try r.peek(UInt16.self, at: opt)
        let is64: Bool
        switch magic {
        case 0x20b: is64 = true
        case 0x10b: is64 = false
        default: throw .malformed(String(format: "unknown optional header magic 0x%x (PE32 is 0x10b, PE32+ is 0x20b)", magic))
        }
        guard forced || is64 == (arch.pointerSize == 8) else {
            throw .malformed("\(is64 ? "PE32+" : "PE32") optional header does not match machine \(arch.rawValue)")
        }
        let entryRVA = try r.peek(UInt32.self, at: opt + 16)
        let imageBase: Address = is64 ? try r.peek(UInt64.self, at: opt + 24) : Address(try r.peek(UInt32.self, at: opt + 28))
        let sectionAlignment = try r.peek(UInt32.self, at: opt + 32)
        let fileAlignment = try r.peek(UInt32.self, at: opt + 36)
        let subsysMajor = try r.peek(UInt16.self, at: opt + 48)
        let subsysMinor = try r.peek(UInt16.self, at: opt + 50)
        let sizeOfImage = try r.peek(UInt32.self, at: opt + 56)
        let sizeOfHeaders = try r.peek(UInt32.self, at: opt + 60)
        let subsystem = try r.peek(UInt16.self, at: opt + 68)
        let ndirOff = opt + (is64 ? 108 : 92)
        let ndirs = min(16, Int(try r.peek(UInt32.self, at: ndirOff)))
        var dirs = [(rva: UInt32, size: UInt32)](repeating: (0, 0), count: 16)
        for i in 0..<ndirs where ndirOff + 4 + i * 8 + 8 <= opt + optSize {
            dirs[i] = (try r.peek(UInt32.self, at: ndirOff + 4 + i * 8), try r.peek(UInt32.self, at: ndirOff + 8 + i * 8))
        }

        // Section table
        let secTable = opt + optSize
        guard nsects <= 96, secTable + nsects * 40 <= buf.count else { throw .malformed("section table (\(nsects) entries) exceeds the file") }
        let stringTable = symTabOff > 0 ? symTabOff + nsyms * 18 : 0
        var raw: [RawSection] = []
        raw.reserveCapacity(nsects)
        for i in 0..<nsects {
            let o = secTable + i * 40
            var name = r.fixedString(at: o, length: 8)
            if name.hasPrefix("/"), let idx = Int(name.dropFirst()), stringTable > 0,
               let long = r.cString(at: stringTable + idx, limit: 256) {
                name = long
            }
            let vsize = try r.peek(UInt32.self, at: o + 8)
            let va = try r.peek(UInt32.self, at: o + 12)
            let rawSize = try r.peek(UInt32.self, at: o + 16)
            var rawPtr = try r.peek(UInt32.self, at: o + 20)
            let chars = try r.peek(UInt32.self, at: o + 36)
            // The Windows loader rounds PointerToRawData down to 512 for normal file alignments.
            if fileAlignment >= 0x200 { rawPtr &= ~0x1ff }
            let virtualSize = vsize != 0 ? vsize : rawSize
            var fileSize = UInt64(chars & scnUninitData != 0 && chars & scnInitData == 0 ? 0 : min(alignUp(rawSize, fileAlignment), virtualSize))
            if rawPtr == 0 { fileSize = 0 }
            fileSize = min(fileSize, UInt64(max(0, buf.count - Int(rawPtr))))
            raw.append(RawSection(name: name, rva: va, virtualSize: virtualSize, fileOffset: rawPtr, fileSize: UInt32(fileSize), characteristics: chars))
        }
        let view = PEView(buf: buf, sections: raw, sizeOfHeaders: sizeOfHeaders, imageBase: imageBase, is64: is64)

        // Segments and sections (one segment per section, plus the mapped headers)
        var segments: [Segment] = []
        var sections: [Section] = []
        let firstRVA = raw.map(\.rva).filter { $0 > 0 }.min() ?? alignUp(sizeOfHeaders, sectionAlignment)
        let headerSize = UInt64(min(max(sizeOfHeaders, 0x200), firstRVA))
        if headerSize > 0 {
            segments.append(Segment(name: "HEADER", vmaddr: imageBase, vmsize: headerSize, fileOffset: 0,
                                    fileSize: min(headerSize, UInt64(buf.count)), protection: .read))
        }
        for s in raw where s.virtualSize > 0 {
            var prot: Protection = []
            if s.characteristics & scnRead != 0 { prot.insert(.read) }
            if s.characteristics & scnWrite != 0 { prot.insert(.write) }
            if s.characteristics & (scnExecute | scnCode) != 0 { prot.insert(.execute); prot.insert(.read) }
            if prot.isEmpty { prot = .read }
            let addr = imageBase + Address(s.rva)
            segments.append(Segment(name: s.name, vmaddr: addr, vmsize: UInt64(s.virtualSize), fileOffset: UInt64(s.fileOffset),
                                    fileSize: UInt64(s.fileSize), protection: prot))
            sections.append(Section(segment: s.name, name: s.name, address: addr, size: UInt64(s.virtualSize),
                                    fileOffset: UInt64(s.fileOffset), kind: sectionKind(s)))
        }
        _ = sizeOfImage

        // Imports
        var importNames: [String] = []
        var importIndex: [String: Int] = [:]
        func intern(_ name: String) -> Int {
            if let i = importIndex[name] { return i }
            importNames.append(name)
            importIndex[name] = importNames.count - 1
            return importNames.count - 1
        }
        var libraries: [String] = []
        var imports: [ImportRef] = []
        var slots: [Address: Int] = [:] // IAT slot -> import index
        func addLibrary(_ lib: String) {
            if !libraries.contains(lib) { libraries.append(lib) }
        }
        func walkThunks(lib: String, nameTable: UInt32, iat: UInt32) {
            let ptr = UInt32(arch.pointerSize)
            let table = nameTable != 0 ? nameTable : iat
            var i: UInt32 = 0
            while i < 65536 {
                guard let entry = view.pointer(rva: table &+ i &* ptr), entry != 0 else { break }
                let ordinalFlag: UInt64 = is64 ? 1 << 63 : 1 << 31
                let fn: String
                if entry & ordinalFlag != 0 {
                    fn = "#\(entry & 0xffff)"
                } else if let n = view.cString(rva: UInt32(truncatingIfNeeded: entry) &+ 2), !n.isEmpty {
                    fn = n
                } else {
                    fn = "#?\(i)"
                }
                let name = "\(lib)!\(fn)"
                let slot = imageBase + Address(iat &+ i &* ptr)
                slots[slot] = intern(name)
                imports.append(ImportRef(name: name, library: lib, address: slot, site: .pointer))
                i += 1
            }
        }
        if dirs[dirImport].rva != 0 {
            var d = dirs[dirImport].rva
            for _ in 0..<4096 {
                guard let ilt = view.u32(rva: d), let nameRVA = view.u32(rva: d + 12), let iat = view.u32(rva: d + 16) else { break }
                if ilt == 0 && nameRVA == 0 && iat == 0 { break }
                let lib = view.cString(rva: nameRVA) ?? "?"
                addLibrary(lib)
                walkThunks(lib: lib, nameTable: ilt, iat: iat)
                d += 20
            }
        }
        if dirs[dirDelayImport].rva != 0 {
            var d = dirs[dirDelayImport].rva
            for _ in 0..<4096 {
                guard let attrs = view.u32(rva: d), let nameV = view.u32(rva: d + 4), let iatV = view.u32(rva: d + 12),
                      let intV = view.u32(rva: d + 16) else { break }
                if nameV == 0 && iatV == 0 { break }
                // Attribute bit 0 clear: old-style descriptor holding VAs instead of RVAs.
                let base = attrs & 1 == 0 ? UInt32(truncatingIfNeeded: imageBase) : 0
                let lib = view.cString(rva: nameV &- base) ?? "?"
                addLibrary(lib)
                walkThunks(lib: lib, nameTable: intV == 0 ? 0 : intV &- base, iat: iatV &- base)
                d += 32
            }
        }

        // Base relocations -> rebase fixups (slots resolved against the preferred image base;
        // shifted below when the image is loaded elsewhere). `writes` collects every slot the
        // Windows loader would patch, for rebasing.
        var fixups: [Address: Fixup] = [:]
        var writes: [RelocWrite] = []
        if dirs[dirBaseReloc].rva != 0, dirs[dirBaseReloc].size >= 8 {
            var off: UInt32 = 0
            let total = dirs[dirBaseReloc].size
            let rva0 = dirs[dirBaseReloc].rva
            while off + 8 <= total {
                guard let page = view.u32(rva: rva0 + off), let blockSize = view.u32(rva: rva0 + off + 4), blockSize >= 8 else { break }
                let count = (min(blockSize, total - off) - 8) / 2
                if let start = view.offset(rva: rva0 + off + 8), start + Int(count) * 2 <= buf.count {
                    var j = 0
                    while j < Int(count) {
                        let e = buf.loadUnaligned(fromByteOffset: start + j * 2, as: UInt16.self).littleEndian
                        let type = e >> 12
                        let slotRVA = page &+ UInt32(e & 0xfff)
                        j += 1
                        switch type {
                        case relDir64:
                            if let v = view.u64(rva: slotRVA) {
                                fixups[imageBase + Address(slotRVA)] = .rebase(target: v)
                                if let o = view.offset(rva: slotRVA) { writes.append(RelocWrite(fileOffset: o, type: type, low: 0)) }
                            }
                        case relHighLow:
                            if let v = view.u32(rva: slotRVA) {
                                fixups[imageBase + Address(slotRVA)] = .rebase(target: Address(v))
                                if let o = view.offset(rva: slotRVA) { writes.append(RelocWrite(fileOffset: o, type: type, low: 0)) }
                            }
                        case relARMMov32, relThumbMov32:
                            // MOVW/MOVT pair holding an absolute address (ARM / Thumb-2 encoding).
                            if let o = view.offset(rva: slotRVA), o + 8 <= buf.count { writes.append(RelocWrite(fileOffset: o, type: type, low: 0)) }
                        case relHigh, relLow:
                            if let o = view.offset(rva: slotRVA), o + 2 <= buf.count { writes.append(RelocWrite(fileOffset: o, type: type, low: 0)) }
                        case relHighAdj:
                            // The next entry holds the low 16 bits of the full 32-bit value.
                            guard j < Int(count) else { break }
                            let low = buf.loadUnaligned(fromByteOffset: start + j * 2, as: UInt16.self).littleEndian
                            j += 1
                            if let o = view.offset(rva: slotRVA), o + 2 <= buf.count { writes.append(RelocWrite(fileOffset: o, type: type, low: low)) }
                        default:
                            break // ABSOLUTE padding; MIPS and RISC-V types do not occur for supported machines
                        }
                    }
                }
                off += (blockSize + 3) & ~3
            }
        }
        // IAT slots are bound by the loader (wins over any rebase of a delay-load slot).
        for (slot, idx) in slots { fixups[slot] = .bind(importIndex: idx, addend: 0) }

        // Import thunks (`jmp [IAT]`) in code sections become stub imports.
        let stubSize = arch == .arm64 || arch == .arm ? 12 : 6
        if !slots.isEmpty {
            for (si, sec) in sections.enumerated() where sec.kind == .code {
                guard let seg = segments.first(where: { $0.name == sec.segment && $0.vmaddr == sec.address }), seg.fileSize > 0 else { continue }
                let found = findThunks(buf: buf, fileOffset: Int(seg.fileOffset), size: Int(seg.fileSize), base: sec.address,
                                       arch: arch, slots: slots)
                guard !found.isEmpty else { continue }
                sections[si].reserved2 = UInt32(stubSize)
                for (addr, idx) in found {
                    let name = importNames[idx]
                    imports.append(ImportRef(name: name, library: name.split(separator: "!").first.map(String.init), address: addr, site: .stub))
                }
            }
        }

        // Exports
        var symbols: [ImageSymbol] = []
        let exp = dirs[dirExport]
        if exp.rva != 0, let ordBase = view.u32(rva: exp.rva + 16), let nfuncs = view.u32(rva: exp.rva + 20), let nnames = view.u32(rva: exp.rva + 24),
           let funcs = view.u32(rva: exp.rva + 28), let names = view.u32(rva: exp.rva + 32), let ords = view.u32(rva: exp.rva + 36) {
            var nameFor: [UInt32: String] = [:]
            for i in 0..<min(nnames, 1 << 20) {
                guard let nrva = view.u32(rva: names + i * 4), let ord = view.u16(rva: ords + i * 2) else { break }
                if let n = view.cString(rva: nrva) { nameFor[UInt32(ord)] = n }
            }
            let execRanges = sections.filter { $0.kind == .code }.map(\.range)
            for i in 0..<min(nfuncs, 1 << 20) {
                guard let frva = view.u32(rva: funcs + i * 4) else { break }
                guard frva != 0 else { continue }
                let name = nameFor[i] ?? "Ordinal_\(ordBase + i)"
                var addr = imageBase + Address(frva)
                if frva >= exp.rva && frva < exp.rva + exp.size {
                    // Forwarder: the RVA points at "DLL.Function" inside the export directory.
                    symbols.append(ImageSymbol(name: name, address: addr, kind: .data, isExported: true, size: nil))
                } else {
                    if machine == machineARMNT { addr &= ~1 } // Thumb bit
                    let isCode = execRanges.contains { $0.contains(addr) }
                    symbols.append(ImageSymbol(name: name, address: addr, kind: isCode ? .function : .data, isExported: true, size: nil))
                }
            }
        }

        // Entry points: AddressOfEntryPoint and TLS callbacks.
        var entries: [EntryPoint] = []
        if entryRVA != 0 { entries.append(EntryPoint(name: "entry", address: imageBase + Address(machine == machineARMNT ? entryRVA & ~1 : entryRVA))) }
        if dirs[dirTLS].rva != 0 {
            let cbField = dirs[dirTLS].rva + (is64 ? 24 : 12)
            if let cbVA = view.pointer(rva: cbField), cbVA > imageBase {
                let ptr = UInt64(arch.pointerSize)
                for i in 0..<UInt64(256) {
                    let at = cbVA - imageBase + i * ptr
                    guard at < UInt64(UInt32.max), let cb = view.pointer(rva: UInt32(at)), cb != 0 else { break }
                    entries.append(EntryPoint(name: "tls_callback_\(i)", address: machine == machineARMNT ? cb & ~1 : cb))
                }
            }
        }

        // Function starts from the exception directory (.pdata).
        var functionStarts: [Address] = []
        if dirs[dirException].rva != 0, arch == .x86_64 || arch == .arm64 || machine == machineARMNT {
            let entSize: UInt32 = arch == .x86_64 ? 12 : 8
            let n = dirs[dirException].size / entSize
            var seen = Set<Address>()
            for i in 0..<n {
                let e = dirs[dirException].rva + i * entSize
                guard let begin = view.u32(rva: e), let x = view.u32(rva: e + entSize - 4), begin != 0 else { continue }
                if arch == .x86_64 {
                    // Skip chained (fragment) entries: indirect unwind RVA or UNW_FLAG_CHAININFO.
                    if x & 1 != 0 { continue }
                    if let v = view.u8(rva: x), (v >> 3) & 0x4 != 0 { continue }
                } else if machine == machineARMNT {
                    if x & 3 == 3 { continue } // reserved
                } else if x & 3 == 2 || x & 3 == 3 {
                    continue // ARM64 packed fragment without prolog / reserved
                }
                let a = imageBase + Address(machine == machineARMNT ? begin & ~1 : begin)
                if seen.insert(a).inserted { functionStarts.append(a) }
            }
            functionStarts.sort()
        }

        // Load config: CFG function table and SafeSEH handlers are function starts; the cookie,
        // the CFG check/dispatch slots and the directory itself get their usual names.
        let codeRanges = sections.filter { $0.kind == .code }.map(\.range)
        func inCode(_ a: Address) -> Bool { codeRanges.contains { $0.contains(a) } }
        if let lc = meta?.loadConfig {
            var seen = Set(functionStarts)
            for a in lc.guardCFFunctions + lc.seHandlers where inCode(a) && seen.insert(a).inserted { functionStarts.append(a) }
            let named: [(String, Address?)] = [
                ("_load_config_used", imageBase + Address(dirs[dirLoadConfig].rva)), ("__security_cookie", lc.securityCookie),
                ("__guard_check_icall_fptr", lc.guardCFCheckFunctionPointer), ("__guard_dispatch_icall_fptr", lc.guardCFDispatchFunctionPointer),
                ("__guard_xfg_check_icall_fptr", lc.guardXFGCheckFunctionPointer), ("__guard_xfg_dispatch_icall_fptr", lc.guardXFGDispatchFunctionPointer),
                ("__chpe_metadata", lc.chpeMetadata), ("__volatile_metadata", lc.volatileMetadata),
                ("__enclave_config", lc.enclaveConfiguration), ("__dynamic_value_reloc_table", lc.dynamicValueRelocTable),
            ]
            let taken = Set(symbols.map(\.address))
            for case let (n, a?) in named where !taken.contains(a) {
                symbols.append(ImageSymbol(name: n, address: a, kind: .data, isExported: false, size: nil))
            }
        }
        // ARM64EC / ARM64X: keep the function starts of the instruction set being decoded, and
        // add the entry points and redirection sources the CHPE metadata lists for it.
        var hybridNote = ""
        if let hy = hybrid {
            hybridNote = " (\(hy.kind)\(hybridView ? ", \(arch == .x86_64 ? "x64" : "ARM64") view" : ""))"
            let wantARM = arch == .arm64
            let ranges = hy.codeRanges.filter { ($0.kind == .x64) != wantARM }
            func inISA(_ a: Address) -> Bool { ranges.contains { a >= $0.start && a < $0.end } }
            if !ranges.isEmpty {
                var seen = Set<Address>()
                let listed = Array(hy.redirections.keys) + Array(hy.redirections.values) + Array(hy.entryPoints.values)
                functionStarts = (functionStarts + listed).filter { inISA($0) && seen.insert($0).inserted }
            }
            for (n, a) in hy.fields.sorted(by: { $0.key < $1.key }) where n.hasPrefix("__os_arm64x") {
                symbols.append(ImageSymbol(name: n, address: a, kind: .data, isExported: false, size: nil))
            }
        }
        // Incremental-linking thunk tables (`jmp rel32` / ARM64 `b` runs): the entries and their
        // targets are function starts; a target reached from a named entry takes that name.
        for sec in sections where sec.kind == .code {
            guard let seg = segments.first(where: { $0.name == sec.segment && $0.vmaddr == sec.address }), seg.fileSize > 0 else { continue }
            let found = findIncrementalThunks(buf: buf, fileOffset: Int(seg.fileOffset), size: Int(seg.fileSize), base: sec.address,
                                              arch: arch, isCode: inCode)
            guard !found.isEmpty else { continue }
            var seen = Set(functionStarts)
            var byAddress: [Address: String] = [:]
            for s in symbols where s.kind == .function { byAddress[s.address] = byAddress[s.address] ?? s.name }
            for e in entries { byAddress[e.address] = byAddress[e.address] ?? e.name }
            for (thunk, target) in found {
                if seen.insert(thunk).inserted { functionStarts.append(thunk) }
                if seen.insert(target).inserted { functionStarts.append(target) }
                if let n = byAddress[thunk], byAddress[target] == nil {
                    symbols.append(ImageSymbol(name: n, address: target, kind: .function, isExported: false, size: nil))
                    byAddress[target] = n
                }
            }
        }
        functionStarts.sort()

        // CodeView debug record (PDB path + GUID + age); SeePDB reads the PDB itself.
        var uuid: String?
        var pdbNote = ""
        if let cv = codeView(buf: buf, view: view, debugDirectory: dirs[dirDebug]) {
            uuid = cv.guid
            pdbNote = ", PDB \(cv.path) (age \(cv.age))"
        }

        let isDLL = characteristics & fileDLL != 0
        var fileType = (is64 ? "PE32+ " : "PE32 ") + (isDLL ? "DLL" : "executable (\(subsystemName(subsystem)))")
        if dirs[dirCLR].rva != 0 { fileType += " (.NET)" }
        fileType += hybridNote + pdbNote
        let platform = (10...13).contains(subsystem) ? "UEFI" : "Windows"

        // Rebasing: load at `options.rawBase` instead of the preferred image base. Every address
        // shifts by the delta, rebase fixups hold the relocated pointers, and the relocated slots
        // are rewritten in the file's private (copy-on-write) mapping so code and data readers
        // (`bytes(at:)`, the native engines) see what the Windows loader would produce.
        var loadBase = imageBase
        if options.rawBase != 0 && options.rawBase != imageBase {
            let newBase = options.rawBase
            guard newBase & 0xfff == 0 else {
                throw .invalidArgument(field: "base", message: String(format: "PE load address 0x%llx is not page aligned (Windows uses 64 KiB alignment)", newBase))
            }
            guard characteristics & fileRelocsStripped == 0 else {
                throw .invalidArgument(field: "base", message: "this PE has its relocations stripped (IMAGE_FILE_RELOCS_STRIPPED); it can only load at its preferred base \(imageBase.hex)")
            }
            let span = max(UInt64(sizeOfImage), segments.map { $0.vmaddr &- imageBase &+ $0.vmsize }.max() ?? 0)
            guard !newBase.addingReportingOverflow(span).overflow, is64 || newBase + span <= 0x1_0000_0000 else {
                throw .invalidArgument(field: "base", message: String(format: "PE load address 0x%llx leaves no room for the 0x%llx-byte image", newBase, span))
            }
            loadBase = newBase
        }
        let delta = loadBase &- imageBase
        if delta != 0 {
            func shift(_ a: Address) -> Address { is64 ? a &+ delta : (a &+ delta) & 0xffff_ffff }
            segments = segments.map { var s = $0; s.vmaddr = shift(s.vmaddr); return s }
            sections = sections.map { var s = $0; s.address = shift(s.address); return s }
            symbols = symbols.map { var s = $0; s.address = shift(s.address); return s }
            imports = imports.map { var i = $0; i.address = shift(i.address); return i }
            entries = entries.map { var e = $0; e.address = shift(e.address); return e }
            functionStarts = functionStarts.map(shift)
            var moved: [Address: Fixup] = [:]
            moved.reserveCapacity(fixups.count)
            for (slot, f) in fixups {
                switch f {
                case .rebase(let t): moved[shift(slot)] = .rebase(target: shift(t))
                case .bind: moved[shift(slot)] = f
                }
            }
            fixups = moved
            // IAT slots are left alone: the loader binds them.
            let iatOffsets = Set(slots.keys.compactMap { view.offset(rva: UInt32(truncatingIfNeeded: $0 &- imageBase)) })
            try applyRelocations(writes, delta: delta, file: file, skip: iatOffsets)
        }

        return LoadedImage(
            file: file, format: .pe, architecture: arch, sliceOffset: 0, sliceSize: file.size, fileType: fileType,
            segments: segments, sections: sections, symbols: symbols, imports: imports, importNames: importNames,
            libraries: libraries, entryPoints: entries, functionStarts: functionStarts, fixups: fixups, uuid: uuid,
            platform: platform, minOS: "\(subsysMajor).\(subsysMinor)", imageBase: loadBase, objc: ObjCMetadata(),
            languageOverride: language, addressSlide: delta)
    }

    // MARK: Rebasing

    static let relHigh: UInt16 = 1, relLow: UInt16 = 2, relHighLow: UInt16 = 3, relHighAdj: UInt16 = 4, relDir64: UInt16 = 10
    static let relARMMov32: UInt16 = 5, relThumbMov32: UInt16 = 7
    static let fileRelocsStripped: UInt16 = 0x0001

    /// One slot the Windows loader patches when the image moves.
    struct RelocWrite {
        var fileOffset: Int
        var type: UInt16
        /// IMAGE_REL_BASED_HIGHADJ: low 16 bits of the full value (from the following entry).
        var low: UInt16
    }

    /// Re-applies base relocations for `delta` in the file's private mapping (the file on disk
    /// is never written). Offsets in `skip` (IAT slots) are left alone.
    static func applyRelocations(_ writes: [RelocWrite], delta: UInt64, file: MappedFile, skip: Set<Int>) throws(SeeError) {
        let todo = writes.filter { !skip.contains($0.fileOffset) && $0.fileOffset >= 0 && $0.fileOffset + width($0.type) <= file.size }
            .sorted { $0.fileOffset < $1.fileOffset }
        guard !todo.isEmpty else { return }
        let page = Int(getpagesize())
        let base = UnsafeMutableRawPointer(mutating: file.base)
        // One writable window spanning all slots: pages are copied on write, untouched pages stay shared.
        let startPage = todo[0].fileOffset & ~(page - 1)
        let endPage = min((todo.map { $0.fileOffset + width($0.type) }.max()! + page - 1) & ~(page - 1), (file.size + page - 1) & ~(page - 1))
        guard mprotect(base + startPage, endPage - startPage, PROT_READ | PROT_WRITE) == 0 else {
            throw .io("cannot make the private mapping writable to rebase: \(String(cString: strerror(errno)))")
        }
        defer { mprotect(base + startPage, endPage - startPage, PROT_READ) }
        let d32 = UInt32(truncatingIfNeeded: delta)
        for w in todo {
            let p = base + w.fileOffset
            switch w.type {
            case relDir64:
                p.storeBytes(of: (UInt64(littleEndian: p.loadUnaligned(as: UInt64.self)) &+ delta).littleEndian, as: UInt64.self)
            case relHighLow:
                p.storeBytes(of: (UInt32(littleEndian: p.loadUnaligned(as: UInt32.self)) &+ d32).littleEndian, as: UInt32.self)
            case relLow:
                p.storeBytes(of: (UInt16(littleEndian: p.loadUnaligned(as: UInt16.self)) &+ UInt16(truncatingIfNeeded: delta)).littleEndian, as: UInt16.self)
            case relHigh:
                let v = (UInt32(UInt16(littleEndian: p.loadUnaligned(as: UInt16.self))) << 16) &+ d32
                p.storeBytes(of: UInt16(truncatingIfNeeded: v >> 16).littleEndian, as: UInt16.self)
            case relARMMov32, relThumbMov32:
                var b = [UInt8](UnsafeRawBufferPointer(start: p, count: 8))
                if w.type == relThumbMov32 {
                    ThumbEncoding.setMov32(&b, 0, ThumbEncoding.mov32(b, 0) &+ d32)
                } else {
                    ThumbEncoding.setArmMov32(&b, 0, ThumbEncoding.armMov32(b, 0) &+ d32)
                }
                p.copyMemory(from: b, byteCount: 8)
            case relHighAdj:
                let full = (UInt32(UInt16(littleEndian: p.loadUnaligned(as: UInt16.self))) << 16) &+ UInt32(bitPattern: Int32(Int16(bitPattern: w.low)))
                let v = full &+ d32 &+ 0x8000
                p.storeBytes(of: UInt16(truncatingIfNeeded: v >> 16).littleEndian, as: UInt16.self)
            default:
                break
            }
        }
    }

    static func width(_ type: UInt16) -> Int {
        switch type {
        case relDir64, relARMMov32, relThumbMov32: 8
        case relHighLow: 4
        default: 2
        }
    }

    // MARK: CodeView

    /// The CodeView (PDB reference) record from the debug directory.
    public struct CodeViewRecord: Sendable, Hashable {
        /// "RSDS" (PDB 7.0, GUID) or "NB10" (PDB 2.0, 32-bit signature).
        public var format: String
        /// GUID formatted like `LoadedImage.uuid` (`XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`), or the
        /// NB10 signature as 8 hex digits.
        public var guid: String
        /// The 16 GUID bytes as stored (RSDS), or the 4 signature bytes (NB10).
        public var guidBytes: [UInt8]
        public var age: UInt32
        /// PDB path recorded by the linker (often a Windows path).
        public var path: String
    }

    /// What a debug-info reader needs from the headers: the preferred image base, section RVAs in
    /// section-table order (symbol records address `section index (1-based) : offset`) and the
    /// CodeView record.
    public struct DebugHeaders: Sendable, Hashable {
        public var preferredImageBase: Address
        public var sectionNames: [String]
        public var sectionRVAs: [UInt32]
        public var sectionSizes: [UInt32]
        public var codeView: CodeViewRecord?
    }

    /// Reads the PE headers of `file` again (cheap: no imports, thunks or relocations). nil when
    /// the file is not a well-formed PE image.
    public static func debugHeaders(file: MappedFile) -> DebugHeaders? {
        let buf = file.bytes
        let r = ByteReader(buf)
        guard (try? r.peek(UInt16.self, at: 0)) == 0x5a4d, let lfanew = try? r.peek(UInt32.self, at: 0x3c) else { return nil }
        let peOff = Int(lfanew)
        guard peOff >= 4, peOff <= buf.count - 24, (try? r.peek(UInt32.self, at: peOff)) == 0x0000_4550 else { return nil }
        let coff = peOff + 4
        guard let nsects = try? r.peek(UInt16.self, at: coff + 2), let optSize = try? r.peek(UInt16.self, at: coff + 16),
              optSize >= 96, let magic = try? r.peek(UInt16.self, at: coff + 20), magic == 0x20b || magic == 0x10b else { return nil }
        let opt = coff + 20, is64 = magic == 0x20b
        let base: Address? = is64 ? try? r.peek(UInt64.self, at: opt + 24) : (try? r.peek(UInt32.self, at: opt + 28)).map { Address($0) }
        guard let base, let fileAlignment = try? r.peek(UInt32.self, at: opt + 36),
              let sizeOfHeaders = try? r.peek(UInt32.self, at: opt + 60) else { return nil }
        let ndirOff = opt + (is64 ? 108 : 92)
        var debugDir: (rva: UInt32, size: UInt32) = (0, 0)
        if let n = try? r.peek(UInt32.self, at: ndirOff), n > UInt32(dirDebug), ndirOff + 4 + dirDebug * 8 + 8 <= opt + Int(optSize),
           let rva = try? r.peek(UInt32.self, at: ndirOff + 4 + dirDebug * 8), let size = try? r.peek(UInt32.self, at: ndirOff + 8 + dirDebug * 8) {
            debugDir = (rva, size)
        }
        let secTable = opt + Int(optSize)
        guard nsects <= 96, secTable + Int(nsects) * 40 <= buf.count else { return nil }
        var raw: [RawSection] = []
        for i in 0..<Int(nsects) {
            let o = secTable + i * 40
            guard let vsize = try? r.peek(UInt32.self, at: o + 8), let va = try? r.peek(UInt32.self, at: o + 12),
                  let rawSize = try? r.peek(UInt32.self, at: o + 16), var rawPtr = try? r.peek(UInt32.self, at: o + 20),
                  let chars = try? r.peek(UInt32.self, at: o + 36) else { return nil }
            if fileAlignment >= 0x200 { rawPtr &= ~0x1ff }
            let virtualSize = vsize != 0 ? vsize : rawSize
            var fileSize = UInt64(chars & scnUninitData != 0 && chars & scnInitData == 0 ? 0 : min(alignUp(rawSize, fileAlignment), virtualSize))
            if rawPtr == 0 { fileSize = 0 }
            fileSize = min(fileSize, UInt64(max(0, buf.count - Int(rawPtr))))
            raw.append(RawSection(name: r.fixedString(at: o, length: 8), rva: va, virtualSize: virtualSize, fileOffset: rawPtr,
                                  fileSize: UInt32(fileSize), characteristics: chars))
        }
        let view = PEView(buf: buf, sections: raw, sizeOfHeaders: sizeOfHeaders, imageBase: base, is64: is64)
        return DebugHeaders(preferredImageBase: base, sectionNames: raw.map(\.name), sectionRVAs: raw.map(\.rva),
                            sectionSizes: raw.map(\.virtualSize), codeView: codeView(buf: buf, view: view, debugDirectory: debugDir))
    }

    /// The first CodeView entry (IMAGE_DEBUG_TYPE_CODEVIEW) of the debug directory.
    static func codeView(buf: UnsafeRawBufferPointer, view: PEView, debugDirectory dir: (rva: UInt32, size: UInt32)) -> CodeViewRecord? {
        guard dir.rva != 0 else { return nil }
        let r = ByteReader(buf)
        for i in 0..<min(dir.size / 28, 64) {
            let d = dir.rva &+ i * 28
            guard let type = view.u32(rva: d + 12), type == 2, let size = view.u32(rva: d + 16),
                  let ptr = view.u32(rva: d + 24), size >= 24, Int(ptr) + Int(size) <= buf.count else { continue }
            let o = Int(ptr)
            let sig = buf.loadUnaligned(fromByteOffset: o, as: UInt32.self).littleEndian
            if sig == 0x5344_5352 { // "RSDS"
                let g = (0..<16).map { buf[o + 4 + $0] }
                let age = buf.loadUnaligned(fromByteOffset: o + 20, as: UInt32.self).littleEndian
                let path = r.cString(at: o + 24, limit: Int(size) - 24) ?? ""
                return CodeViewRecord(format: "RSDS", guid: formatGUID(g), guidBytes: g, age: age, path: path)
            } else if sig == 0x3031_424e { // "NB10"
                let s = buf.loadUnaligned(fromByteOffset: o + 8, as: UInt32.self).littleEndian
                let age = buf.loadUnaligned(fromByteOffset: o + 12, as: UInt32.self).littleEndian
                return CodeViewRecord(format: "NB10", guid: String(format: "%08X", s), guidBytes: (0..<4).map { buf[o + 8 + $0] }, age: age,
                                      path: r.cString(at: o + 16, limit: Int(size) - 16) ?? "")
            }
            return nil
        }
        return nil
    }

    /// Formats 16 GUID bytes (Data1-3 little-endian) as `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`.
    public static func formatGUID(_ g: [UInt8]) -> String {
        guard g.count == 16 else { return g.map { String(format: "%02X", $0) }.joined() }
        let d1 = UInt32(g[0]) | UInt32(g[1]) << 8 | UInt32(g[2]) << 16 | UInt32(g[3]) << 24
        let d2 = UInt16(g[4]) | UInt16(g[5]) << 8, d3 = UInt16(g[6]) | UInt16(g[7]) << 8
        let tail = g[8...].map { String(format: "%02X", $0) }.joined()
        return String(format: "%08X-%04X-%04X-", d1, d2, d3) + tail.prefix(4) + "-" + tail.dropFirst(4)
    }

    // MARK: Helpers

    struct RawSection {
        var name: String
        var rva: UInt32
        var virtualSize: UInt32
        var fileOffset: UInt32
        var fileSize: UInt32
        var characteristics: UInt32
    }

    /// RVA-addressed reads over the mapped file, before a `LoadedImage` exists.
    struct PEView {
        let buf: UnsafeRawBufferPointer
        let sections: [RawSection]
        let sizeOfHeaders: UInt32
        let imageBase: Address
        let is64: Bool

        func offset(rva: UInt32) -> Int? {
            for s in sections where rva >= s.rva && rva - s.rva < max(s.virtualSize, s.fileSize) {
                let delta = rva - s.rva
                return delta < s.fileSize ? Int(s.fileOffset) + Int(delta) : nil
            }
            return rva < sizeOfHeaders && Int(rva) < buf.count ? Int(rva) : nil
        }

        func read<T: FixedWidthInteger>(_: T.Type, rva: UInt32) -> T? {
            guard let o = offset(rva: rva), o + MemoryLayout<T>.size <= buf.count else { return nil }
            return T(littleEndian: buf.loadUnaligned(fromByteOffset: o, as: T.self))
        }
        func u8(rva: UInt32) -> UInt8? { read(UInt8.self, rva: rva) }
        func u16(rva: UInt32) -> UInt16? { read(UInt16.self, rva: rva) }
        func u32(rva: UInt32) -> UInt32? { read(UInt32.self, rva: rva) }
        func u64(rva: UInt32) -> UInt64? { read(UInt64.self, rva: rva) }
        func pointer(rva: UInt32) -> UInt64? { is64 ? u64(rva: rva) : u32(rva: rva).map(UInt64.init) }

        func cString(rva: UInt32, limit: Int = 1024) -> String? {
            guard let o = offset(rva: rva) else { return nil }
            return ByteReader(buf).cString(at: o, limit: limit)
        }
    }

    static func alignUp(_ v: UInt32, _ a: UInt32) -> UInt32 {
        guard a > 1 else { return v }
        let (s, o) = v.addingReportingOverflow(a - 1)
        return o ? v : s & ~(a - 1)
    }

    static func sectionKind(_ s: RawSection) -> Section.Kind {
        let c = s.characteristics
        if c & (scnCode | scnExecute) != 0 { return .code }
        if c & scnUninitData != 0 && c & scnInitData == 0 { return .zeroFill }
        switch s.name {
        case ".pdata", ".reloc", ".xdata", ".edata", ".idata", ".didat", ".tls", ".CRT": return .other
        default: break
        }
        if c & scnWrite != 0 { return .data }
        if s.name == ".rsrc" { return .other }
        return .constData
    }

    /// Scan a code section for import thunks that jump through an IAT slot.
    static func findThunks(buf: UnsafeRawBufferPointer, fileOffset: Int, size: Int, base: Address, arch: CPUArchitecture,
                           slots: [Address: Int]) -> [(Address, Int)] {
        guard fileOffset >= 0, size > 0, fileOffset + size <= buf.count else { return [] }
        let b = UnsafeRawBufferPointer(rebasing: buf[fileOffset..<(fileOffset + size)])
        var out: [(Address, Int)] = []
        switch arch {
        case .x86_64, .x86:
            guard size >= 6 else { return [] }
            var i = 0
            while i <= size - 6 {
                if b[i] == 0xff, b[i + 1] == 0x25 {
                    let imm = b.loadUnaligned(fromByteOffset: i + 2, as: UInt32.self).littleEndian
                    let target: Address = arch == .x86_64
                        ? base &+ Address(i + 6) &+ Address(bitPattern: Int64(Int32(bitPattern: imm)))
                        : Address(imm)
                    if let idx = slots[target] {
                        out.append((base + Address(i), idx))
                        i += 6
                        continue
                    }
                }
                i += 1
            }
        case .arm:
            // Thumb-2: movw r12, #lo; movt r12, #hi; ldr.w pc, [r12]
            guard size >= 12 else { return [] }
            var i = 0
            while i <= size - 12 {
                let h0 = ThumbEncoding.r16(b, i), l0 = ThumbEncoding.r16(b, i + 2)
                if h0 & 0xfbf0 == 0xf240, l0 & 0x8f00 == 0x0c00,
                   ThumbEncoding.r16(b, i + 4) & 0xfbf0 == 0xf2c0, ThumbEncoding.r16(b, i + 6) & 0x8f00 == 0x0c00,
                   ThumbEncoding.r16(b, i + 8) == 0xf8dc, ThumbEncoding.r16(b, i + 10) == 0xf000 {
                    let lo = ThumbEncoding.movImm(hi: h0, lo: l0)
                    let hi = ThumbEncoding.movImm(hi: ThumbEncoding.r16(b, i + 4), lo: ThumbEncoding.r16(b, i + 6))
                    if let idx = slots[Address(hi << 16 | lo)] {
                        out.append((base + Address(i), idx))
                        i += 12
                        continue
                    }
                }
                i += 2
            }
        default:
            guard arch == .arm64 || arch == .arm64e, size >= 12 else { return [] }
            var i = 0
            while i <= size - 12 {
                let w0 = b.loadUnaligned(fromByteOffset: i, as: UInt32.self).littleEndian
                if w0 & 0x9f00_001f == 0x9000_0010, // adrp x16, page
                   b.loadUnaligned(fromByteOffset: i + 8, as: UInt32.self).littleEndian == 0xd61f_0200 { // br x16
                    let w1 = b.loadUnaligned(fromByteOffset: i + 4, as: UInt32.self).littleEndian
                    if w1 & 0xffc0_03ff == 0xf940_0210 { // ldr x16, [x16, #off]
                        let immlo = UInt64((w0 >> 29) & 3), immhi = UInt64((w0 >> 5) & 0x7ffff)
                        var imm = Int64(bitPattern: (immhi << 2 | immlo) << 43) >> 43
                        imm <<= 12
                        let pc = base + Address(i)
                        let page = (pc & ~0xfff) &+ Address(bitPattern: imm)
                        let target = page &+ Address((w1 >> 10) & 0xfff) * 8
                        if let idx = slots[target] {
                            out.append((pc, idx))
                            i += 12
                            continue
                        }
                    }
                }
                i += 4
            }
        }
        return out
    }

    /// MSVC `/INCREMENTAL` thunk tables: runs of at least three back-to-back `jmp rel32` (x86,
    /// x86-64, 5 bytes each) or `b imm26` (ARM64, 4 bytes each) whose distinct targets lie in code
    /// outside the run. Returns (thunk, target) pairs.
    static func findIncrementalThunks(buf: UnsafeRawBufferPointer, fileOffset: Int, size: Int, base: Address, arch: CPUArchitecture,
                                      isCode: (Address) -> Bool) -> [(Address, Address)] {
        guard fileOffset >= 0, size > 0, fileOffset + size <= buf.count else { return [] }
        let b = UnsafeRawBufferPointer(rebasing: buf[fileOffset..<(fileOffset + size)])
        let x86 = arch == .x86_64 || arch == .x86
        guard x86 || arch == .arm64 || arch == .arm64e else { return [] }
        let width = x86 ? 5 : 4
        func target(at i: Int) -> Address? {
            guard i + width <= size else { return nil }
            if x86 {
                guard b[i] == 0xe9 else { return nil }
                let rel = Int32(bitPattern: b.loadUnaligned(fromByteOffset: i + 1, as: UInt32.self).littleEndian)
                let t = base &+ Address(i + 5) &+ Address(bitPattern: Int64(rel))
                return arch == .x86 ? t & 0xffff_ffff : t
            }
            let w = b.loadUnaligned(fromByteOffset: i, as: UInt32.self).littleEndian
            guard w & 0xfc00_0000 == 0x1400_0000 else { return nil }
            let imm = Int64(Int32(bitPattern: (w & 0x03ff_ffff) << 6) >> 6) * 4
            return base &+ Address(i) &+ Address(bitPattern: imm)
        }
        var out: [(Address, Address)] = []
        var i = 0
        let step = x86 ? 1 : 4
        while i + width <= size {
            guard target(at: i) != nil else { i += step; continue }
            var run: [(Address, Address)] = []
            var j = i
            while let t = target(at: j) { run.append((base + Address(j), t)); j += width }
            let lo = base + Address(i), hi = base + Address(j)
            let targets = run.map(\.1)
            if run.count >= 3, Set(targets).count == run.count, targets.allSatisfy({ isCode($0) && ($0 < lo || $0 >= hi) }) {
                out += run
                i = j
            } else {
                i += step
            }
        }
        return out
    }

    static func subsystemName(_ s: UInt16) -> String {
        switch s {
        case 1: "native"
        case 2: "GUI"
        case 3: "console"
        case 5: "OS/2 console"
        case 7: "POSIX console"
        case 9: "Windows CE GUI"
        case 10: "EFI application"
        case 11: "EFI boot service driver"
        case 12: "EFI runtime driver"
        case 13: "EFI ROM"
        case 14: "Xbox"
        case 16: "boot application"
        default: "subsystem \(s)"
        }
    }

    static func machineName(_ m: UInt16) -> String {
        switch m {
        case 0x01c0: "ARM"
        case 0x01c2: "ARM Thumb"
        case 0x01c4: "ARM Thumb-2 (ARMNT)"
        case 0x0200: "Itanium"
        case 0xa641: "ARM64EC"
        case 0xa64e: "ARM64X"
        case 0x0166: "MIPS R4000"
        case 0x0169: "MIPS WCE v2"
        case 0x01f0: "PowerPC"
        case 0x01f1: "PowerPC FP"
        case 0x01a2: "Hitachi SH3"
        case 0x01a6: "Hitachi SH4"
        case 0x0ebc: "EFI byte code"
        case 0x5032: "RISC-V 32"
        case 0x5064: "RISC-V 64"
        case 0x5128: "RISC-V 128"
        case 0x6232: "LoongArch 32"
        case 0x6264: "LoongArch 64"
        case 0x9041: "Mitsubishi M32R"
        case 0x0000: "unknown"
        default: "unrecognised"
        }
    }
}
