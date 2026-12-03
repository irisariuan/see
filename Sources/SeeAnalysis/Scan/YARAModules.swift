import Foundation

/// A value in a module's structure (`pe.sections[0].name`).
public indirect enum YARAModuleValue: Sendable {
    case int(Int64)
    case double(Double)
    case string([UInt8])
    case structure([String: YARAModuleValue])
    case array([YARAModuleValue])
    case dictionary([String: YARAModuleValue])
    case function(@Sendable ([YARAValue]) -> YARAValue)
    case undefined

    public static func str(_ s: String) -> YARAModuleValue { .string(Array(s.utf8)) }
    public static func int<T: BinaryInteger>(_ v: T) -> YARAModuleValue { .int(Int64(truncatingIfNeeded: v)) }
}

/// A value during condition evaluation.
public enum YARAValue: Sendable {
    case int(Int64)
    case double(Double)
    case string([UInt8])
    case bool(Bool)
    case object(YARAModuleValue)
    /// A regex literal passed to a module function (`pe.imports(/kernel32/i, /Virtual.*/)`):
    /// true when it matches somewhere in the bytes.
    case matcher(@Sendable ([UInt8]) -> Bool)
    case undefined

    var truthy: Bool {
        switch self {
        case .bool(let b): b
        case .int(let i): i != 0
        case .double(let d): d != 0
        case .string(let s): !s.isEmpty
        case .object, .matcher: true
        case .undefined: false
        }
    }
    var isUndefined: Bool { if case .undefined = self { true } else { false } }
    var int: Int64? {
        switch self {
        case .int(let i): i
        case .bool(let b): b ? 1 : 0
        case .double(let d) where d.isFinite && abs(d) < 9e18: Int64(d)
        default: nil
        }
    }
    var double: Double? {
        switch self {
        case .int(let i): Double(i)
        case .double(let d): d
        default: nil
        }
    }
}

/// The data the `pe`, `elf` and `math` modules read.
public struct YARAModuleInput: Sendable {
    /// The whole file.
    public var file: YARAByteSource
    /// Imports as (library, function) and exported names (from the loader).
    public var imports: [(library: String, function: String)]
    public var exports: [String]
    public init(file: YARAByteSource, imports: [(library: String, function: String)] = [], exports: [String] = []) {
        self.file = file
        self.imports = imports
        self.exports = exports
    }
}

/// Random access to scanned bytes.
public struct YARAByteSource: @unchecked Sendable {
    public var bytes: UnsafeRawBufferPointer
    public init(_ bytes: UnsafeRawBufferPointer) { self.bytes = bytes }
    public var count: Int { bytes.count }
    func u8(_ o: Int) -> UInt8? { o >= 0 && o < bytes.count ? bytes[o] : nil }
    func le(_ o: Int, _ n: Int) -> UInt64? {
        guard o >= 0, n > 0, o + n <= bytes.count else { return nil }
        var v: UInt64 = 0
        for k in 0..<n { v |= UInt64(bytes[o + k]) << UInt64(8 * k) }
        return v
    }
    func be(_ o: Int, _ n: Int) -> UInt64? {
        guard o >= 0, n > 0, o + n <= bytes.count else { return nil }
        var v: UInt64 = 0
        for k in 0..<n { v = v << 8 | UInt64(bytes[o + k]) }
        return v
    }
    func slice(_ o: Int, _ n: Int) -> UnsafeRawBufferPointer? {
        guard o >= 0, n >= 0, o <= bytes.count else { return nil }
        return UnsafeRawBufferPointer(rebasing: bytes[o..<min(bytes.count, o + n)])
    }
}

public enum YARAModules {
    public static let known: Set<String> = ["pe", "elf", "math"]

    static func build(_ name: String, _ input: YARAModuleInput) -> YARAModuleValue {
        switch name {
        case "pe": pe(input)
        case "elf": elf(input)
        case "math": math(input)
        default: .undefined
        }
    }

    // MARK: pe

    static func pe(_ input: YARAModuleInput) -> YARAModuleValue {
        let f = input.file
        var m: [String: YARAModuleValue] = [
            "MACHINE_UNKNOWN": .int(0), "MACHINE_I386": .int(0x14c), "MACHINE_AMD64": .int(0x8664), "MACHINE_ARM": .int(0x1c0),
            "MACHINE_ARMNT": .int(0x1c4), "MACHINE_ARM64": .int(0xaa64), "MACHINE_IA64": .int(0x200),
            "RELOCS_STRIPPED": .int(0x1), "EXECUTABLE_IMAGE": .int(0x2), "LARGE_ADDRESS_AWARE": .int(0x20), "MACHINE_32BIT": .int(0x100),
            "DEBUG_STRIPPED": .int(0x200), "SYSTEM": .int(0x1000), "DLL": .int(0x2000),
            "SUBSYSTEM_UNKNOWN": .int(0), "SUBSYSTEM_NATIVE": .int(1), "SUBSYSTEM_WINDOWS_GUI": .int(2), "SUBSYSTEM_WINDOWS_CUI": .int(3),
            "SUBSYSTEM_EFI_APPLICATION": .int(10),
            "SECTION_CNT_CODE": .int(0x20), "SECTION_CNT_INITIALIZED_DATA": .int(0x40), "SECTION_CNT_UNINITIALIZED_DATA": .int(0x80),
            "SECTION_MEM_DISCARDABLE": .int(0x0200_0000), "SECTION_MEM_SHARED": .int(0x1000_0000),
            "SECTION_MEM_EXECUTE": .int(0x2000_0000), "SECTION_MEM_READ": .int(0x4000_0000), "SECTION_MEM_WRITE": .int(0x8000_0000),
            "RESOURCE_TYPE_CURSOR": .int(1), "RESOURCE_TYPE_BITMAP": .int(2), "RESOURCE_TYPE_ICON": .int(3), "RESOURCE_TYPE_MENU": .int(4),
            "RESOURCE_TYPE_DIALOG": .int(5), "RESOURCE_TYPE_STRING": .int(6), "RESOURCE_TYPE_FONTDIR": .int(7), "RESOURCE_TYPE_FONT": .int(8),
            "RESOURCE_TYPE_ACCELERATOR": .int(9), "RESOURCE_TYPE_RCDATA": .int(10), "RESOURCE_TYPE_MESSAGETABLE": .int(11),
            "RESOURCE_TYPE_GROUP_CURSOR": .int(12), "RESOURCE_TYPE_GROUP_ICON": .int(14), "RESOURCE_TYPE_VERSION": .int(16),
            "RESOURCE_TYPE_DLGINCLUDE": .int(17), "RESOURCE_TYPE_PLUGPLAY": .int(19), "RESOURCE_TYPE_VXD": .int(20),
            "RESOURCE_TYPE_ANICURSOR": .int(21), "RESOURCE_TYPE_ANIICON": .int(22), "RESOURCE_TYPE_HTML": .int(23),
            "RESOURCE_TYPE_MANIFEST": .int(24),
            "IMAGE_DIRECTORY_ENTRY_EXPORT": .int(0), "IMAGE_DIRECTORY_ENTRY_IMPORT": .int(1), "IMAGE_DIRECTORY_ENTRY_RESOURCE": .int(2),
            "IMAGE_DIRECTORY_ENTRY_SECURITY": .int(4), "IMAGE_DIRECTORY_ENTRY_BASERELOC": .int(5), "IMAGE_DIRECTORY_ENTRY_DEBUG": .int(6),
            "IMAGE_DIRECTORY_ENTRY_TLS": .int(9), "IMAGE_DIRECTORY_ENTRY_IAT": .int(12), "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR": .int(14),
        ]
        guard f.le(0, 2) == 0x5a4d, let lfanew = f.le(0x3c, 4).map(Int.init), f.le(lfanew, 4) == 0x4550 else {
            m["is_pe"] = .int(0)
            return .structure(m)
        }
        let coff = lfanew + 4
        let machine = f.le(coff, 2) ?? 0, nsec = Int(f.le(coff + 2, 2) ?? 0), timestamp = f.le(coff + 4, 4) ?? 0
        let optSize = Int(f.le(coff + 16, 2) ?? 0), characteristics = f.le(coff + 18, 2) ?? 0
        let opt = coff + 20
        let magic = f.le(opt, 2) ?? 0
        let is64 = magic == 0x20b
        let entryRVA = f.le(opt + 16, 4) ?? 0
        let imageBase = is64 ? (f.le(opt + 24, 8) ?? 0) : (f.le(opt + 28, 4) ?? 0)
        let subsystem = f.le(opt + 68, 2) ?? 0
        let dllCharacteristics = f.le(opt + 70, 2) ?? 0
        let secTable = opt + optSize
        var sections: [YARAModuleValue] = []
        var raw: [(name: String, va: UInt64, vsize: UInt64, off: UInt64, size: UInt64)] = []
        for i in 0..<min(nsec, 96) {
            let o = secTable + i * 40
            guard let nameBytes = f.slice(o, 8), nameBytes.count == 8 else { break }
            let name = Array(nameBytes.prefix { $0 != 0 })
            let vsize = f.le(o + 8, 4) ?? 0, va = f.le(o + 12, 4) ?? 0, rsize = f.le(o + 16, 4) ?? 0, roff = f.le(o + 20, 4) ?? 0
            let ch = f.le(o + 36, 4) ?? 0
            raw.append((String(decoding: name, as: UTF8.self), va, vsize, roff, rsize))
            sections.append(.structure([
                "name": .string(name), "full_name": .string(name), "virtual_address": .int(va), "virtual_size": .int(vsize),
                "raw_data_offset": .int(roff), "raw_data_size": .int(rsize), "characteristics": .int(ch),
            ]))
        }
        let sectionTableEnd = UInt64(secTable + nsec * 40)
        let rawSections = raw
        @Sendable func rvaToOffset(_ rva: UInt64) -> Int64? {
            for s in rawSections where rva >= s.va && rva < s.va + max(s.vsize, s.size) {
                return Int64(rva - s.va + s.off)
            }
            return rva < sectionTableEnd ? Int64(rva) : nil
        }
        let imports = input.imports.map { (lib: $0.library.lowercased(), fn: $0.function) }
        let exports = input.exports
        let names = raw.map(\.name)
        m["is_pe"] = .int(1)
        m["machine"] = .int(machine)
        m["number_of_sections"] = .int(nsec)
        m["timestamp"] = .int(timestamp)
        m["characteristics"] = .int(characteristics)
        m["dll_characteristics"] = .int(dllCharacteristics)
        m["entry_point_raw"] = .int(entryRVA)
        m["entry_point"] = rvaToOffset(entryRVA).map { .int($0) } ?? .undefined
        m["image_base"] = .int(imageBase)
        m["subsystem"] = .int(subsystem)
        m["opthdr_magic"] = .int(magic)
        m["sections"] = .array(sections)
        m["number_of_imports"] = .int(Set(imports.map(\.lib)).count)
        m["number_of_imported_functions"] = .int(imports.count)
        m["number_of_exports"] = .int(exports.count)
        m["is_dll"] = .function { _ in .int(characteristics & 0x2000 != 0 ? 1 : 0) }
        m["is_32bit"] = .function { _ in .int(magic == 0x10b ? 1 : 0) }
        m["is_64bit"] = .function { _ in .int(is64 ? 1 : 0) }
        m["section_index"] = .function { args in
            if case .string(let s)? = args.first {
                let n = String(decoding: s, as: UTF8.self)
                return names.firstIndex(of: n).map { .int(Int64($0)) } ?? .undefined
            }
            if let off = args.first?.int {
                return rawSections.firstIndex { UInt64(off) >= $0.off && UInt64(off) < $0.off + $0.size }.map { .int(Int64($0)) } ?? .undefined
            }
            return .undefined
        }
        m["imports"] = .function { args in
            guard case .string(let l)? = args.first else { return .undefined }
            let lib = String(decoding: l, as: UTF8.self).lowercased()
            if args.count >= 2, case .string(let fnb) = args[1] {
                let fn = String(decoding: fnb, as: UTF8.self)
                return .int(imports.contains { $0.lib == lib && ($0.fn == fn || $0.fn == "_" + fn) } ? 1 : 0)
            }
            return .int(Int64(imports.filter { $0.lib == lib }.count))
        }
        m["exports"] = .function { args in
            guard case .string(let nb)? = args.first else { return .undefined }
            let n = String(decoding: nb, as: UTF8.self)
            return .int(exports.contains { $0 == n || $0 == "_" + n } ? 1 : 0)
        }
        m["rva_to_offset"] = .function { args in
            guard let r = args.first?.int, r >= 0 else { return .undefined }
            return rvaToOffset(UInt64(r)).map { .int($0) } ?? .undefined
        }
        let ddBase = opt + (is64 ? 112 : 96)
        let ddCount = Int(min(f.le(opt + (is64 ? 108 : 92), 4) ?? 0, 16))
        let dataDirs = (0..<ddCount).map { i in (rva: f.le(ddBase + i * 8, 4) ?? 0, size: f.le(ddBase + i * 8 + 4, 4) ?? 0) }
        m["number_of_rva_and_sizes"] = .int(ddCount)
        m["data_directories"] = .array(dataDirs.map { .structure(["virtual_address": .int($0.rva), "size": .int($0.size)]) })
        m.merge(peExtras(f, lfanew: lfanew, dataDirs: dataDirs, is64: is64, rvaToOffset: rvaToOffset,
                         loaderImports: input.imports)) { _, b in b }
        return .structure(m)
    }

    // MARK: elf

    static func elf(_ input: YARAModuleInput) -> YARAModuleValue {
        let f = input.file
        var m: [String: YARAModuleValue] = [
            "ET_NONE": .int(0), "ET_REL": .int(1), "ET_EXEC": .int(2), "ET_DYN": .int(3), "ET_CORE": .int(4),
            "EM_NONE": .int(0), "EM_386": .int(3), "EM_MIPS": .int(8), "EM_PPC": .int(20), "EM_PPC64": .int(21), "EM_ARM": .int(40),
            "EM_X86_64": .int(62), "EM_AARCH64": .int(183), "EM_RISCV": .int(243),
            "SHT_NULL": .int(0), "SHT_PROGBITS": .int(1), "SHT_SYMTAB": .int(2), "SHT_STRTAB": .int(3), "SHT_NOBITS": .int(8),
            "SHT_DYNSYM": .int(11),
            "SHF_WRITE": .int(1), "SHF_ALLOC": .int(2), "SHF_EXECINSTR": .int(4),
            "PT_NULL": .int(0), "PT_LOAD": .int(1), "PT_DYNAMIC": .int(2), "PT_INTERP": .int(3), "PT_NOTE": .int(4),
            "PF_X": .int(1), "PF_W": .int(2), "PF_R": .int(4),
        ]
        guard f.be(0, 4) == 0x7f45_4c46, let cls = f.u8(4), let data = f.u8(5) else { return .structure(m) }
        let is64 = cls == 2, big = data == 2
        func rd(_ o: Int, _ n: Int) -> UInt64 { (big ? f.be(o, n) : f.le(o, n)) ?? 0 }
        let type = rd(16, 2), machine = rd(18, 2)
        let entry = is64 ? rd(24, 8) : rd(24, 4)
        let phoff = Int(is64 ? rd(32, 8) : rd(28, 4)), shoff = Int(is64 ? rd(40, 8) : rd(32, 4))
        let phentsize = Int(rd(is64 ? 54 : 42, 2)), phnum = Int(rd(is64 ? 56 : 44, 2))
        let shentsize = Int(rd(is64 ? 58 : 46, 2)), shnum = Int(rd(is64 ? 60 : 48, 2)), shstrndx = Int(rd(is64 ? 62 : 50, 2))
        var segs: [YARAModuleValue] = []
        var loads: [(va: UInt64, off: UInt64, size: UInt64)] = []
        var rawSegments: [(type: UInt64, offset: UInt64, size: UInt64)] = []
        for i in 0..<min(phnum, 256) where phentsize > 0 {
            let o = phoff + i * phentsize
            let t = rd(o, 4)
            let flags = is64 ? rd(o + 4, 4) : rd(o + 24, 4)
            let off = is64 ? rd(o + 8, 8) : rd(o + 4, 4)
            let va = is64 ? rd(o + 16, 8) : rd(o + 8, 4)
            let fsz = is64 ? rd(o + 32, 8) : rd(o + 16, 4)
            let msz = is64 ? rd(o + 40, 8) : rd(o + 20, 4)
            if t == 1 { loads.append((va, off, fsz)) }
            rawSegments.append((t, off, fsz))
            segs.append(.structure(["type": .int(t), "flags": .int(flags), "offset": .int(off), "virtual_address": .int(va),
                                    "file_size": .int(fsz), "memory_size": .int(msz)]))
        }
        var sections: [YARAModuleValue] = []
        var rawSections: [(type: UInt64, offset: UInt64, size: UInt64, link: Int, entsize: UInt64)] = []
        if shentsize > 0, shnum > 0, shnum < 4096 {
            let strOff = shstrndx < shnum ? Int(is64 ? rd(shoff + shstrndx * shentsize + 24, 8) : rd(shoff + shstrndx * shentsize + 16, 4)) : -1
            for i in 0..<shnum {
                let o = shoff + i * shentsize
                let nameIdx = Int(rd(o, 4)), t = rd(o + 4, 4)
                let flags = is64 ? rd(o + 8, 8) : rd(o + 8, 4)
                let addr = is64 ? rd(o + 16, 8) : rd(o + 12, 4)
                let off = is64 ? rd(o + 24, 8) : rd(o + 16, 4)
                let size = is64 ? rd(o + 32, 8) : rd(o + 20, 4)
                let link = Int(is64 ? rd(o + 40, 4) : rd(o + 24, 4))
                let entsize = is64 ? rd(o + 56, 8) : rd(o + 36, 4)
                rawSections.append((t, off, size, link, entsize))
                var name: [UInt8] = []
                if strOff >= 0 {
                    var k = strOff + nameIdx
                    while let b = f.u8(k), b != 0, name.count < 256 { name.append(b); k += 1 }
                }
                sections.append(.structure(["name": .string(name), "type": .int(t), "flags": .int(flags), "address": .int(addr),
                                            "offset": .int(off), "size": .int(size)]))
            }
        }
        m["type"] = .int(type)
        m["machine"] = .int(machine)
        m["number_of_sections"] = .int(sections.count)
        m["number_of_segments"] = .int(segs.count)
        m["sections"] = .array(sections)
        m["segments"] = .array(segs)
        m["sh_offset"] = .int(shoff)
        m["ph_offset"] = .int(phoff)
        // YARA reports the entry point as a file offset.
        if let l = loads.first(where: { entry >= $0.va && entry < $0.va + $0.size }) {
            m["entry_point"] = .int(entry - l.va + l.off)
        } else if type == 1 {
            m["entry_point"] = .int(entry)
        }
        m.merge(elfExtras(f, is64: is64, big: big, sections: rawSections, segments: rawSegments)) { a, _ in a }
        return .structure(m)
    }

    // MARK: math

    static func histogram(_ b: UnsafeRawBufferPointer) -> [Int] {
        var h = [Int](repeating: 0, count: 256)
        for x in b { h[Int(x)] += 1 }
        return h
    }

    static func entropy(_ b: UnsafeRawBufferPointer) -> Double {
        guard b.count > 0 else { return 0 }
        let n = Double(b.count)
        return histogram(b).reduce(0.0) { acc, c in
            guard c > 0 else { return acc }
            let p = Double(c) / n
            return acc - p * log2(p)
        }
    }

    static func math(_ input: YARAModuleInput) -> YARAModuleValue {
        let f = input.file
        /// The bytes named by (offset, size) or a string argument.
        @Sendable func data(_ args: [YARAValue], _ body: (UnsafeRawBufferPointer) -> YARAValue) -> YARAValue {
            if case .string(let s)? = args.first { return s.withUnsafeBytes(body) }
            guard args.count >= 2, let o = args[0].int, let n = args[1].int, o >= 0, n >= 0, o < f.count,
                  let b = f.slice(Int(o), Int(n)) else { return .undefined }
            return body(b)
        }
        @Sendable func numbers(_ args: [YARAValue]) -> [Double]? {
            let d = args.compactMap(\.double)
            return d.count == args.count ? d : nil
        }
        let m: [String: YARAModuleValue] = [
            "MEAN_BYTES": .double(127.5),
            "entropy": .function { args in data(args) { .double(entropy($0)) } },
            "mean": .function { args in data(args) { b in b.isEmpty ? .undefined : .double(Double(b.reduce(0) { $0 + Int($1) }) / Double(b.count)) } },
            "deviation": .function { args in
                let mean: Double
                if case .string = args.first { mean = args.count > 1 ? (args[1].double ?? 0) : 0 } else { mean = args.count > 2 ? (args[2].double ?? 0) : 0 }
                return data(args) { b in b.isEmpty ? .undefined : .double(b.reduce(0.0) { $0 + abs(Double($1) - mean) } / Double(b.count)) }
            },
            "serial_correlation": .function { args in
                data(args) { b in
                    guard b.count > 1 else { return .undefined }
                    var scct1 = 0.0, scct2 = 0.0, scct3 = 0.0, last = 0.0, first = 0.0
                    for (i, x) in b.enumerated() {
                        let v = Double(x)
                        if i == 0 { first = v } else { scct1 += last * v }
                        scct2 += v; scct3 += v * v; last = v
                    }
                    scct1 += last * first
                    let n = Double(b.count)
                    let den = n * scct3 - scct2 * scct2
                    return .double(den == 0 ? -100000 : (n * scct1 - scct2 * scct2) / den)
                }
            },
            "count": .function { args in
                guard let byte = args.first?.int else { return .undefined }
                return data(Array(args.dropFirst())) { b in .int(Int64(b.filter { Int64($0) == byte }.count)) }
            },
            "percentage": .function { args in
                guard let byte = args.first?.int else { return .undefined }
                return data(Array(args.dropFirst())) { b in b.isEmpty ? .undefined : .double(Double(b.filter { Int64($0) == byte }.count) / Double(b.count)) }
            },
            "mode": .function { args in
                data(args) { b in
                    let h = histogram(b)
                    return b.isEmpty ? .undefined : .int(Int64(h.indices.max { h[$0] < h[$1] || (h[$0] == h[$1] && $0 > $1) }!))
                }
            },
            "in_range": .function { args in
                guard let v = numbers(args), v.count == 3 else { return .undefined }
                return .int(v[0] >= v[1] && v[0] <= v[2] ? 1 : 0)
            },
            "min": .function { args in
                guard args.count == 2, let a = args[0].int, let b = args[1].int else { return .undefined }
                return .int(Swift.min(a, b))
            },
            "max": .function { args in
                guard args.count == 2, let a = args[0].int, let b = args[1].int else { return .undefined }
                return .int(Swift.max(a, b))
            },
            "abs": .function { args in
                guard let a = args.first?.int else { return .undefined }
                return .int(a == .min ? .max : Swift.abs(a))
            },
            "to_number": .function { args in .int(args.first?.truthy == true ? 1 : 0) },
        ]
        return .structure(m)
    }
}
