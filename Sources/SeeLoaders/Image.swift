public import SeeCore
public import Foundation

public enum BinaryFormat: String, Sendable, Codable {
    case machO = "mach-o"
    case elf
    case pe
    /// COFF object file (`.obj`), not a linked PE image.
    case coff
    case raw
    /// JVM class files and JARs (ManagedImage.swift).
    case jvm
    /// Android DEX files and APKs (ManagedImage.swift).
    case dex
    /// DOS `MZ` executables (DOSLoaders.swift).
    case mz
    /// 16-bit Windows / OS/2 New Executables (DOSLoaders.swift).
    case ne
    /// Intel OMF-51 object and absolute modules (OMF51Loader.swift).
    case omf
}

/// A CPU architecture: one of the short names See knows (`arm64`, `mips`, `ppc64le`, …) or a
/// full SLEIGH language id (`processor:endian:size:variant[:compiler]`) for anything else.
/// The short names keep their historical spelling for the original five families.
public struct CPUArchitecture: RawRepresentable, Sendable, Codable, Hashable, CaseIterable, CustomStringConvertible {
    public let rawValue: String

    struct Known { var name: String; var language: String; var pointerSize: Int; var summary: String }

    /// Short names: name → default language + compiler spec. Order is the listing order.
    static let known: [Known] = [
        Known(name: "arm64", language: "AARCH64:LE:64:AppleSilicon:default", pointerSize: 8, summary: "AArch64 (Apple)"),
        Known(name: "arm64e", language: "AARCH64:LE:64:AppleSilicon:default", pointerSize: 8, summary: "AArch64 with pointer authentication"),
        Known(name: "x86_64", language: "x86:LE:64:default:gcc", pointerSize: 8, summary: "x86-64"),
        Known(name: "x86", language: "x86:LE:32:default:gcc", pointerSize: 4, summary: "x86 (i386)"),
        Known(name: "arm", language: "ARM:LE:32:v8:default", pointerSize: 4, summary: "32-bit ARM, little-endian"),
        Known(name: "armbe", language: "ARM:BE:32:v8:default", pointerSize: 4, summary: "32-bit ARM, big-endian"),
        Known(name: "thumb", language: "ARM:LE:32:v8T:default", pointerSize: 4, summary: "32-bit ARM, Thumb by default"),
        Known(name: "arm64be", language: "AARCH64:BE:64:v8A:default", pointerSize: 8, summary: "AArch64, big-endian"),
        Known(name: "x86_16", language: "x86:LE:16:Real Mode:default", pointerSize: 2, summary: "x86 16-bit real mode"),
        Known(name: "x86_16p", language: "x86:LE:16:Protected Mode:default", pointerSize: 2, summary: "x86 16-bit protected mode (Win16 NE)"),
        Known(name: "mips", language: "MIPS:BE:32:default:default", pointerSize: 4, summary: "MIPS32, big-endian"),
        Known(name: "mipsel", language: "MIPS:LE:32:default:default", pointerSize: 4, summary: "MIPS32, little-endian"),
        Known(name: "mips64", language: "MIPS:BE:64:default:default", pointerSize: 8, summary: "MIPS64, big-endian"),
        Known(name: "mips64el", language: "MIPS:LE:64:default:default", pointerSize: 8, summary: "MIPS64, little-endian"),
        Known(name: "micromips", language: "MIPS:BE:32:micro:default", pointerSize: 4, summary: "microMIPS, big-endian"),
        Known(name: "micromipsel", language: "MIPS:LE:32:micro:default", pointerSize: 4, summary: "microMIPS, little-endian"),
        Known(name: "ppc", language: "PowerPC:BE:32:default:default", pointerSize: 4, summary: "PowerPC 32-bit, big-endian"),
        Known(name: "ppcle", language: "PowerPC:LE:32:default:default", pointerSize: 4, summary: "PowerPC 32-bit, little-endian"),
        Known(name: "ppc64", language: "PowerPC:BE:64:default:default", pointerSize: 8, summary: "PowerPC 64-bit, big-endian"),
        Known(name: "ppc64le", language: "PowerPC:LE:64:default:default", pointerSize: 8, summary: "PowerPC 64-bit, little-endian"),
        Known(name: "riscv32", language: "RISCV:LE:32:default:gcc", pointerSize: 4, summary: "RISC-V RV32GC"),
        Known(name: "riscv64", language: "RISCV:LE:64:default:gcc", pointerSize: 8, summary: "RISC-V RV64GC"),
        Known(name: "sparc", language: "sparc:BE:32:default:default", pointerSize: 4, summary: "SPARC V8/V9, 32-bit"),
        Known(name: "sparc64", language: "sparc:BE:64:default:default", pointerSize: 8, summary: "SPARC V9, 64-bit"),
        Known(name: "m68k", language: "68000:BE:32:default:default", pointerSize: 4, summary: "Motorola 68000 family"),
        Known(name: "avr8", language: "avr8:LE:16:default:gcc", pointerSize: 2, summary: "Atmel AVR 8-bit"),
        Known(name: "msp430", language: "TI_MSP430:LE:16:default:default", pointerSize: 2, summary: "TI MSP430"),
        Known(name: "msp430x", language: "TI_MSP430X:LE:32:default:default", pointerSize: 4, summary: "TI MSP430X (20-bit)"),
        Known(name: "sh", language: "SuperH:BE:32:SH-2A:default", pointerSize: 4, summary: "SuperH SH-2A"),
        Known(name: "sh4", language: "SuperH4:LE:32:default:default", pointerSize: 4, summary: "SuperH SH-4, little-endian"),
        Known(name: "sh4eb", language: "SuperH4:BE:32:default:default", pointerSize: 4, summary: "SuperH SH-4, big-endian"),
        Known(name: "v850", language: "V850:LE:32:default:default", pointerSize: 4, summary: "Renesas V850"),
        Known(name: "8051", language: "8051:BE:16:default:default", pointerSize: 2, summary: "Intel 8051"),
        Known(name: "xtensa", language: "Xtensa:LE:32:default:default", pointerSize: 4, summary: "Tensilica Xtensa, little-endian"),
        Known(name: "xtensaeb", language: "Xtensa:BE:32:default:default", pointerSize: 4, summary: "Tensilica Xtensa, big-endian"),
        Known(name: "tricore", language: "tricore:LE:32:default:default", pointerSize: 4, summary: "Infineon TriCore"),
        Known(name: "ebpf", language: "eBPF:LE:64:default:default", pointerSize: 8, summary: "eBPF, little-endian"),
        Known(name: "ebpfeb", language: "eBPF:BE:64:default:default", pointerSize: 8, summary: "eBPF, big-endian"),
    ]
    private static let knownByName: [String: Known] = Dictionary(known.map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })

    /// Accepts a short name (`mips`, `ppc64le`, …) or a SLEIGH language id with at least four
    /// `:`-separated parts. Language ids are not checked against the bundled specs here.
    public init?(rawValue: String) {
        if Self.knownByName[rawValue] != nil {
            self.rawValue = rawValue
        } else if rawValue.split(separator: ":", omittingEmptySubsequences: false).count >= 4 {
            self.rawValue = Self.shortName(forLanguage: rawValue) ?? rawValue
        } else {
            return nil
        }
    }

    private init(known: String) { rawValue = known }

    /// The architecture for a SLEIGH language id (4- or 5-part): its short name when one
    /// matches, else the id itself.
    public init(language: String) { rawValue = Self.shortName(forLanguage: language) ?? language }

    static func shortName(forLanguage id: String) -> String? {
        let parts = id.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count >= 4 else { return nil }
        let base = parts.prefix(4).joined(separator: ":")
        if parts.count >= 5 { return known.first { $0.language == id }?.name }
        return known.first { $0.language.hasPrefix(base + ":") }?.name
    }

    public static let arm64 = CPUArchitecture(known: "arm64")
    public static let arm64e = CPUArchitecture(known: "arm64e")
    public static let x86_64 = CPUArchitecture(known: "x86_64")
    public static let x86 = CPUArchitecture(known: "x86")
    public static let arm = CPUArchitecture(known: "arm")

    /// The families See supported before languages became generic; loaders keep their
    /// hand-tuned paths (Thumb detection, PLT scanning, Apple cspec) for these.
    public static let originalFamilies: Set<CPUArchitecture> = [.arm64, .arm64e, .x86_64, .x86, .arm]

    /// Every short name, in listing order.
    public static var allCases: [CPUArchitecture] { known.map { CPUArchitecture(known: $0.name) } }
    /// Short names with a one-line summary, for help text and schemas.
    public static var shortNames: [(name: String, summary: String, language: String)] { known.map { ($0.name, $0.summary, $0.language) } }

    /// True when this is a full language id rather than a short name.
    public var isLanguageID: Bool { Self.knownByName[rawValue] == nil }

    /// SLEIGH language id + compiler spec used for this architecture.
    public var languageID: String {
        if let k = Self.knownByName[rawValue] { return k.language }
        let parts = rawValue.split(separator: ":", omittingEmptySubsequences: false)
        return parts.count >= 5 ? rawValue : rawValue + ":default"
    }

    public var pointerSize: Int {
        if let k = Self.knownByName[rawValue] { return k.pointerSize }
        let parts = rawValue.split(separator: ":", omittingEmptySubsequences: false)
        let bits = parts.count >= 3 ? Int(parts[2]) ?? 32 : 32
        return max(1, min(8, bits / 8))
    }

    /// Context a language needs everywhere that its .pspec does not set: MIPS `micro` and `16e`
    /// variants decode the compressed ISA only with `ISA_MODE` = 1 (Ghidra's loader sets it).
    public static func defaultContext(forLanguage id: String) -> [ContextRange] {
        let parts = id.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count >= 4, parts[0] == "MIPS" else { return [] }
        let variant = parts[3].lowercased()
        guard variant.contains("micro") || variant.contains("16e") else { return [] }
        return [ContextRange(name: "ISA_MODE", start: 0, end: .max, value: 1)]
    }

    /// Big-endian per the language id's second field.
    public var isBigEndian: Bool { languageID.split(separator: ":").dropFirst().first == "BE" }

    /// The SLEIGH processor name (`AARCH64`, `MIPS`, …).
    public var processor: String { String(languageID.split(separator: ":").first ?? "") }

    public var description: String { rawValue }

    public init(from decoder: any Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let v = CPUArchitecture(rawValue: s) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "unknown architecture \(s)"))
        }
        self = v
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(rawValue)
    }
}

public struct Protection: OptionSet, Sendable, Codable, Hashable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }
    public static let read = Protection(rawValue: 1)
    public static let write = Protection(rawValue: 2)
    public static let execute = Protection(rawValue: 4)

    public var description: String {
        (contains(.read) ? "r" : "-") + (contains(.write) ? "w" : "-") + (contains(.execute) ? "x" : "-")
    }
}

public struct Segment: Sendable, Codable, Hashable {
    public var name: String
    public var vmaddr: Address
    public var vmsize: UInt64
    public var fileOffset: UInt64
    public var fileSize: UInt64
    public var protection: Protection

    public var range: Range<Address> { vmaddr..<(vmaddr &+ vmsize) }
}

public struct Section: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable {
        case code, cstrings, data, zeroFill, symbolStubs, nonLazyPointers, lazyPointers
        case objcMethodNames, objcClassNames, objcClassList, objcSelRefs, objcClassRefs, objcCategoryList
        case cfStrings, utf16Strings, swiftMetadata, constData, other
    }
    public var segment: String
    public var name: String
    public var address: Address
    public var size: UInt64
    public var fileOffset: UInt64
    public var kind: Kind
    /// Mach-O: reserved1 (indirect symbol index) / reserved2 (stub size).
    public var reserved1: UInt32 = 0
    public var reserved2: UInt32 = 0

    public var range: Range<Address> { address..<(address &+ size) }
    public var fullName: String { segment.isEmpty ? name : "\(segment),\(name)" }
}

public struct ImageSymbol: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable { case function, data, unknown }
    public var name: String
    public var address: Address
    public var kind: Kind
    public var isExported: Bool
    public var size: UInt64?
}

/// An imported symbol and the place(s) in the image that refer to it.
public struct ImportRef: Sendable, Codable, Hashable {
    public enum Site: String, Sendable, Codable { case stub, pointer }
    public var name: String
    public var library: String?
    public var address: Address
    public var site: Site
}

/// A pointer slot rewritten by the dynamic loader.
public enum Fixup: Sendable, Hashable {
    case rebase(target: Address)
    case bind(importIndex: Int, addend: Int64)
}

public struct EntryPoint: Sendable, Codable, Hashable {
    public var name: String
    public var address: Address
}

/// Everything a loader extracts from a binary. Immutable and Sendable; bytes are read through
/// the shared `MappedFile`, never copied.
public final class LoadedImage: @unchecked Sendable {
    public let file: MappedFile
    public let format: BinaryFormat
    public let architecture: CPUArchitecture
    /// Byte offset of this image inside `file` (non-zero for fat/universal slices).
    public let sliceOffset: Int
    public let sliceSize: Int
    public let fileType: String
    /// Segments as the loader produced them (before any memory map edit).
    public let loaderSegments: [Segment]
    /// Sections as the loader produced them (before any memory map edit).
    public let loaderSections: [Section]
    /// Current segments: the loader's, or one per memory block once the map was edited
    /// (MemoryMap.swift). Unmapped loader segments (`__PAGEZERO`, empty) are kept.
    public var segments: [Segment] { layout.segments }
    /// Current sections (moved, clipped or synthesised with the memory map).
    public var sections: [Section] { layout.sections }
    public let symbols: [ImageSymbol]
    public let imports: [ImportRef]
    public let importNames: [String]
    public let libraries: [String]
    public let entryPoints: [EntryPoint]
    public let functionStarts: [Address]
    public let fixups: [Address: Fixup]
    public let uuid: String?
    public let platform: String?
    public let minOS: String?
    public let imageBase: Address
    /// The adjustment applied to linked addresses when mapping an ELF image.
    public let addressSlide: UInt64
    public let objc: ObjCMetadata
    /// Swift reflection metadata (`__swift5_*` sections), parsed lazily on first access.
    public var swift: SwiftMetadata { swiftBox.value(for: self) }
    let swiftBox = SwiftMetadataBox()
    /// Go runtime metadata (GoMetadata.swift), parsed on first use.
    let goBox = GoMetadataBox()
    /// Exception-handling tables (ExceptionTables.swift), parsed on first use.
    let exceptionBox = ExceptionTablesBox()
    /// .NET CLI metadata and managed index (CLIImage.swift), parsed on first use.
    let clrBox = CLIMetadataBox()
    /// SLEIGH language id + compiler spec chosen by the loader (e.g. the Windows cspec for PE);
    /// nil means `architecture.languageID`.
    public let languageOverride: String?
    /// The language id engines and the decompiler should use for this image.
    public var languageID: String { languageOverride ?? architecture.languageID }
    /// SLEIGH context register values per address range (32-bit ARM: `TMode` per function, from
    /// mapping symbols, Thumb-bit symbols and BLX targets). Empty for images decoded in one mode.
    public let processorContext: ProcessorContextMap
    /// ELF relocatable objects: the synthetic addresses the loader gave sections, undefined
    /// symbols (external area) and common symbols, used to relocate non-allocated sections.
    public let objectLayout: ELFObjectLayout?
    /// JVM / DEX classes and methods (ManagedImage.swift); nil for native images.
    public let managed: ManagedMetadata?

    init(file: MappedFile, format: BinaryFormat, architecture: CPUArchitecture, sliceOffset: Int, sliceSize: Int,
         fileType: String, segments: [Segment], sections: [Section], symbols: [ImageSymbol], imports: [ImportRef],
         importNames: [String], libraries: [String], entryPoints: [EntryPoint], functionStarts: [Address],
         fixups: [Address: Fixup], uuid: String?, platform: String?, minOS: String?, imageBase: Address,
         objc: ObjCMetadata, languageOverride: String? = nil, addressSlide: UInt64 = 0,
         contextRanges: [ContextRange] = [], objectLayout: ELFObjectLayout? = nil, managed: ManagedMetadata? = nil) {
        self.managed = managed
        self.languageOverride = languageOverride
        self.addressSlide = addressSlide
        let lang = languageOverride ?? architecture.languageID
        self.processorContext = ProcessorContextMap(contextRanges.isEmpty ? CPUArchitecture.defaultContext(forLanguage: lang) : contextRanges)
        self.objectLayout = objectLayout
        self.file = file
        self.format = format
        self.architecture = architecture
        self.sliceOffset = sliceOffset
        self.sliceSize = sliceSize
        self.fileType = fileType
        self.loaderSegments = segments.sorted { $0.vmaddr < $1.vmaddr }
        self.loaderSections = sections.sorted { $0.address < $1.address }
        self.symbols = symbols
        self.imports = imports
        self.importNames = importNames
        self.libraries = libraries
        self.entryPoints = entryPoints
        self.functionStarts = functionStarts
        self.fixups = fixups
        self.uuid = uuid
        self.platform = platform
        self.minOS = minOS
        self.imageBase = imageBase
        self.objc = objc
        memoryState.install(MemoryMapLayout.loader(self))
    }

    /// Memory map state: the current layout (swapped atomically on edits) and block backings.
    let memoryState = MemoryMapState()
    var layout: MemoryMapLayout { memoryState.current }
    /// Patch overlay (see `writeBytes`). Patched bytes live in the private file mapping.
    let patchOverlay = PatchOverlay()

    public var slice: UnsafeRawBufferPointer {
        UnsafeRawBufferPointer(rebasing: file.bytes[sliceOffset..<(sliceOffset + sliceSize)])
    }

    public func segment(containing addr: Address) -> Segment? { layout.mapped(containing: addr)?.segment }

    public func section(containing addr: Address) -> Section? {
        let sections = layout.sections
        var lo = 0, hi = sections.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if sections[mid].address &+ sections[mid].size <= addr { lo = mid + 1 } else { hi = mid }
        }
        guard lo < sections.count, sections[lo].range.contains(addr) else { return nil }
        return sections[lo]
    }

    public func isMapped(_ addr: Address) -> Bool { segment(containing: addr) != nil }
    public func isExecutable(_ addr: Address) -> Bool { segment(containing: addr)?.protection.contains(.execute) ?? false }

    /// File-backed bytes at a virtual address (nil if unmapped or zero-fill).
    public func bytes(at addr: Address, count: Int) -> UnsafeRawBufferPointer? {
        guard count >= 0, let m = layout.mapped(containing: addr), let data = m.data else { return nil }
        let delta = addr - m.segment.vmaddr
        guard delta + UInt64(count) <= m.dataSize else { return nil }
        return UnsafeRawBufferPointer(start: data + Int(delta), count: count)
    }

    /// Offset (relative to the slice) of `addr` in the loaded file; nil for unmapped,
    /// uninitialised or memory-map blocks backed by other bytes (added files, fills).
    public func fileOffset(of addr: Address) -> Int? {
        guard let m = layout.mapped(containing: addr), m.isImage else { return nil }
        let delta = addr - m.segment.vmaddr
        guard delta < m.dataSize else { return nil }
        return Int(m.segment.fileOffset + delta)
    }

    public func address(ofFileOffset off: Int) -> Address? {
        for m in layout.mapped where m.isImage {
            let seg = m.segment
            if UInt64(off) >= seg.fileOffset && UInt64(off) < seg.fileOffset + m.dataSize { return seg.vmaddr + UInt64(off) - seg.fileOffset }
        }
        return nil
    }

    public func readInteger<T: FixedWidthInteger>(_: T.Type, at addr: Address) -> T? {
        guard let b = bytes(at: addr, count: MemoryLayout<T>.size) else { return nil }
        return T(littleEndian: b.loadUnaligned(as: T.self))
    }

    /// Pointer value at `addr` after applying dynamic-loader fixups (chained or classic).
    public func pointer(at addr: Address) -> Address? {
        if let f = fixups[addr] {
            switch f {
            case .rebase(let t): return t
            case .bind: return nil
            }
        }
        if architecture.pointerSize == 4 { return readInteger(UInt32.self, at: addr).map { Address($0) } }
        // Strip arm64e PAC / high bits on raw pointers.
        return readInteger(UInt64.self, at: addr).map { $0 & 0x0000_7fff_ffff_ffff }
    }

    /// Import name bound at a pointer slot, if any.
    public func boundImport(at addr: Address) -> String? {
        if case .bind(let i, _)? = fixups[addr], i < importNames.count { return importNames[i] }
        return nil
    }

    public func cString(at addr: Address, limit: Int = 4096) -> String? {
        guard let m = layout.mapped(containing: addr) else { return nil }
        let delta = addr - m.segment.vmaddr
        guard delta < m.dataSize else { return nil }
        let n = Int(min(UInt64(limit), m.dataSize - delta))
        guard let b = bytes(at: addr, count: n) else { return nil }
        return ByteReader(b).cString(at: 0, limit: n)
    }

    /// Memory regions for the native engine (zero-copy pointers into the mapping).
    public var regions: [(vmaddr: Address, vmsize: UInt64, data: UnsafeRawPointer?, dataSize: UInt64, writable: Bool)] {
        layout.mapped.map { m in
            (m.segment.vmaddr, m.segment.vmsize, m.dataSize > 0 ? UnsafeRawPointer(m.data) : nil, m.dataSize,
             m.segment.protection.contains(.write) || m.isVolatile)
        }
    }

    public var codeSections: [Section] { sections.filter { $0.kind == .code || $0.kind == .symbolStubs } }
}

// MARK: - Processor context

/// A SLEIGH context variable value over `[start, end)`.
public struct ContextRange: Sendable, Hashable, Codable {
    public var name: String
    public var start: Address
    public var end: Address
    public var value: UInt32
    public init(name: String, start: Address, end: Address, value: UInt32) {
        self.name = name
        self.start = start
        self.end = end
        self.value = value
    }
}

/// Per-address context register values (thread-safe). Loaders seed it (ARM `TMode` from
/// mapping symbols and Thumb-bit symbols); analysis refines it (BLX targets). Engines apply the
/// ranges when they are created, so a change must be followed by resetting the engine pools.
public final class ProcessorContextMap: @unchecked Sendable {
    private let lock = NSLock()
    /// Disjoint ranges per variable, sorted by start.
    private var table: [String: [ContextRange]] = [:]
    /// Ranges set per memory block (MemoryMap.swift); they win over `table`.
    private var overrides: [ContextRange] = []
    private var gen = 0

    init(_ ranges: [ContextRange]) {
        for r in ranges where r.end > r.start { table[r.name, default: []].append(r) }
        for k in table.keys { table[k]!.sort { $0.start < $1.start } }
    }

    public var isEmpty: Bool { lock.lock(); defer { lock.unlock() }; return table.isEmpty && overrides.isEmpty }
    /// Bumped on every change.
    public var generation: Int { lock.lock(); defer { lock.unlock() }; return gen }

    /// All ranges, sorted by variable name and start.
    public var ranges: [ContextRange] {
        lock.lock(); defer { lock.unlock() }
        return table.keys.sorted().flatMap { table[$0]! } + overrides
    }

    /// Per-block context values (memory map). Applied after the analysis ranges, so they win.
    public var blockOverrides: [ContextRange] { lock.lock(); defer { lock.unlock() }; return overrides }

    /// Replace the per-block context values. Returns whether anything changed.
    @discardableResult
    public func setBlockOverrides(_ ranges: [ContextRange]) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let list = ranges.filter { $0.end > $0.start }
        guard list != overrides else { return false }
        overrides = list
        gen += 1
        return true
    }

    public func value(_ name: String, at addr: Address) -> UInt32? {
        lock.lock(); defer { lock.unlock() }
        if let o = overrides.last(where: { $0.name == name && $0.start <= addr && addr < $0.end }) { return o.value }
        guard let list = table[name], let i = Self.index(list, containing: addr) else { return nil }
        return list[i].value
    }

    private static func index(_ list: [ContextRange], containing addr: Address) -> Int? {
        var lo = 0, hi = list.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if list[mid].end <= addr { lo = mid + 1 } else { hi = mid }
        }
        return lo < list.count && list[lo].start <= addr ? lo : nil
    }

    /// Sets `name = value` from `start` to the end of the range that contains it (a function
    /// entry reached through a mode-switching branch keeps the mode up to the next known
    /// boundary). Addresses outside every range are left alone. Returns whether anything changed.
    @discardableResult
    public func set(_ name: String, _ value: UInt32, from start: Address) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard var list = table[name], let i = Self.index(list, containing: start), list[i].value != value else { return false }
        let r = list[i]
        var replacement: [ContextRange] = []
        if r.start < start { replacement.append(ContextRange(name: name, start: r.start, end: start, value: r.value)) }
        replacement.append(ContextRange(name: name, start: start, end: r.end, value: value))
        list.replaceSubrange(i...i, with: replacement)
        table[name] = list
        gen += 1
        return true
    }
}

// MARK: - Patch overlay

/// One contiguous run of patched bytes, with the bytes the file originally held there.
public struct BytePatch: Sendable, Codable, Hashable {
    public var address: Address
    public var original: [UInt8]
    public var patched: [UInt8]
    public init(address: Address, original: [UInt8], patched: [UInt8]) {
        self.address = address
        self.original = original
        self.patched = patched
    }
    public var count: Int { patched.count }
    public var range: Range<Address> { address..<(address &+ UInt64(patched.count)) }
}

/// Per-image patch state: original bytes of every byte that currently differs from the file.
/// Patched bytes are written into the image's private (copy-on-write) file mapping, so every
/// existing reader (`bytes(at:)`, `pointer(at:)`, `regions` handed to the native engines) sees
/// them with no copies. The file on disk is never modified.
final class PatchOverlay: @unchecked Sendable {
    let lock = NSLock()
    var originals: [Address: UInt8] = [:]
    var generation = 0
}

extension LoadedImage {
    /// Write `bytes` at `addr` (must be file-backed bytes of one segment). Returns the bytes that
    /// were there before. Originals are remembered, so `revertPatches`/`originalBytes` work and
    /// writing the original bytes back removes the patch.
    @discardableResult
    public func writeBytes(_ newBytes: [UInt8], at addr: Address) throws(SeeError) -> [UInt8] {
        guard !newBytes.isEmpty else { return [] }
        guard let m = layout.mapped(containing: addr), let base = m.data else { throw .invalidArgument(field: "address", message: "\(addr.hex) is not mapped") }
        let seg = m.segment
        let delta = addr - seg.vmaddr
        guard delta + UInt64(newBytes.count) <= m.dataSize else {
            throw .invalidArgument(field: "address", message: "\(addr.hex)+\(newBytes.count) is outside the initialised bytes of \(seg.name) (zero-fill memory cannot be patched)")
        }
        let overlay = patchOverlay
        overlay.lock.lock(); defer { overlay.lock.unlock() }
        let dst = UnsafeMutableRawPointer(mutating: base + Int(delta)).assumingMemoryBound(to: UInt8.self)
        var protected: (UnsafeMutableRawPointer, Int)?
        if m.isImage {
            // The file's hash (project key, corpus identity) stays that of the unpatched bytes.
            file.freezeSHA256()
            // Bytes of the loaded file live in its private read-only mapping.
            let off = sliceOffset + Int(seg.fileOffset + delta)
            guard off >= 0, off + newBytes.count <= file.size else { throw .invalidArgument(field: "address", message: "\(addr.hex) maps outside the file") }
            let page = Int(getpagesize())
            let mutableBase = UnsafeMutableRawPointer(mutating: file.base)
            let pageStart = off & ~(page - 1)
            let pageEnd = (off + newBytes.count + page - 1) & ~(page - 1)
            guard mprotect(mutableBase + pageStart, pageEnd - pageStart, PROT_READ | PROT_WRITE) == 0 else {
                throw .io("cannot make the private mapping writable at \(addr.hex): \(String(cString: strerror(errno)))")
            }
            protected = (mutableBase + pageStart, pageEnd - pageStart)
        }
        defer { if let (p, n) = protected { mprotect(p, n, PROT_READ) } }
        var previous = [UInt8](repeating: 0, count: newBytes.count)
        for i in 0..<newBytes.count {
            let a = addr + UInt64(i)
            let old = dst[i]
            previous[i] = old
            if overlay.originals[a] == nil { overlay.originals[a] = old }
            dst[i] = newBytes[i]
        }
        // A run of touched bytes stays one patch (even where a new byte happens to equal the
        // original); the run is dropped once all of its bytes are back to the originals.
        var lo = addr, hi = addr + UInt64(newBytes.count)
        while lo > seg.vmaddr, overlay.originals[lo - 1] != nil { lo -= 1 }
        while overlay.originals[hi] != nil { hi += 1 }
        if let cur = bytes(at: lo, count: Int(hi - lo)),
           (0..<Int(hi - lo)).allSatisfy({ overlay.originals[lo + UInt64($0)] == cur[$0] }) {
            for a in lo..<hi { overlay.originals.removeValue(forKey: a) }
        }
        overlay.generation += 1
        return previous
    }

    /// Bytes as the file holds them (patches undone), or nil when not file-backed.
    public func originalBytes(at addr: Address, count: Int) -> [UInt8]? {
        guard let cur = bytes(at: addr, count: count) else { return nil }
        let overlay = patchOverlay
        overlay.lock.lock(); defer { overlay.lock.unlock() }
        return (0..<count).map { overlay.originals[addr + UInt64($0)] ?? cur[$0] }
    }

    /// Current patches: contiguous runs of written bytes (with their originals), in address order.
    public var patches: [BytePatch] {
        let overlay = patchOverlay
        overlay.lock.lock()
        let originals = overlay.originals
        overlay.lock.unlock()
        var out: [BytePatch] = []
        for a in originals.keys.sorted() {
            guard let cur = bytes(at: a, count: 1)?.first, let o = originals[a] else { continue }
            if var last = out.last, last.address + UInt64(last.count) == a {
                last.original.append(o)
                last.patched.append(cur)
                out[out.count - 1] = last
            } else {
                out.append(BytePatch(address: a, original: [o], patched: [cur]))
            }
        }
        return out
    }

    public var isPatched: Bool {
        let overlay = patchOverlay
        overlay.lock.lock(); defer { overlay.lock.unlock() }
        return !overlay.originals.isEmpty
    }

    /// Bumped on every write; lets observers (persistence, caches) detect patch changes cheaply.
    public var patchGeneration: Int {
        let overlay = patchOverlay
        overlay.lock.lock(); defer { overlay.lock.unlock() }
        return overlay.generation
    }

    /// Absolute offset of `addr` inside the backing file (slice offset included).
    public func absoluteFileOffset(of addr: Address) -> Int? { fileOffset(of: addr).map { sliceOffset + $0 } }
}
