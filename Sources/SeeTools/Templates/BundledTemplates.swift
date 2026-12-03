public import Foundation

/// A template: name, source, and where it is meant to run.
public struct BinaryTemplateInfo: Sendable, Hashable, Identifiable {
    public enum Scope: String, Sendable, Hashable, Codable {
        /// Raw file bytes from offset 0 (PNG, ZIP).
        case file
        /// Mapped memory from an address (headers, structures in a segment).
        case memory
    }
    public var id: String { name }
    public var name: String
    public var title: String
    public var scope: Scope
    public var source: String
    /// File extensions or magic the template recognises (for "Auto").
    public var magic: [UInt8]
    /// Directory of the template file (relative `#include` paths resolve here).
    public var directory: URL? = nil

    public init(name: String, title: String, scope: Scope, source: String, magic: [UInt8] = []) {
        self.name = name
        self.title = title
        self.scope = scope
        self.source = source
        self.magic = magic
    }
}

/// Templates shipped with See, plus user templates (`*.bt` in the templates directory).
public enum BundledTemplates {
    /// `~/Library/Application Support/See/Templates` (user `.bt` files; listed after the bundled ones).
    public static var userDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("See/Templates", isDirectory: true)
    }

    /// Bundled and user templates; a user template with a bundled name replaces it.
    public static func all(includeUser: Bool = true) -> [BinaryTemplateInfo] {
        var list = bundled
        guard includeUser, let files = try? FileManager.default.contentsOfDirectory(at: userDirectory, includingPropertiesForKeys: nil) else { return list }
        for f in files.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) where f.pathExtension.lowercased() == "bt" {
            guard let src = try? String(contentsOf: f, encoding: .utf8) else { continue }
            let name = f.deletingPathExtension().lastPathComponent
            let scope: BinaryTemplateInfo.Scope = src.contains("@scope memory") ? .memory : .file
            let info = BinaryTemplateInfo(name: name, title: name, scope: scope, source: src)
            if let i = list.firstIndex(where: { $0.name == name }) { list[i] = info } else { list.append(info) }
        }
        return list
    }

    public static func named(_ name: String) -> BinaryTemplateInfo? {
        all().first { $0.name.caseInsensitiveCompare(name) == .orderedSame }
    }

    /// The bundled template whose magic matches the first bytes.
    public static func detect(_ head: [UInt8]) -> BinaryTemplateInfo? {
        bundled.first { !$0.magic.isEmpty && head.starts(with: $0.magic) }
    }

    public static let bundled: [BinaryTemplateInfo] = [
        BinaryTemplateInfo(name: "png", title: "PNG image", scope: .file, source: png, magic: [0x89, 0x50, 0x4E, 0x47]),
        BinaryTemplateInfo(name: "zip", title: "ZIP archive", scope: .file, source: zip, magic: [0x50, 0x4B, 0x03, 0x04]),
        BinaryTemplateInfo(name: "macho-header", title: "Mach-O header", scope: .memory, source: machO, magic: [0xCF, 0xFA, 0xED, 0xFE]),
        BinaryTemplateInfo(name: "elf-header", title: "ELF header", scope: .memory, source: elf, magic: [0x7F, 0x45, 0x4C, 0x46]),
    ]

    static let png = #"""
    // PNG image: signature, then chunks until IEND.
    BigEndian();

    typedef struct {
        uchar  high_bit <format=hex>;
        char   name[3];
        char   crlf[2];
        char   dos_eof;
        char   lf;
    } PNG_SIGNATURE;

    typedef struct {
        uint   width;
        uint   height;
        uchar  bit_depth;
        uchar  color_type <comment="0 gray, 2 RGB, 3 palette, 4 gray+alpha, 6 RGBA">;
        uchar  compression;
        uchar  filter;
        uchar  interlace;
    } PNG_IHDR;

    typedef struct {
        uint   length;
        char   type[4];
        if (type == "IHDR" && length == 13)
            PNG_IHDR ihdr;
        else if (type == "tEXt") {
            char keyword[];
            if (length > sizeof(keyword))
                char text[length - sizeof(keyword)];
        } else if (type == "pHYs" && length == 9) {
            uint  pixels_per_unit_x;
            uint  pixels_per_unit_y;
            uchar unit;
        } else if (length > 0)
            uchar data[length];
        uint   crc <format=hex>;
    } PNG_CHUNK;

    PNG_SIGNATURE signature;
    if (signature.high_bit != 0x89 || signature.name != "PNG")
        Warning("not a PNG signature");
    while (!FEof()) {
        PNG_CHUNK chunk;
        if (chunk.type == "IEND") break;
    }
    """#

    static let zip = #"""
    // ZIP archive: local file headers, central directory and end record, in file order.
    LittleEndian();

    typedef struct {
        uint   signature <format=hex>;
        ushort version_needed;
        ushort flags <format=hex>;
        ushort compression <comment="0 stored, 8 deflate">;
        ushort mod_time;
        ushort mod_date;
        uint   crc32 <format=hex>;
        uint   compressed_size;
        uint   uncompressed_size;
        ushort name_length;
        ushort extra_length;
        if (name_length > 0) char name[name_length];
        if (extra_length > 0) uchar extra[extra_length];
        if ((flags & 8) == 0 && compressed_size > 0) uchar data[compressed_size];
    } ZIP_LOCAL_FILE;

    typedef struct {
        uint   signature <format=hex>;
        ushort version_made_by;
        ushort version_needed;
        ushort flags <format=hex>;
        ushort compression;
        ushort mod_time;
        ushort mod_date;
        uint   crc32 <format=hex>;
        uint   compressed_size;
        uint   uncompressed_size;
        ushort name_length;
        ushort extra_length;
        ushort comment_length;
        ushort disk_start;
        ushort internal_attributes;
        uint   external_attributes <format=hex>;
        uint   local_header_offset <format=hex>;
        if (name_length > 0) char name[name_length];
        if (extra_length > 0) uchar extra[extra_length];
        if (comment_length > 0) char comment[comment_length];
    } ZIP_CENTRAL_ENTRY;

    typedef struct {
        uint   signature <format=hex>;
        ushort disk;
        ushort central_disk;
        ushort entries_on_disk;
        ushort entries;
        uint   central_size;
        uint   central_offset <format=hex>;
        ushort comment_length;
        if (comment_length > 0) char comment[comment_length];
    } ZIP_END;

    local uint tag;
    while (FTell() + 4 <= FileSize()) {
        tag = ReadUInt(FTell());
        if (tag == 0x04034b50) ZIP_LOCAL_FILE file;
        else if (tag == 0x02014b50) ZIP_CENTRAL_ENTRY central;
        else if (tag == 0x06054b50) { ZIP_END end; break; }
        else if (tag == 0x08074b50) { uint descriptor[4]; }
        else { Warning("unknown record 0x%08X at 0x%X", tag, FTell()); break; }
    }
    """#

    static let machO = #"""
    // @scope memory
    // Mach-O header and load commands (run at the image base / start of __TEXT).
    LittleEndian();

    enum <uint> CPU_TYPE { CPU_X86 = 7, CPU_X86_64 = 0x01000007, CPU_ARM = 12, CPU_ARM64 = 0x0100000C, CPU_ARM64_32 = 0x0200000C, CPU_PPC = 18 };
    enum <uint> FILE_TYPE { MH_OBJECT = 1, MH_EXECUTE, MH_FVMLIB, MH_CORE, MH_PRELOAD, MH_DYLIB, MH_DYLINKER, MH_BUNDLE,
                            MH_DYLIB_STUB, MH_DSYM, MH_KEXT_BUNDLE, MH_FILESET };
    enum <uint> LC {
        LC_SEGMENT = 0x1, LC_SYMTAB = 0x2, LC_THREAD = 0x4, LC_UNIXTHREAD = 0x5, LC_DYSYMTAB = 0xB,
        LC_LOAD_DYLIB = 0xC, LC_ID_DYLIB = 0xD, LC_LOAD_DYLINKER = 0xE, LC_ID_DYLINKER = 0xF,
        LC_SEGMENT_64 = 0x19, LC_UUID = 0x1B, LC_CODE_SIGNATURE = 0x1D, LC_SEGMENT_SPLIT_INFO = 0x1E,
        LC_ENCRYPTION_INFO = 0x21, LC_DYLD_INFO = 0x22, LC_VERSION_MIN_MACOSX = 0x24, LC_VERSION_MIN_IPHONEOS = 0x25,
        LC_FUNCTION_STARTS = 0x26, LC_DATA_IN_CODE = 0x29, LC_SOURCE_VERSION = 0x2A, LC_ENCRYPTION_INFO_64 = 0x2C,
        LC_BUILD_VERSION = 0x32, LC_LOAD_WEAK_DYLIB = 0x80000018, LC_RPATH = 0x8000001C, LC_REEXPORT_DYLIB = 0x8000001F,
        LC_DYLD_INFO_ONLY = 0x80000022, LC_MAIN = 0x80000028, LC_DYLD_EXPORTS_TRIE = 0x80000033, LC_DYLD_CHAINED_FIXUPS = 0x80000034
    };

    typedef struct {
        char   sectname[16];
        char   segname[16];
        if (is64) { uint64 addr <format=hex>; uint64 size <format=hex>; }
        else      { uint addr <format=hex>; uint size <format=hex>; }
        uint   offset <format=hex>;
        uint   align;
        uint   reloff;
        uint   nreloc;
        uint   flags <format=hex>;
        uint   reserved1;
        uint   reserved2;
        if (is64) uint reserved3;
    } SECTION;

    typedef struct {
        local int start = FTell();
        LC     cmd;
        uint   cmdsize;
        if (cmd == LC_SEGMENT_64 || cmd == LC_SEGMENT) {
            char   segname[16];
            if (cmd == LC_SEGMENT_64) {
                uint64 vmaddr <format=hex>; uint64 vmsize <format=hex>; uint64 fileoff <format=hex>; uint64 filesize <format=hex>;
            } else {
                uint vmaddr <format=hex>; uint vmsize <format=hex>; uint fileoff <format=hex>; uint filesize <format=hex>;
            }
            uint   maxprot <format=hex>;
            uint   initprot <format=hex>;
            uint   nsects;
            uint   flags <format=hex>;
            if (nsects > 0) SECTION sections[nsects];
        } else if (cmd == LC_UUID) {
            uchar  uuid[16];
        } else if (cmd == LC_LOAD_DYLIB || cmd == LC_ID_DYLIB || cmd == LC_LOAD_WEAK_DYLIB || cmd == LC_REEXPORT_DYLIB) {
            uint   name_offset;
            uint   timestamp;
            uint   current_version <format=hex>;
            uint   compatibility_version <format=hex>;
            FSeek(start + name_offset);
            char   name[];
        } else if (cmd == LC_MAIN) {
            uint64 entryoff <format=hex>;
            uint64 stacksize;
        } else if (cmd == LC_BUILD_VERSION) {
            uint   platform;
            uint   minos <format=hex>;
            uint   sdk <format=hex>;
            uint   ntools;
        }
        FSeek(start + cmdsize);
    } LOAD_COMMAND;

    typedef struct {
        uint      magic <format=hex>;
        CPU_TYPE  cputype;
        uint      cpusubtype <format=hex>;
        FILE_TYPE filetype;
        uint      ncmds;
        uint      sizeofcmds;
        uint      flags <format=hex>;
        if (magic == 0xFEEDFACF) uint reserved;
    } MACH_HEADER;

    local int is64 = ReadUInt(0) == 0xFEEDFACF;
    if (ReadUInt(0) != 0xFEEDFACF && ReadUInt(0) != 0xFEEDFACE)
        Warning("no Mach-O magic here: run this template at the image base");
    MACH_HEADER header;
    if (header.ncmds > 0) LOAD_COMMAND commands[header.ncmds];
    """#

    static let elf = #"""
    // @scope memory
    // ELF file header and program headers (run at the start of the file / first PT_LOAD).
    enum <uchar> EI_CLASS { ELFCLASSNONE, ELFCLASS32, ELFCLASS64 };
    enum <uchar> EI_DATA  { ELFDATANONE, ELFDATA2LSB, ELFDATA2MSB };
    enum <ushort> E_TYPE  { ET_NONE, ET_REL, ET_EXEC, ET_DYN, ET_CORE };
    enum <ushort> E_MACHINE { EM_386 = 3, EM_MIPS = 8, EM_PPC = 20, EM_PPC64 = 21, EM_ARM = 40, EM_X86_64 = 62,
                              EM_AARCH64 = 183, EM_RISCV = 243 };
    enum <uint> P_TYPE { PT_NULL, PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE, PT_SHLIB, PT_PHDR, PT_TLS,
                         PT_GNU_EH_FRAME = 0x6474E550, PT_GNU_STACK = 0x6474E551, PT_GNU_RELRO = 0x6474E552 };

    typedef struct {
        char      magic[4];
        EI_CLASS  file_class;
        EI_DATA   data;
        uchar     version;
        uchar     os_abi;
        uchar     abi_version;
        uchar     pad[7];
    } E_IDENT;

    typedef struct {
        P_TYPE p_type;
        if (is64) {
            uint   p_flags <format=hex>;
            uint64 p_offset <format=hex>;
            uint64 p_vaddr <format=hex>;
            uint64 p_paddr <format=hex>;
            uint64 p_filesz <format=hex>;
            uint64 p_memsz <format=hex>;
            uint64 p_align <format=hex>;
        } else {
            uint p_offset <format=hex>;
            uint p_vaddr <format=hex>;
            uint p_paddr <format=hex>;
            uint p_filesz <format=hex>;
            uint p_memsz <format=hex>;
            uint p_flags <format=hex>;
            uint p_align <format=hex>;
        }
    } PROGRAM_HEADER;

    E_IDENT ident;
    if (ident.magic != "\x7FELF") Warning("no ELF magic here");
    local int is64 = ident.file_class == ELFCLASS64;
    if (ident.data == ELFDATA2MSB) BigEndian(); else LittleEndian();

    struct {
        E_TYPE    e_type;
        E_MACHINE e_machine;
        uint      e_version;
        if (is64) { uint64 e_entry <format=hex>; uint64 e_phoff <format=hex>; uint64 e_shoff <format=hex>; }
        else      { uint e_entry <format=hex>; uint e_phoff <format=hex>; uint e_shoff <format=hex>; }
        uint      e_flags <format=hex>;
        ushort    e_ehsize;
        ushort    e_phentsize;
        ushort    e_phnum;
        ushort    e_shentsize;
        ushort    e_shnum;
        ushort    e_shstrndx;
    } header;

    if (header.e_phnum > 0 && header.e_phoff + header.e_phnum * header.e_phentsize <= FileSize()) {
        FSeek(header.e_phoff);
        PROGRAM_HEADER program_headers[header.e_phnum];
    }
    """#
}
