public import SeeCore
public import Foundation

// `ar` archives: Unix static libraries (`.a`, BSD and GNU/System V name tables) and Windows
// libraries (`.lib`), including MSVC import libraries whose members are short import objects.
// Universal (fat) static libraries hold one archive per architecture.

/// One loadable thing inside a container file: an archive member, a fileset entry (kext), …
public struct ContainerMember: Sendable, Hashable, Codable {
    /// Name used to select it (`member` argument). Unique within the container.
    public var name: String
    /// "object" (Mach-O/ELF/COFF object), "import" (MSVC short import), "kext", "kernel", "data", …
    public var kind: String
    /// Detected format of the member's bytes ("mach-o", "elf", "coff", …) when known.
    public var format: String?
    public var size: Int
    /// Byte offset of the member in the (slice of the) container file.
    public var offset: Int
    /// Virtual address (fileset entries).
    public var address: Address?
    /// Free-form detail, e.g. "_CreateFileW from KERNEL32.dll" for an import member.
    public var detail: String?
    /// Whether `Loader` can open it as an image.
    public var loadable: Bool

    public init(name: String, kind: String, format: String? = nil, size: Int, offset: Int, address: Address? = nil,
                detail: String? = nil, loadable: Bool) {
        self.name = name
        self.kind = kind
        self.format = format
        self.size = size
        self.offset = offset
        self.address = address
        self.detail = detail
        self.loadable = loadable
    }
}

/// A parsed `ar` archive (the file's bytes are not copied).
public struct ArArchive {
    public struct Entry {
        public var rawName: String
        public var name: String
        public var offset: Int
        public var size: Int
    }

    public static let magic: [UInt8] = Array("!<arch>\n".utf8)
    public static let thinMagic: [UInt8] = Array("!<thin>\n".utf8)

    public let entries: [Entry]
    let buf: UnsafeRawBufferPointer

    public static func isArchive(_ buf: UnsafeRawBufferPointer) -> Bool {
        buf.count >= 8 && Array(buf[0..<8]) == magic
    }

    public init(_ buf: UnsafeRawBufferPointer) throws(SeeError) {
        self.buf = buf
        guard buf.count >= 8 else { throw .malformed("archive is truncated") }
        if Array(buf[0..<8]) == Self.thinMagic {
            throw .unsupported("thin archive: its members live in separate files next to it; open those object files directly")
        }
        guard Array(buf[0..<8]) == Self.magic else { throw .malformed("missing !<arch> signature") }
        var off = 8
        var longNames: UnsafeRawBufferPointer?
        var out: [Entry] = []
        func field(_ o: Int, _ n: Int) -> String {
            String(decoding: buf[o..<(o + n)], as: UTF8.self).trimmingCharacters(in: .whitespaces)
        }
        while off + 60 <= buf.count {
            let rawName = field(off, 16)
            guard let size = Int(field(off + 48, 10)), size >= 0 else {
                throw .malformed(String(format: "bad archive member size at offset 0x%x", off))
            }
            guard buf[off + 58] == 0x60, buf[off + 59] == 0x0a else {
                throw .malformed(String(format: "bad archive member header terminator at offset 0x%x", off))
            }
            var dataOff = off + 60
            var dataSize = size
            guard dataOff + size <= buf.count else { throw .malformed("archive member \(rawName) runs past the end of the file") }
            var name = rawName
            if rawName.hasPrefix("#1/"), let n = Int(rawName.dropFirst(3)), n <= size {
                // BSD: the name follows the header and counts towards the size.
                let raw = buf[dataOff..<(dataOff + n)]
                name = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                dataOff += n
                dataSize -= n
            } else if rawName == "//" {
                longNames = UnsafeRawBufferPointer(rebasing: buf[dataOff..<(dataOff + size)])
            } else if rawName.hasPrefix("/"), rawName.count > 1, let idx = Int(rawName.dropFirst()), let table = longNames, idx < table.count {
                // GNU/COFF long name: offset into the `//` member, terminated by "/\n" or NUL.
                var end = idx
                while end < table.count, table[end] != 0x0a, table[end] != 0 { end += 1 }
                name = String(decoding: table[idx..<end], as: UTF8.self)
                if name.hasSuffix("/") { name.removeLast() }
            } else if rawName.hasSuffix("/"), rawName != "/" {
                name.removeLast()
            }
            out.append(Entry(rawName: rawName, name: name, offset: dataOff, size: dataSize))
            off = off + 60 + size
            if off & 1 != 0 { off += 1 }
        }
        entries = out
    }

    /// Symbol tables and name tables, not real members.
    static func isSpecial(_ e: Entry) -> Bool {
        e.rawName == "/" || e.rawName == "//" || e.rawName.hasPrefix("/<") || e.rawName == "/SYM64/"
            || e.name.hasPrefix("__.SYMDEF") || e.name == "/<ECSYMBOLS>/"
    }

    public func bytes(of e: Entry) -> UnsafeRawBufferPointer {
        UnsafeRawBufferPointer(rebasing: buf[e.offset..<(e.offset + e.size)])
    }

    /// Members with names made unique (`name`, then `name#2`, …), symbol tables left out.
    public func members() -> [(entry: Entry, member: ContainerMember)] {
        var seen: [String: Int] = [:]
        var out: [(Entry, ContainerMember)] = []
        for e in entries where !Self.isSpecial(e) {
            let base = e.name.isEmpty ? "member" : e.name
            let n = (seen[base] ?? 0) + 1
            seen[base] = n
            let unique = n == 1 ? base : "\(base)#\(n)"
            let b = bytes(of: e)
            var m = ContainerMember(name: unique, kind: "data", size: e.size, offset: e.offset, loadable: false)
            if let imp = COFFImportObject(b) {
                m.kind = "import"
                m.format = "coff-import"
                m.detail = "\(imp.symbol) from \(imp.dll) (\(imp.typeName))"
            } else if let f = Loader.detectFormat(b) {
                m.kind = "object"
                m.format = f
                m.loadable = true
            }
            out.append((e, m))
        }
        return out
    }
}

/// An MSVC short import object (an import library member): the symbol, its DLL and how it is
/// imported. It describes a linker input and holds no code.
public struct COFFImportObject: Sendable, Hashable {
    public var machine: UInt16
    public var symbol: String
    public var dll: String
    public var type: Int
    public var nameType: Int
    public var ordinalOrHint: UInt16

    public var typeName: String { ["code", "data", "const"][min(type, 2)] }

    public init?(_ b: UnsafeRawBufferPointer) {
        guard b.count >= 20 else { return nil }
        let r = ByteReader(b)
        guard (try? r.peek(UInt16.self, at: 0)) == 0, (try? r.peek(UInt16.self, at: 2)) == 0xffff,
              (try? r.peek(UInt16.self, at: 4)) == 0 else { return nil }
        machine = (try? r.peek(UInt16.self, at: 6)) ?? 0
        let size = Int((try? r.peek(UInt32.self, at: 12)) ?? 0)
        ordinalOrHint = (try? r.peek(UInt16.self, at: 16)) ?? 0
        let flags = (try? r.peek(UInt16.self, at: 18)) ?? 0
        type = Int(flags & 3)
        nameType = Int((flags >> 2) & 7)
        guard 20 + size <= b.count else { return nil }
        symbol = r.cString(at: 20, limit: size) ?? ""
        dll = r.cString(at: 20 + symbol.utf8.count + 1, limit: max(0, size - symbol.utf8.count - 1)) ?? ""
    }
}
