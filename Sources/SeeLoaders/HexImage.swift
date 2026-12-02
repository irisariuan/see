public import SeeCore
public import Foundation

/// Firmware text formats: Intel HEX and Motorola S-record. Records are decoded into contiguous
/// runs; each run becomes one segment at its own address, so gaps stay unmapped. The decoded
/// bytes live in an anonymous mapping. These formats carry no processor information, so the
/// caller must pass an architecture (`LoadOptions.architecture`).
public enum HexImage {
    public enum Kind: String, Sendable { case intelHex = "Intel HEX", srec = "Motorola S-record" }

    public struct Decoded: Sendable {
        public var kind: Kind
        /// (address, bytes) runs in address order, adjacent data merged.
        public var runs: [(address: UInt64, bytes: [UInt8])]
        public var entry: UInt64?
        public var header: String?
    }

    public static func detect(_ buf: UnsafeRawBufferPointer) -> Kind? {
        var i = 0
        if buf.count >= 3, buf[0] == 0xef, buf[1] == 0xbb, buf[2] == 0xbf { i = 3 }
        while i < buf.count, buf[i] == 0x20 || buf[i] == 0x0d || buf[i] == 0x0a || buf[i] == 0x09 { i += 1 }
        let head = Array(buf[i..<min(buf.count, i + 64)])
        guard head.count >= 11 else { return nil }
        func isHex(_ b: UInt8) -> Bool { (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66) }
        let line = head.prefix { $0 != 0x0d && $0 != 0x0a }
        if line.first == UInt8(ascii: ":"), line.count >= 11, line.dropFirst().allSatisfy(isHex) { return .intelHex }
        if line.first == UInt8(ascii: "S"), line.count >= 10, line.count > 1, (0x30...0x39).contains(line[line.startIndex + 1]),
           line.dropFirst(2).allSatisfy(isHex) { return .srec }
        return nil
    }

    public static func decode(_ buf: UnsafeRawBufferPointer) throws(SeeError) -> Decoded {
        guard let kind = detect(buf) else { throw .malformed("not an Intel HEX or S-record file") }
        let text = String(decoding: buf, as: UTF8.self)
        var chunks: [(UInt64, [UInt8])] = []
        var entry: UInt64?
        var header: String?
        var lineNo = 0
        var upper: UInt64 = 0  // Intel: extended linear (<<16) or segment (<<4) base
        func bytes(_ s: Substring) -> [UInt8]? {
            var out: [UInt8] = []
            out.reserveCapacity(s.utf8.count / 2)
            var it = s.utf8.makeIterator()
            func nib(_ c: UInt8) -> UInt8? {
                switch c {
                case 0x30...0x39: c - 0x30
                case 0x41...0x46: c - 0x37
                case 0x61...0x66: c - 0x57
                default: nil
                }
            }
            while let hi = it.next() {
                guard let lo = it.next(), let h = nib(hi), let l = nib(lo) else { return nil }
                out.append(h << 4 | l)
            }
            return out
        }
        for raw in text.split(omittingEmptySubsequences: true, whereSeparator: { $0.isNewline }) {
            lineNo += 1
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            switch kind {
            case .intelHex:
                guard line.hasPrefix(":"), let b = bytes(line.dropFirst()), b.count >= 5 else {
                    throw .malformed("Intel HEX line \(lineNo) is not a record")
                }
                let count = Int(b[0])
                guard b.count == count + 5 else { throw .malformed("Intel HEX line \(lineNo): length byte says \(count), record holds \(b.count - 5)") }
                guard b.reduce(0, { $0 &+ $1 }) == 0 else { throw .malformed("Intel HEX line \(lineNo): bad checksum") }
                let addr = UInt64(b[1]) << 8 | UInt64(b[2])
                let data = Array(b[4..<(4 + count)])
                switch b[3] {
                case 0: chunks.append((upper + addr, data))
                case 1: break
                case 2: upper = UInt64(data.count >= 2 ? (UInt64(data[0]) << 8 | UInt64(data[1])) : 0) << 4
                case 3: if data.count == 4 { entry = (UInt64(data[0]) << 8 | UInt64(data[1])) << 4 + (UInt64(data[2]) << 8 | UInt64(data[3])) }
                case 4: upper = UInt64(data.count >= 2 ? (UInt64(data[0]) << 8 | UInt64(data[1])) : 0) << 16
                case 5: if data.count == 4 { entry = data.reduce(0) { $0 << 8 | UInt64($1) } }
                default: throw .malformed("Intel HEX line \(lineNo): unknown record type \(b[3])")
                }
            case .srec:
                guard line.hasPrefix("S"), line.count >= 4, let t = line.dropFirst().first?.wholeNumberValue,
                      let b = bytes(line.dropFirst(2)), b.count >= 3 else {
                    throw .malformed("S-record line \(lineNo) is not a record")
                }
                let count = Int(b[0])
                guard b.count == count + 1 else { throw .malformed("S-record line \(lineNo): length byte says \(count), record holds \(b.count - 1)") }
                guard b.reduce(0, { $0 &+ $1 }) == 0xff else { throw .malformed("S-record line \(lineNo): bad checksum") }
                let addrLen: Int = switch t { case 0, 1, 5, 9: 2; case 2, 6, 8: 3; case 3, 7: 4; default: 0 }
                guard addrLen > 0, count >= addrLen + 1 else { throw .malformed("S-record line \(lineNo): unknown record type S\(t)") }
                let addr = b[1...addrLen].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
                let data = Array(b[(1 + addrLen)..<b.count - 1])
                switch t {
                case 0: header = String(decoding: data.prefix { $0 != 0 }, as: UTF8.self)
                case 1, 2, 3: chunks.append((addr, data))
                case 7, 8, 9: entry = addr
                default: break // S5/S6: record counts
                }
            }
        }
        guard !chunks.isEmpty else { throw .malformed("\(kind.rawValue) file has no data records") }
        // Merge into runs; later records win where they overlap.
        chunks.sort { $0.0 < $1.0 }
        var runs: [(address: UInt64, bytes: [UInt8])] = []
        for (a, d) in chunks where !d.isEmpty {
            if var last = runs.last, a <= last.address + UInt64(last.bytes.count) {
                let start = Int(a - last.address)
                let end = start + d.count
                if end > last.bytes.count { last.bytes.append(contentsOf: [UInt8](repeating: 0, count: end - last.bytes.count)) }
                last.bytes.replaceSubrange(start..<end, with: d)
                runs[runs.count - 1] = last
            } else {
                runs.append((a, d))
            }
        }
        return Decoded(kind: kind, runs: runs, entry: entry, header: header)
    }

    static func load(file: MappedFile, options: LoadOptions) throws(SeeError) -> LoadedImage {
        let d = try decode(file.bytes)
        guard let arch = options.architecture else {
            throw .invalidArgument(field: "arch", message: "\(file.url.lastPathComponent) is \(d.kind.rawValue) firmware (\(d.runs.count) region\(d.runs.count == 1 ? "" : "s") from \(d.runs[0].address.hex)); it names no processor, so pass arch (\(CPUArchitecture.allCases.map(\.rawValue).joined(separator: ", ")))")
        }
        // A base address shifts every record (records relative to a bank or a relocated image).
        let shift = options.rawBase
        var blob: [UInt8] = []
        var segments: [Segment] = []
        var sections: [Section] = []
        for (i, var run) in d.runs.enumerated() {
            run.address &+= shift
            let name = d.runs.count == 1 ? "ROM" : "ROM\(i)"
            segments.append(Segment(name: name, vmaddr: run.address, vmsize: UInt64(run.bytes.count), fileOffset: UInt64(blob.count),
                                    fileSize: UInt64(run.bytes.count), protection: [.read, .write, .execute]))
            sections.append(Section(segment: name, name: name.lowercased(), address: run.address, size: UInt64(run.bytes.count),
                                    fileOffset: UInt64(blob.count), kind: .code))
            blob.append(contentsOf: run.bytes)
        }
        let mapped = try MappedFile(url: file.url, contents: blob)
        var entries: [EntryPoint] = []
        if let e = d.entry.map({ $0 &+ shift }) { entries.append(EntryPoint(name: "entry", address: arch == .arm ? e & ~1 : e)) }
        else { entries.append(EntryPoint(name: "start", address: d.runs[0].address &+ shift)) }
        return LoadedImage(file: mapped, format: .raw, architecture: arch, sliceOffset: 0, sliceSize: mapped.size,
                           fileType: d.kind.rawValue + (d.header.map { $0.isEmpty ? "" : " (\($0))" } ?? ""), segments: segments,
                           sections: sections, symbols: [], imports: [], importNames: [], libraries: [], entryPoints: entries,
                           functionStarts: [], fixups: [:], uuid: nil, platform: nil, minOS: nil,
                           imageBase: d.runs[0].address &+ shift, objc: ObjCMetadata())
    }
}
