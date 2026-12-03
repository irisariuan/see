public import SeeCore
import Foundation
import Synchronization

extension PELoader {
    /// The CLI (COR20) header of a .NET PE image (data directory 14), or nil for native PE files.
    public static func cliHeader(_ image: LoadedImage) -> CLIMetadata.Header? {
        guard image.format == .pe else { return nil }
        func u16(_ a: Address) -> Int? { image.readInteger(UInt16.self, at: a).map(Int.init) }
        func u32(_ a: Address) -> UInt32? { image.readInteger(UInt32.self, at: a) }
        let base = image.imageBase
        guard u16(base) == 0x5a4d, let lfanew = u32(base + 0x3c), u32(base + UInt64(lfanew)) == 0x4550 else { return nil }
        let opt = base + UInt64(lfanew) + 24
        guard let magic = u16(opt) else { return nil }
        let dirs = opt + (magic == 0x20b ? 112 : 96)
        guard let ndirs = u32(dirs - 4), ndirs > UInt32(dirCLR), let rva = u32(dirs + UInt64(dirCLR) * 8), rva != 0 else { return nil }
        let h = base + UInt64(rva)
        guard let cb = u32(h), cb >= 72, let major = u16(h + 4), let minor = u16(h + 6) else { return nil }
        func dir(_ off: UInt64) -> (UInt32, UInt32) { (u32(h + off) ?? 0, u32(h + off + 4) ?? 0) }
        let md = dir(8), res = dir(24), sn = dir(32), vt = dir(48)
        return .init(runtimeVersion: "\(major).\(minor)", flags: u32(h + 16) ?? 0, entryPointToken: u32(h + 20) ?? 0,
                     metadataRVA: md.0, metadataSize: md.1, resourcesRVA: res.0, resourcesSize: res.1,
                     strongNameRVA: sn.0, strongNameSize: sn.1, vtableFixupsRVA: vt.0, vtableFixupsSize: vt.1)
    }
}

/// A managed reference from a method body: a call, field access or string load.
public struct CILReference: Sendable, Hashable {
    public enum Kind: String, Sendable, Codable { case call, field, string, type, function }
    /// MethodDef row of the referring method.
    public var fromMethod: Int
    public var ilOffset: Int
    public var address: Address
    public var mnemonic: String
    public var token: UInt32
    public var kind: Kind
}

/// Managed side of a .NET image: method body ranges and the reference index, built once.
public struct ManagedIndex: Sendable {
    /// (start, end, MethodDef row), sorted by start: IL bodies only.
    public var bodies: [(start: Address, end: Address, row: Int)]
    public var references: [CILReference]
    /// Token → indices into `references`.
    public var byToken: [UInt32: [Int]]
    /// MethodDef row → indices into `references` made from that method.
    public var byMethod: [Int: [Int]]
}

final class CLIMetadataBox: Sendable {
    private struct State {
        var parsed = false; var metadata: CLIMetadata?; var error: String?; var index: ManagedIndex?
        var debugLoaded = false; var debug: ManagedDebugInfo?
    }
    private let state = Mutex(State())
    init() {}

    func metadata(for image: LoadedImage) -> (CLIMetadata?, String?) {
        if let s = state.withLock({ $0.parsed ? ($0.metadata, $0.error) : nil }) { return s }
        var md: CLIMetadata?, err: String?
        if let h = PELoader.cliHeader(image) {
            if let bytes = image.bytes(at: image.imageBase + UInt64(h.metadataRVA), count: Int(h.metadataSize)) {
                let resolver = CLIAssemblyResolver(nextTo: image.file.url)
                do throws(SeeError) { md = try CLIMetadata(header: h, metadata: Array(bytes), enumResolver: resolver.underlyingType) }
                catch { err = error.description }
            } else {
                err = "CLI metadata at RVA 0x\(String(h.metadataRVA, radix: 16)) (\(h.metadataSize) bytes) is not mapped"
            }
        }
        return state.withLock { s in
            if !s.parsed { s.parsed = true; s.metadata = md; s.error = err }
            return (s.metadata, s.error)
        }
    }

    func debugInfo(for image: LoadedImage) -> ManagedDebugInfo? {
        if let d = state.withLock({ $0.debugLoaded ? $0.debug : nil }) { return d }
        if state.withLock({ $0.debugLoaded }) { return nil }
        let found = ManagedDebugInfo.locate(for: image)
        return state.withLock { s in
            if !s.debugLoaded { s.debugLoaded = true; s.debug = found }
            return s.debug
        }
    }

    func setDebugInfo(_ info: ManagedDebugInfo?) {
        state.withLock { $0.debugLoaded = true; $0.debug = info }
    }

    func index(for image: LoadedImage) -> ManagedIndex? {
        if let i = state.withLock({ $0.index }) { return i }
        guard let md = image.clr else { return nil }
        let built = ManagedIndex.build(image: image, metadata: md)
        return state.withLock { s in
            if let i = s.index { return i }
            s.index = built
            return built
        }
    }
}

extension ManagedIndex {
    static func build(image: LoadedImage, metadata md: CLIMetadata) -> ManagedIndex {
        var bodies: [(Address, Address, Int)] = []
        var refs: [CILReference] = []
        var byToken: [UInt32: [Int]] = [:], byMethod: [Int: [Int]] = [:]
        for m in md.methods where m.isIL {
            guard let b = image.cilBody(m) else { continue }
            bodies.append((b.headerAddress, max(b.endAddress, b.codeAddress + UInt64(b.code.count)), m.row))
            for i in CILDisassembler.decode(b) {
                guard let t = i.token else { continue }
                let kind: CILReference.Kind
                switch i.mnemonic {
                case "call", "callvirt", "newobj", "jmp": kind = .call
                case "ldftn", "ldvirtftn": kind = .function
                case "ldfld", "ldflda", "stfld", "ldsfld", "ldsflda", "stsfld": kind = .field
                case "ldstr": kind = .string
                case "newarr", "box", "unbox", "unbox.any", "castclass", "isinst", "initobj", "ldtoken": kind = .type
                default: continue
                }
                let idx = refs.count
                refs.append(CILReference(fromMethod: m.row, ilOffset: i.offset, address: i.address, mnemonic: i.mnemonic, token: t, kind: kind))
                byToken[t, default: []].append(idx)
                byMethod[m.row, default: []].append(idx)
            }
        }
        bodies.sort { $0.0 < $1.0 }
        return ManagedIndex(bodies: bodies.map { (start: $0.0, end: $0.1, row: $0.2) }, references: refs, byToken: byToken, byMethod: byMethod)
    }

    /// MethodDef row whose IL body contains `addr`.
    public func method(containing addr: Address) -> Int? {
        var lo = 0, hi = bodies.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if bodies[mid].start <= addr { lo = mid + 1 } else { hi = mid }
        }
        guard lo > 0, addr < bodies[lo - 1].end else { return nil }
        return bodies[lo - 1].row
    }

    public func references(to token: UInt32) -> [CILReference] { (byToken[token] ?? []).map { references[$0] } }
    public func references(from row: Int) -> [CILReference] { (byMethod[row] ?? []).map { references[$0] } }
}

extension LoadedImage {
    /// .NET metadata when this PE image has a CLI header; parsed once on first use.
    public var clr: CLIMetadata? { clrBox.metadata(for: self).0 }
    /// Why the CLI metadata of a .NET image could not be parsed (nil when it parsed or is absent).
    public var clrError: String? { clrBox.metadata(for: self).1 }
    /// True when the PE has a CLI header (managed or mixed-mode assembly).
    public var isManaged: Bool { PELoader.cliHeader(self) != nil }

    /// Managed method bodies and references (calls, field accesses, string loads). Built on first use.
    public var managedIndex: ManagedIndex? { clrBox.index(for: self) }

    /// Local names and sequence points of managed methods (`ManagedDebugInfo.locate`), found on
    /// first use; nil when the assembly has no reachable PDB.
    public var managedDebugInfo: ManagedDebugInfo? { clr == nil ? nil : clrBox.debugInfo(for: self) }

    /// Replaces the managed debug info (a PDB chosen by the user; nil drops it).
    public func setManagedDebugInfo(_ info: ManagedDebugInfo?) { clrBox.setDebugInfo(info) }

    /// Debug directory entries (IMAGE_DEBUG_DIRECTORY): type, size, RVA and file pointer of the data.
    public func peDebugDirectory() -> [(type: UInt32, size: UInt32, rva: UInt32, pointer: UInt32)] {
        guard format == .pe else { return [] }
        func u16(_ a: Address) -> Int? { readInteger(UInt16.self, at: a).map(Int.init) }
        func u32(_ a: Address) -> UInt32? { readInteger(UInt32.self, at: a) }
        guard u16(imageBase) == 0x5a4d, let lfanew = u32(imageBase + 0x3c), u32(imageBase + UInt64(lfanew)) == 0x4550 else { return [] }
        let opt = imageBase + UInt64(lfanew) + 24
        guard let magic = u16(opt) else { return [] }
        let dirs = opt + (magic == 0x20b ? 112 : 96)
        guard let n = u32(dirs - 4), n > UInt32(PELoader.dirDebug), let rva = u32(dirs + UInt64(PELoader.dirDebug) * 8),
              let size = u32(dirs + UInt64(PELoader.dirDebug) * 8 + 4), rva != 0 else { return [] }
        return (0..<min(size / 28, 64)).compactMap { i in
            let d = imageBase + UInt64(rva) + UInt64(i) * 28
            guard let type = u32(d + 12), let sz = u32(d + 16), let r = u32(d + 20), let p = u32(d + 24) else { return nil }
            return (type, sz, r, p)
        }
    }

    /// Virtual address of a method's body (IL header, or native code for mixed-mode methods).
    public func managedAddress(_ m: CLIMetadata.MethodDef) -> Address? {
        m.rva == 0 ? nil : imageBase + UInt64(m.rva)
    }

    /// Address of a user string (`ldstr` token 0x70xxxxxx) in the #US heap.
    public func userStringAddress(_ token: UInt32) -> Address? {
        guard token >> 24 == 0x70, let md = clr, let us = md.streams.first(where: { $0.name == "#US" }) else { return nil }
        let off = Int(token & 0xffffff)
        guard off < us.size else { return nil }
        return imageBase + UInt64(md.header.metadataRVA) + UInt64(us.offset + off)
    }

    /// Address and size of an embedded manifest resource's data (after its 4-byte length) in
    /// the CLI resources directory; nil for linked resources or when it is not mapped.
    public func manifestResourceData(_ r: CLIMetadata.ManifestResource) -> (address: Address, size: Int)? {
        guard r.isEmbedded, let h = clr?.header, h.resourcesRVA != 0, r.offset < h.resourcesSize else { return nil }
        let a = imageBase + UInt64(h.resourcesRVA) + UInt64(r.offset)
        guard let n = readInteger(UInt32.self, at: a), UInt64(r.offset) + 4 + UInt64(n) <= UInt64(h.resourcesSize) else { return nil }
        return (a + 4, Int(n))
    }

    /// Parsed IL body of a method, or nil for abstract, runtime, P/Invoke and native methods.
    public func cilBody(_ m: CLIMetadata.MethodDef) -> CILMethodBody? {
        guard m.isIL, let a = managedAddress(m) else { return nil }
        return try? CILDisassembler.body(at: a) { addr, n in self.bytes(at: addr, count: n).map(Array.init) }
    }

    /// Finds a managed method by token (`0x06000001`), `Type::Method` name (with or without the
    /// parameter list; the first overload wins without one), or an address inside its IL body.
    public func managedMethod(_ text: String) -> CLIMetadata.MethodDef? {
        guard let md = clr else { return nil }
        let t = text.trimmingCharacters(in: .whitespaces)
        if t.hasPrefix("0x06") || t.hasPrefix("0X06"), let v = UInt32(t.dropFirst(2), radix: 16), let m = md.method(Int(v & 0xffffff)) { return m }
        if t.contains("::") {
            if let m = md.methods.first(where: { md.methodName($0) == t }) { return m }
            if let m = md.methods.first(where: { md.methodName($0).replacingOccurrences(of: " ", with: "") == t.replacingOccurrences(of: " ", with: "") }) { return m }
            if let m = md.methods.first(where: { (md.methodName($0).split(separator: "(").first.map(String.init) ?? "") == t }) { return m }
            if let m = md.methods.first(where: { md.methodName($0).hasSuffix(t) || (md.methodName($0).split(separator: "(").first.map { $0.hasSuffix(t) } ?? false) }) { return m }
            return nil
        }
        var addr: Address?
        if t.hasPrefix("0x") || t.hasPrefix("0X") { addr = Address(t.dropFirst(2), radix: 16) }
        if let addr, let row = managedIndex?.method(containing: addr) { return md.method(row) }
        return nil
    }
}
