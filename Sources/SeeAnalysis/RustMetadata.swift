public import SeeCore
public import SeeLoaders
import Foundation
import Darwin

/// A `core::panic::Location` (`{ file: &str, line: u32, col: u32 }`) found in data.
public struct RustPanicLocation: Sendable, Hashable, Codable {
    public var address: Address
    public var file: String
    public var line: Int
    public var column: Int
}

/// What a Rust binary tells about itself: compiler version and commit, panic locations.
public struct RustBinaryInfo: Sendable {
    /// `rustc version 1.75.0 (82e1608df 2023-12-21)` from an ELF `.comment` section, when present.
    public var rustcVersion: String?
    /// Commit hash of the compiler's standard library (`/rustc/<hash>/library/...` paths).
    public var rustcCommit: String?
    public var legacySymbols: Int
    public var v0Symbols: Int
    public var panicLocations: [RustPanicLocation]
    /// `&str` slices `{ptr, len}` found in data.
    public var strHeaders: [SliceStringHeader]
}

public enum RustMetadata {
    /// Parses Rust facts from `image`, or nil when nothing marks it as Rust.
    public static func parse(_ image: LoadedImage) -> RustBinaryInfo? {
        var legacy = 0, v0 = 0
        var runtimeSymbol = false
        for s in image.symbols {
            let n = RustDemangler.normalized(s.name)
            if n.hasPrefix("_R") { if RustDemangler.isRust(n) { v0 += 1 } }
            else if n.hasPrefix("_ZN"), n.contains("17h"), RustDemangler.isRust(n) { legacy += 1 }
            else if n.hasSuffix("rust_begin_unwind") || n.hasSuffix("rust_panic") || n.hasSuffix("__rust_alloc") { runtimeSymbol = true }
        }
        for i in image.imports where i.name.contains("__rust_") || i.name.hasPrefix("_R") { _ = i; runtimeSymbol = true; break }
        let commit = findCommit(image)
        let version = findVersion(image)
        guard legacy + v0 > 0 || runtimeSymbol || commit != nil || version != nil else { return nil }
        let headers = SliceStringScanner.headers(image)
        var locations: [RustPanicLocation] = []
        let P = UInt64(image.architecture.pointerSize)
        for h in headers {
            guard let file = image.bytes(at: h.data, count: h.length).map({ String(decoding: $0, as: UTF8.self) }),
                  file.hasSuffix(".rs"),
                  let line = image.readInteger(UInt32.self, at: h.header + 2 * P),
                  let col = image.readInteger(UInt32.self, at: h.header + 2 * P + 4),
                  line > 0, line < 10_000_000, col < 100_000 else { continue }
            locations.append(RustPanicLocation(address: h.header, file: file, line: Int(line), column: Int(col)))
        }
        return RustBinaryInfo(rustcVersion: version, rustcCommit: commit, legacySymbols: legacy, v0Symbols: v0,
                              panicLocations: locations, strHeaders: headers)
    }

    static func findVersion(_ image: LoadedImage) -> String? {
        for sec in image.sections where sec.name == ".comment" {
            guard let b = image.bytes(at: sec.address, count: Int(sec.size)) else {
                // `.comment` is not loaded; read it from the file.
                let off = image.sliceOffset + Int(sec.fileOffset)
                guard sec.fileOffset > 0, off + Int(sec.size) <= image.file.size else { continue }
                let raw = UnsafeRawBufferPointer(rebasing: image.file.bytes[off..<(off + Int(sec.size))])
                if let v = rustcLine(raw) { return v }
                continue
            }
            if let v = rustcLine(b) { return v }
        }
        return nil
    }

    static func rustcLine(_ b: UnsafeRawBufferPointer) -> String? {
        for part in b.split(separator: 0) {
            let s = String(decoding: part, as: UTF8.self)
            if let r = s.range(of: "rustc version ") { return String(s[r.lowerBound...]) }
        }
        return nil
    }

    static func findCommit(_ image: LoadedImage) -> String? {
        let needle = Array("/rustc/".utf8)
        for sec in image.sections where sec.kind != .code && sec.kind != .zeroFill && !sec.name.contains("debug") && sec.size < 1 << 30 {
            guard let b = image.bytes(at: sec.address, count: Int(sec.size)), b.count > 48, let base = b.baseAddress else { continue }
            var from = 0
            while from < b.count - 48 {
                guard let hit = needle.withUnsafeBytes({ memmem(base + from, b.count - from, $0.baseAddress, needle.count) }) else { break }
                let i = base.distance(to: UnsafeRawPointer(hit))
                guard i + 48 <= b.count else { break }
                let hash = (0..<40).map { b[i + 7 + $0] }
                if hash.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }), b[i + 47] == UInt8(ascii: "/") {
                    return String(decoding: hash, as: UTF8.self)
                }
                from = i + 1
            }
        }
        return nil
    }
}
