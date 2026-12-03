public import SeeCore
public import SeeLoaders
import Foundation

/// YARA scans of a loaded binary: the raw file (offsets are file offsets) or its sections
/// (offsets are virtual addresses). Hits carry both, plus section and containing function.
public enum YARAImageScan {
    public enum Mode: String, Sendable, Codable, CaseIterable {
        /// The file bytes (the loaded slice of a universal binary). Matches YARA run on the file.
        case file
        /// Each file-backed section on its own; offsets and `uint32(...)` use virtual addresses.
        case sections
    }

    public struct Request: Sendable {
        public var mode: Mode = .file
        /// Sections mode: only these sections (name or `segment,name`); empty means all.
        public var sections: [String] = []
        /// File mode: only this range of file offsets.
        public var fileRange: Range<Int>?
        public var options = YARAScanner.Options()
        public init(mode: Mode = .file) { self.mode = mode }
    }

    public struct Hit: Sendable, Codable, Hashable, Identifiable {
        public var id: String { "\(namespace):\(rule):\(identifier):\(offset)" }
        public var rule: String
        public var namespace: String
        public var identifier: String
        public var offset: UInt64
        public var length: Int
        public var data: [UInt8]
        public var address: Address?
        public var fileOffset: Int?
        public var section: String?
        public var functionAddress: Address?
        public var functionName: String?
    }

    public struct Report: Sendable {
        public var mode: Mode
        public var matches: [YARARuleMatch]
        /// Every string hit of every matching rule, with addresses.
        public var hits: [Hit]
        public var warnings: [String]
        public var rulesEvaluated: Int
        public var bytesScanned: Int
    }

    public static func target(for image: LoadedImage, request: Request) -> YARAScanTarget {
        let slice = image.slice
        let moduleInput = YARAModuleInput(file: YARAByteSource(slice),
                                          imports: image.imports.map { ($0.library.map { ($0 as NSString).lastPathComponent } ?? "", $0.name) },
                                          exports: image.symbols.filter(\.isExported).map(\.name))
        let entry = image.entryPoints.first?.address
        switch request.mode {
        case .file:
            let r = (request.fileRange ?? 0..<slice.count).clamped(to: 0..<slice.count)
            let bytes = UnsafeRawBufferPointer(rebasing: slice[r])
            return YARAScanTarget(blocks: [.init(base: UInt64(r.lowerBound), bytes: bytes, name: "file")], filesize: slice.count,
                                  entryPoint: entry.flatMap { image.fileOffset(of: $0) }.map { UInt64($0) }, moduleInput: moduleInput) { [file = moduleInput.file] off, n in
                guard off <= UInt64(file.count), Int(off) + n <= file.count, let b = file.slice(Int(off), n) else { return nil }
                return Array(b)
            }
        case .sections:
            let wanted = Set(request.sections)
            var blocks: [YARAScanTarget.Block] = []
            var covered: [Range<Address>] = []
            for s in image.sections.sorted(by: { $0.address < $1.address }) where s.kind != .zeroFill && s.size > 0 {
                if !wanted.isEmpty, !wanted.contains(s.name), !wanted.contains(s.fullName) { continue }
                guard !covered.contains(where: { $0.overlaps(s.range) }) else { continue }
                var size = Int(min(s.size, UInt64(Int32.max)))
                var b = image.bytes(at: s.address, count: size)
                while b == nil, size > 4096 { size /= 2; b = image.bytes(at: s.address, count: size) }
                guard let b else { continue }
                covered.append(s.range)
                blocks.append(.init(base: s.address, bytes: b, name: s.fullName))
            }
            if blocks.isEmpty, wanted.isEmpty {
                for seg in image.segments where seg.fileSize > 0 {
                    guard let b = image.bytes(at: seg.vmaddr, count: Int(min(seg.fileSize, seg.vmsize))) else { continue }
                    blocks.append(.init(base: seg.vmaddr, bytes: b, name: seg.name))
                }
            }
            return YARAScanTarget(blocks: blocks, filesize: slice.count, entryPoint: entry, moduleInput: moduleInput) { off, n in
                image.bytes(at: off, count: n).map { Array($0) }
            }
        }
    }

    public static func scan(_ rules: YARARules, image: LoadedImage, request: Request = Request(),
                            function: ((Address) -> (Address, String)?)? = nil) -> Report {
        let t = target(for: image, request: request)
        let r = YARAScanner.scan(rules, target: t, options: request.options)
        var hits: [Hit] = []
        for m in r.matches {
            for s in m.strings {
                var h = Hit(rule: m.rule, namespace: m.namespace, identifier: s.identifier, offset: s.offset, length: s.length, data: s.data)
                switch request.mode {
                case .file:
                    h.fileOffset = Int(s.offset)
                    h.address = image.address(ofFileOffset: Int(s.offset))
                case .sections:
                    h.address = s.offset
                    h.fileOffset = image.fileOffset(of: s.offset)
                }
                if let a = h.address {
                    h.section = image.section(containing: a)?.fullName
                    if let f = function?(a) { h.functionAddress = f.0; h.functionName = f.1 }
                }
                hits.append(h)
            }
        }
        return Report(mode: request.mode, matches: r.matches, hits: hits, warnings: r.warnings, rulesEvaluated: r.rulesEvaluated,
                      bytesScanned: t.blocks.reduce(0) { $0 + $1.bytes.count })
    }
}
