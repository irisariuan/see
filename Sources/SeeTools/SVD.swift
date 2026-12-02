public import SeeCore
public import SeeAnalysis
public import SeeLoaders
public import Foundation
import SeeTypes

// MARK: - CMSIS-SVD model

/// A peripheral register map from a CMSIS-SVD file (the XML device description vendors ship
/// for Cortex-M and other microcontrollers).
public struct SVDDevice: Sendable, Hashable {
    public struct Field: Sendable, Hashable {
        public var name: String
        public var bitOffset: Int
        public var bitWidth: Int
        public var description: String?
        public var access: String?
    }
    public struct Register: Sendable, Hashable {
        public var name: String
        /// Offset from the peripheral base (clusters flattened).
        public var offset: UInt64
        /// Size in bits.
        public var size: Int
        public var description: String?
        public var access: String?
        public var resetValue: UInt64?
        public var fields: [Field]
    }
    public struct Peripheral: Sendable, Hashable {
        public var name: String
        public var baseAddress: Address
        public var description: String?
        public var groupName: String?
        public var derivedFrom: String?
        /// (offset, size) address blocks.
        public var addressBlocks: [Range<UInt64>]
        public var registers: [Register]
        /// Bytes the peripheral occupies from its base (address blocks, else its registers).
        public var span: Range<UInt64> {
            let ranges = addressBlocks.isEmpty ? registers.map { $0.offset..<($0.offset + UInt64(max(1, $0.size / 8))) } : addressBlocks
            guard let lo = ranges.map(\.lowerBound).min(), let hi = ranges.map(\.upperBound).max() else { return 0..<0 }
            return lo..<hi
        }
    }
    public var name: String
    public var description: String?
    public var width: Int
    public var peripherals: [Peripheral]
}

public enum SVDParser {
    public static func parse(_ data: Data) throws(SeeError) -> SVDDevice {
        let doc: XMLDocument
        do { doc = try XMLDocument(data: data, options: []) } catch {
            throw .malformed("not an SVD (XML) file: \(error.localizedDescription)")
        }
        guard let root = doc.rootElement(), root.name == "device" else { throw .malformed("an SVD file's root element is <device>") }
        let defaultSize = int(text(root, "size")) ?? 32
        let defaultAccess = text(root, "access")
        var peripherals: [SVDDevice.Peripheral] = []
        let list = root.elements(forName: "peripherals").first?.elements(forName: "peripheral") ?? []
        var byName: [String: SVDDevice.Peripheral] = [:]
        // Base peripherals first, so derivedFrom can copy registers (derived ones may come first in the file).
        let ordered = list.filter { $0.attribute(forName: "derivedFrom") == nil } + list.filter { $0.attribute(forName: "derivedFrom") != nil }
        for el in ordered {
            guard let name = text(el, "name"), let base = int(text(el, "baseAddress")) else { continue }
            let derived = el.attribute(forName: "derivedFrom")?.stringValue
            let parent = derived.flatMap { byName[$0] }
            let size = int(text(el, "size")) ?? defaultSize
            let access = text(el, "access") ?? defaultAccess
            var blocks: [Range<UInt64>] = el.elements(forName: "addressBlock").compactMap { b in
                guard let off = int(text(b, "offset")), let sz = int(text(b, "size")), sz > 0 else { return nil }
                return UInt64(off)..<UInt64(off + sz)
            }
            var regs: [SVDDevice.Register] = []
            if let r = el.elements(forName: "registers").first { regs = registers(in: r, base: 0, prefix: "", size: size, access: access) }
            if let parent {
                if blocks.isEmpty { blocks = parent.addressBlocks }
                if regs.isEmpty { regs = parent.registers }
            }
            let p = SVDDevice.Peripheral(name: name, baseAddress: Address(base), description: text(el, "description") ?? parent?.description,
                                         groupName: text(el, "groupName") ?? parent?.groupName, derivedFrom: derived,
                                         addressBlocks: blocks, registers: regs.sorted { $0.offset < $1.offset })
            byName[name] = p
            peripherals.append(p)
        }
        guard !peripherals.isEmpty else { throw .malformed("the SVD file lists no peripherals") }
        return SVDDevice(name: text(root, "name") ?? "device", description: text(root, "description"), width: int(text(root, "width")) ?? 32,
                         peripherals: peripherals.sorted { $0.baseAddress < $1.baseAddress })
    }

    /// Registers and clusters of a <registers> or <cluster> element, flattened.
    private static func registers(in parent: XMLElement, base: UInt64, prefix: String, size: Int, access: String?) -> [SVDDevice.Register] {
        var out: [SVDDevice.Register] = []
        for el in parent.children?.compactMap({ $0 as? XMLElement }) ?? [] {
            guard el.name == "register" || el.name == "cluster", let rawName = text(el, "name") else { continue }
            let offset = UInt64(int(text(el, "addressOffset")) ?? 0)
            for (name, extra) in expand(el, rawName) {
                let at = base + offset + extra
                if el.name == "cluster" {
                    out += registers(in: el, base: at, prefix: prefix + name + "_", size: int(text(el, "size")) ?? size,
                                     access: text(el, "access") ?? access)
                    continue
                }
                let fields: [SVDDevice.Field] = el.elements(forName: "fields").first?.elements(forName: "field").compactMap { f in
                    guard let fname = text(f, "name"), let (lo, width) = bitRange(f) else { return nil }
                    return SVDDevice.Field(name: fname, bitOffset: lo, bitWidth: width, description: text(f, "description"), access: text(f, "access"))
                } ?? []
                out.append(SVDDevice.Register(name: prefix + name, offset: at, size: int(text(el, "size")) ?? size,
                                              description: text(el, "description"), access: text(el, "access") ?? access,
                                              resetValue: int(text(el, "resetValue")).map { UInt64($0) }, fields: fields.sorted { $0.bitOffset < $1.bitOffset }))
            }
        }
        return out
    }

    /// `dim` arrays: "CR%s" with dimIndex "A,B" or "0-3"; "DATA[%s]" becomes DATA0, DATA1, …
    private static func expand(_ el: XMLElement, _ name: String) -> [(String, UInt64)] {
        guard let dim = int(text(el, "dim")), dim > 0 else { return [(name, 0)] }
        let step = UInt64(int(text(el, "dimIncrement")) ?? 0)
        var indices = (0..<dim).map(String.init)
        if let idx = text(el, "dimIndex") {
            if idx.contains(",") { indices = idx.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) } }
            else if let dash = idx.firstIndex(of: "-"), let a = Int(idx[..<dash]), let b = Int(idx[idx.index(after: dash)...]), b >= a {
                indices = (a...b).map(String.init)
            }
        }
        return indices.prefix(dim).enumerated().map { i, index in
            let n = name.replacingOccurrences(of: "[%s]", with: index).replacingOccurrences(of: "%s", with: index)
            return (n, UInt64(i) * step)
        }
    }

    private static func bitRange(_ f: XMLElement) -> (Int, Int)? {
        if let off = int(text(f, "bitOffset")) { return (off, int(text(f, "bitWidth")) ?? 1) }
        if let lsb = int(text(f, "lsb")), let msb = int(text(f, "msb")), msb >= lsb { return (lsb, msb - lsb + 1) }
        if let r = text(f, "bitRange") {
            let parts = r.trimmingCharacters(in: CharacterSet(charactersIn: "[] ")).split(separator: ":")
            if parts.count == 2, let msb = Int(parts[0]), let lsb = Int(parts[1]), msb >= lsb { return (lsb, msb - lsb + 1) }
        }
        return nil
    }

    private static func text(_ el: XMLElement, _ child: String) -> String? {
        guard let v = el.elements(forName: child).first?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines), !v.isEmpty else { return nil }
        return v.split(whereSeparator: \.isWhitespace).joined(separator: " ")
    }

    /// SVD scaled non-negative integers: decimal, 0x hex, #binary.
    static func int(_ s: String?) -> Int? {
        guard var t = s?.trimmingCharacters(in: .whitespaces).lowercased(), !t.isEmpty else { return nil }
        t = t.replacingOccurrences(of: "_", with: "")
        if t.hasPrefix("0x") { return Int(t.dropFirst(2), radix: 16) }
        if t.hasPrefix("#") { return Int(t.dropFirst().replacingOccurrences(of: "x", with: "0"), radix: 2) }
        if t.hasPrefix("0b") { return Int(t.dropFirst(2), radix: 2) }
        return Int(t)
    }
}

// MARK: - Import

public struct SVDImportOptions: Sendable {
    /// Create volatile memory blocks for peripherals not already inside a block.
    public var createBlocks = true
    /// Define a struct per peripheral and type the peripheral base with it.
    public var createTypes = true
    /// Name every register address (PERIPH_REG) besides the peripheral base.
    public var registerLabels = false
    /// Comment each register address with its description and fields.
    public var comments = true
    /// Only these peripherals (names, case-insensitive); empty = all.
    public var peripherals: [String] = []
    public init() {}
}

public struct SVDImportReport: Sendable {
    public var device: String
    public var peripherals = 0
    public var blocksCreated: [String] = []
    public var types: [String] = []
    public var labels = 0
    public var comments = 0
    public var warnings: [String] = []
}

public enum SVDImport {
    /// Import `device` into `program` as one undo step: volatile uninitialised blocks for the
    /// peripherals, a struct type per peripheral applied at its base, labels and comments.
    public static func apply(_ device: SVDDevice, to program: Program, options: SVDImportOptions = .init()) throws(SeeError) -> SVDImportReport {
        let wanted = Set(options.peripherals.map { $0.lowercased() })
        let peripherals = device.peripherals.filter { wanted.isEmpty || wanted.contains($0.name.lowercased()) }
        guard !peripherals.isEmpty else { throw .notFound("no peripheral in \(device.name) matches \(options.peripherals.joined(separator: ", "))") }
        var report = SVDImportReport(device: device.name, peripherals: peripherals.count)
        let undoStart = program.undoCount
        let anchor = peripherals[0].baseAddress
        defer { program.coalesceUndo(since: undoStart, anchor: anchor) }

        // 1. Blocks: one per run of overlapping/adjacent peripheral spans that no block covers.
        if options.createBlocks {
            var map = program.image.memoryMap
            var runs: [(name: String, range: Range<Address>, description: String?)] = []
            for p in peripherals {
                let span = p.span
                guard !span.isEmpty else { continue }
                let r = (p.baseAddress + span.lowerBound)..<(p.baseAddress + span.upperBound)
                if let last = runs.last, r.lowerBound <= last.range.upperBound {
                    runs[runs.count - 1].range = last.range.lowerBound..<max(last.range.upperBound, r.upperBound)
                } else {
                    runs.append((p.name, r, p.description))
                }
            }
            for run in runs {
                // Leave memory that is already mapped alone; map the free parts.
                var free: [Range<Address>] = [run.range]
                for b in map.blocks where !b.isOverlay {
                    free = free.flatMap { f -> [Range<Address>] in
                        guard f.overlaps(b.range) else { return [f] }
                        var parts: [Range<Address>] = []
                        if f.lowerBound < b.start { parts.append(f.lowerBound..<b.start) }
                        if b.end < f.upperBound { parts.append(b.end..<f.upperBound) }
                        return parts
                    }
                }
                if free != [run.range] { report.warnings.append("\(run.name): \(run.range.lowerBound.hex)–\(run.range.upperBound.hex) is partly mapped already") }
                for (i, f) in free.enumerated() {
                    let name = MemoryMapOps.uniqueName(free.count == 1 ? run.name : "\(run.name)_\(i)", in: map)
                    let (m, _) = try MemoryMapOps.add(to: map, image: program.image, name: name, start: f.lowerBound, size: UInt64(f.count),
                                                      permissions: [.read, .write], source: .uninitialized, isVolatile: true,
                                                      comment: run.description.map { "SVD \(device.name): \($0)" } ?? "SVD \(device.name)")
                    map = m
                    report.blocksCreated.append(name)
                }
            }
            if !report.blocksCreated.isEmpty { try program.setMemoryMap(map) }
        }

        // 2. Types: one struct per distinct register layout (derived peripherals share their base's).
        var typeOf: [String: String] = [:]
        if options.createTypes {
            let archive = TypeArchive.forProgram(program)
            var source = ""
            var emitted: [[SVDDevice.Register]: String] = [:]
            for p in peripherals where !p.registers.isEmpty {
                if let existing = emitted[p.registers] { typeOf[p.name] = existing; continue }
                let typeName = identifier((p.derivedFrom == nil ? p.name : p.groupName ?? p.name) + "_Type", taken: Set(emitted.values))
                emitted[p.registers] = typeName
                typeOf[p.name] = typeName
                source += structSource(typeName, p) + "\n"
            }
            if !source.isEmpty {
                do {
                    let r = try archive.define(cSource: source, applyPrototypes: false)
                    report.types = r.defined + r.replaced
                    report.warnings += r.warnings
                } catch {
                    report.warnings.append("types not defined: \(error.message)")
                    typeOf = [:]
                }
            }
            let items = DataItems.forProgram(program)
            for p in peripherals {
                guard let t = typeOf[p.name] else { continue }
                do { _ = try items.define(try items.parse("struct \(t)", at: p.baseAddress), at: p.baseAddress) } catch {
                    report.warnings.append("\(p.name): \(error.message)")
                }
            }
        }

        // 3. Labels and comments.
        var edits: [Edit] = []
        for p in peripherals {
            edits.append(.rename(p.baseAddress, identifier(p.name, taken: [])))
            report.labels += 1
            for r in p.registers {
                let a = p.baseAddress + r.offset
                if options.registerLabels, r.offset != 0 {
                    edits.append(.rename(a, identifier("\(p.name)_\(r.name)", taken: [])))
                    report.labels += 1
                }
                if options.comments {
                    var lines = ["\(p.name).\(r.name)" + (r.description.map { ": \($0)" } ?? "")]
                    for f in r.fields.reversed() {
                        let bits = f.bitWidth == 1 ? "[\(f.bitOffset)]" : "[\(f.bitOffset + f.bitWidth - 1):\(f.bitOffset)]"
                        lines.append("  \(f.name)\(bits)" + (f.description.map { " \($0)" } ?? ""))
                    }
                    if let rv = r.resetValue { lines.append("  reset 0x\(String(rv, radix: 16))") }
                    edits.append(.comment(a, lines.joined(separator: "\n")))
                    report.comments += 1
                }
            }
        }
        if !edits.isEmpty { program.applyBatch(edits, anchor: anchor) }
        return report
    }

    static func structSource(_ name: String, _ p: SVDDevice.Peripheral) -> String {
        var lines = ["struct \(name) {"]
        var cursor: UInt64 = 0
        var pad = 0
        var used = Set<String>()
        for r in p.registers {
            let bytes = UInt64(max(1, r.size / 8))
            guard r.offset >= cursor else { continue } // alternate views of a register: keep the first
            if r.offset > cursor {
                lines.append("    uint8_t _reserved\(pad)[\(r.offset - cursor)];")
                pad += 1
            }
            let field = identifier(r.name, taken: used)
            used.insert(field)
            let type: String = switch bytes {
            case 1: "uint8_t"
            case 2: "uint16_t"
            case 4: "uint32_t"
            case 8: "uint64_t"
            default: "uint8_t"
            }
            let suffix = [1, 2, 4, 8].contains(bytes) ? "" : "[\(bytes)]"
            lines.append("    volatile \(type) \(field)\(suffix);")
            cursor = r.offset + bytes
        }
        let span = p.span.upperBound
        if span > cursor, cursor > 0 { lines.append("    uint8_t _reserved\(pad)[\(span - cursor)];") }
        lines.append("};")
        return lines.joined(separator: "\n")
    }

    static func identifier(_ s: String, taken: Set<String>) -> String {
        var out = String(s.map { $0.isLetter || $0.isNumber || $0 == "_" ? $0 : "_" })
        if out.first?.isNumber ?? true { out = "_" + out }
        var name = out, n = 2
        while taken.contains(name) { name = "\(out)_\(n)"; n += 1 }
        return name
    }
}
