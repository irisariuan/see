public import SeeCore
public import SeeLoaders
public import SeeAnalysis
import SeeTypes
import Foundation

/// Runs templates against an open binary and applies results as data definitions.
public enum TemplateBinding {
    /// Where a template's offset 0 is and how its offsets map back to addresses.
    public struct Target: Sendable {
        public var input: TemplateInput
        public var scope: BinaryTemplateInfo.Scope
        /// Address of offset 0 (memory scope).
        public var start: Address?
        let image: LoadedImage

        /// Address of an input offset (nil when that file byte is not mapped).
        public func address(of offset: Int) -> Address? {
            switch scope {
            case .memory: start.map { $0 &+ UInt64(offset) }
            case .file: image.address(ofFileOffset: offset)
            }
        }

        /// Input offset of an address (nil when outside the input).
        public func offset(of address: Address) -> Int? {
            switch scope {
            case .memory:
                guard let start, address >= start, address - start < UInt64(input.size) else { return nil }
                return Int(address - start)
            case .file: return image.fileOffset(of: address)
            }
        }
    }

    /// The raw file (slice) bytes, or memory from `address` to the end of the run of adjacent
    /// memory-map blocks that contains it. Memory reads go through the memory map, so zero-fill
    /// (bss), uninitialised tails and blocks backed by added files or fills are visible; bytes
    /// with no backing read as zeros.
    public static func target(image: LoadedImage, scope: BinaryTemplateInfo.Scope, address: Address?) throws(SeeError) -> Target {
        switch scope {
        case .file:
            let size = image.sliceSize
            let input = TemplateInput(size: size) { off, n in
                guard off >= 0, n >= 0, off + n <= size else { return nil }
                return Array(image.slice[off..<(off + n)])
            }
            return Target(input: input, scope: .file, start: nil, image: image)
        case .memory:
            let start = address ?? image.segments.filter { $0.vmsize > 0 && $0.name != "__PAGEZERO" }.map(\.vmaddr).min() ?? image.imageBase
            let blocks = image.memoryMap.blocks.filter { !$0.isOverlay && $0.size > 0 }.sorted { $0.start < $1.start }
            guard var i = blocks.firstIndex(where: { $0.range.contains(start) }) else {
                throw .invalidArgument(field: "address", message: "\(start.hex) is not in the memory map")
            }
            var end = blocks[i].end
            while i + 1 < blocks.count, blocks[i + 1].start == end { i += 1; end = blocks[i].end }
            let total = Int(min(end - start, 1 << 30))
            let input = TemplateInput(size: total) { off, n in
                guard off >= 0, n >= 0, off + n <= total else { return nil }
                return readMemory(image, start &+ UInt64(off), n)
            }
            return Target(input: input, scope: .memory, start: start, image: image)
        }
    }

    /// Resolve `template` (a bundled/user name) or literal `source`.
    public static func template(named name: String?, source: String?) throws(SeeError) -> BinaryTemplateInfo {
        if let source, !source.isEmpty {
            let scope: BinaryTemplateInfo.Scope = source.contains("@scope memory") ? .memory : .file
            return BinaryTemplateInfo(name: "inline", title: "Inline template", scope: scope, source: source)
        }
        guard let name else { throw .invalidArgument(field: "template", message: "pass template (a name) or source") }
        if name.hasSuffix(".bt"), FileManager.default.fileExists(atPath: (name as NSString).expandingTildeInPath) {
            let path = (name as NSString).expandingTildeInPath
            guard let src = try? String(contentsOfFile: path, encoding: .utf8) else { throw .io("cannot read \(path)") }
            var info = BinaryTemplateInfo(name: (path as NSString).lastPathComponent, title: path,
                                          scope: src.contains("@scope memory") ? .memory : .file, source: src)
            info.directory = URL(fileURLWithPath: path).deletingLastPathComponent()
            return info
        }
        guard let t = BundledTemplates.named(name) else {
            throw .notFound("no template '\(name)' (available: \(BundledTemplates.all().map(\.name).joined(separator: ", ")))")
        }
        return t
    }

    /// `n` bytes at `addr`: mapped bytes where there are some, zeros elsewhere.
    static func readMemory(_ image: LoadedImage, _ addr: Address, _ n: Int) -> [UInt8] {
        if let b = image.bytes(at: addr, count: n) { return Array(b) }
        var out = [UInt8](repeating: 0, count: n)
        var done = 0
        while done < n {
            var k = n - done
            var b = image.bytes(at: addr &+ UInt64(done), count: k)
            while b == nil, k > 1 { k = (k + 1) / 2; b = image.bytes(at: addr &+ UInt64(done), count: k) }
            if let b { for (j, x) in b.enumerated() { out[done + j] = x } }
            done += k
        }
        return out
    }

    /// Run options for `info`: `#include` resolves next to the template file, or in the user
    /// template directory for bundled and inline templates.
    public static func options(for info: BinaryTemplateInfo) -> TemplateOptions {
        TemplateOptions(includeDirectory: info.directory ?? BundledTemplates.userDirectory)
    }

    // MARK: Applying

    public struct ApplyReport: Sendable {
        public var defined = 0
        public var named = 0
        public var skipped: [String] = []
    }

    /// Define every leaf field as data (integers, floats, strings, arrays of primitives) and name
    /// the top-level fields `<prefix>_<field>` where no user name exists. One undoable edit.
    @discardableResult
    public static func apply(_ result: TemplateResult, target: Target, program: Program, namePrefix: String?) -> ApplyReport {
        let d = DataItems.forProgram(program)
        var report = ApplyReport()
        let before = program.history().undo.count
        var anchor: Address?
        var bitUnits = Set<Int>()
        func leaf(_ f: TemplateField, path: String) {
            guard let a = target.address(of: f.offset) else { report.skipped.append("\(path): not mapped"); return }
            // Bitfields share a storage unit: define the unit once, for its first field.
            if f.bits != nil, !bitUnits.insert(f.offset).inserted { return }
            anchor = anchor ?? a
            let type: DataItemType?
            switch f.kind {
            case .integer, .enumeration, .character:
                type = intType(f.size)
            case .float:
                type = f.size == 4 || f.size == 8 ? .value(.float(size: f.size)) : nil
            case .string:
                type = .string(f.type.hasPrefix("wstring") || f.type.hasPrefix("wchar") ? .utf16 : .c, length: f.size)
            case .chars:
                type = .value(.array(.char, count: f.size))
            case .array:
                if f.elementSize > 0, let element = intElement(f.elementSize, float: f.type.hasPrefix("float") || f.type.hasPrefix("double")) {
                    type = .value(.array(element, count: f.size / f.elementSize))
                } else { type = nil }
            case .structure:
                type = nil
            }
            guard let type, f.size > 0 else { report.skipped.append("\(path): \(f.type)"); return }
            do throws(SeeError) {
                try d.define(type, at: a)
                report.defined += 1
            } catch {
                report.skipped.append("\(path): \(error.message)")
            }
        }
        func walk(_ f: TemplateField, path: String) {
            if f.kind == .structure || (f.kind == .array && f.elementSize == 0) {
                for c in f.children { walk(c, path: c.name.hasPrefix("[") ? path + c.name : path + "." + c.name) }
            } else {
                leaf(f, path: path)
            }
        }
        for f in result.fields { walk(f, path: f.name) }
        if let prefix = namePrefix, !prefix.isEmpty {
            for f in result.fields {
                guard let a = target.address(of: f.offset), program.userNames()[a] == nil else { continue }
                let name = sanitize(prefix + "_" + f.name)
                if let existing = program.resolve(name), existing != a { continue }
                program.apply(.rename(a, name))
                report.named += 1
            }
        }
        collapseUndo(program, since: before, anchor: anchor ?? 0)
        return report
    }

    static func intType(_ size: Int) -> DataItemType? {
        switch size {
        case 1: .byte
        case 2: .word
        case 4: .dword
        case 8: .qword
        default: nil
        }
    }

    static func intElement(_ size: Int, float: Bool) -> TypeRef? {
        if float { return size == 4 || size == 8 ? .float(size: size) : nil }
        return [1, 2, 4, 8].contains(size) ? .int(size: size, signed: false) : nil
    }

    static func sanitize(_ s: String) -> String {
        String(s.map { $0.isLetter || $0.isNumber || $0 == "_" ? $0 : "_" }).replacingOccurrences(of: "__", with: "_")
    }

    /// Replace the undo entries pushed since `count` with one batch entry (one Undo reverts them all).
    static func collapseUndo(_ program: Program, since count: Int, anchor: Address) {
        let h = program.history()
        guard h.undo.count > count + 1 else { return }
        let inverses = Array(h.undo[count...])
        guard let payload = try? JSONEncoder().encode(Array(inverses.reversed())) else { return }
        program.restoreHistory(undo: Array(h.undo[..<count]) + [.external(domain: Program.batchEditDomain, address: anchor, payload: payload)],
                               redo: [])
    }

    // MARK: JSON

    /// The field tree as JSON (addresses mapped), cut at `limit` nodes and `depth` levels.
    public static func json(_ result: TemplateResult, target: Target, limit: Int = 5000, depth: Int = 32) -> (JSONValue, Bool) {
        var count = 0
        var truncated = false
        func node(_ f: TemplateField, _ level: Int) -> JSONValue? {
            guard count < limit else { truncated = true; return nil }
            count += 1
            var o: [String: JSONValue] = ["name": .string(f.name), "type": .string(f.type), "kind": .string(f.kind.rawValue),
                                          "offset": .string("0x" + String(f.offset, radix: 16)), "size": .int(Int64(f.size))]
            if let a = target.address(of: f.offset) { o["address"] = .string(a.hex) }
            if let v = f.value { o["value"] = .string(v) }
            if let c = f.comment { o["comment"] = .string(c) }
            if !f.children.isEmpty {
                if level < depth {
                    o["children"] = .array(f.children.compactMap { node($0, level + 1) })
                } else {
                    o["children_omitted"] = .int(Int64(f.children.count))
                    truncated = true
                }
            }
            return .object(o)
        }
        let fields = result.fields.compactMap { node($0, 1) }
        return (.array(fields), truncated)
    }
}
