import SwiftUI
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeTypes
import SeeTools

/// Where the address sits in the file: segment, permissions, file offset, and its offset into
/// the enclosing function and section.
struct PlacementRows: View {
    var model: DocumentModel
    var address: Address

    var body: some View {
        let p = model.program
        let img = p.image
        if let seg = img.segment(containing: address) {
            LabeledContent("Segment") {
                HStack(spacing: 6) {
                    Text(seg.name.isEmpty ? "—" : seg.name)
                    Text(seg.protection.description).font(.callout.monospaced()).foregroundStyle(.secondary)
                        .help("Memory protection: read, write, execute")
                }
            }
        }
        if let s = img.section(containing: address), address > s.address {
            LabeledContent("Section Offset") { mono("+0x" + String(address - s.address, radix: 16)) }
        }
        LabeledContent("File Offset") {
            if let off = img.fileOffset(of: address) {
                mono("0x" + String(off, radix: 16))
            } else {
                Text(img.isMapped(address) ? "not in file (zero-fill)" : "unmapped").foregroundStyle(.secondary)
            }
        }
    }

    private func mono(_ s: String) -> some View { Text(s).font(.body.monospaced()).textSelection(.enabled) }
}

/// The function containing the address: its signature, kind, extent, and who calls it and
/// whom it calls (each a link).
struct FunctionInspectorSection: View {
    var model: DocumentModel
    var function: FunctionInfo
    var address: Address
    @State private var showAllCallers = false
    @State private var showAllCallees = false

    static let shortList = 6

    var body: some View {
        let p = model.program
        let f = function
        let archive = TypeArchive.forProgram(p)
        let name = p.name(at: f.address) ?? f.address.hex
        Section("Function") {
            LabeledContent("Name") {
                Button(model.prettyName(name)) { model.go(to: f.address) }.buttonStyle(.link)
                    .lineLimit(1).truncationMode(.middle)
            }
            if address != f.address {
                LabeledContent("Position") {
                    Text("\(model.prettyName(name))+0x\(String(address - f.address, radix: 16))")
                        .font(.callout.monospaced()).textSelection(.enabled).lineLimit(1).truncationMode(.head)
                }
            }
            if let proto = archive.signature(at: f.address) {
                Text(CRender.prototype(proto, name: model.prettyName(name), resolver: archive))
                    .font(.callout.monospaced()).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            LabeledContent("Kind", value: kind(f))
            LabeledContent("Range") {
                Text("\(f.lowAddress.hex)–\(f.highAddress.hex)").font(.callout.monospaced()).textSelection(.enabled)
            }
            LabeledContent("Size", value: "\(f.byteSize) bytes · \(f.instructionCount) instructions · \(f.blocks.count) blocks")
            let flags = [f.isNoReturn ? "no return" : nil, f.hasIndirectJumps ? "indirect jumps" : nil].compactMap { $0 }
            if !flags.isEmpty { LabeledContent("Flags", value: flags.joined(separator: " · ")) }
            links("Callers", p.callers(of: f.address), expanded: $showAllCallers)
            links("Callees", Array(Set(f.callees)).sorted(), expanded: $showAllCallees)
        }
    }

    private func kind(_ f: FunctionInfo) -> String {
        switch f.kind {
        case .normal: "Function"
        case .thunk: "Thunk"
        case .importStub: "Import stub" + (f.importName.map { " → \($0)" } ?? "")
        }
    }

    @ViewBuilder
    private func links(_ title: String, _ targets: [Address], expanded: Binding<Bool>) -> some View {
        let p = model.program
        LabeledContent("\(title) (\(targets.count))") {
            if targets.isEmpty {
                Text("none").foregroundStyle(.secondary)
            } else {
                VStack(alignment: .trailing, spacing: 2) {
                    let shown = expanded.wrappedValue ? targets : Array(targets.prefix(Self.shortList))
                    ForEach(shown, id: \.self) { t in
                        Button(model.prettyName(p.name(at: t) ?? t.hex)) { model.go(to: t) }
                            .buttonStyle(.link).lineLimit(1).truncationMode(.middle)
                            .help(t.hex)
                    }
                    if targets.count > Self.shortList {
                        Button(expanded.wrappedValue ? "Show Fewer" : "Show All \(targets.count)") {
                            withAnimation(.snappy) { expanded.wrappedValue.toggle() }
                        }
                        .buttonStyle(.link).font(.caption)
                    }
                }
            }
        }
    }
}

/// What the bytes at the address are: a defined data item or global, a string, and the raw
/// value read as an integer and as a pointer.
struct DataInspectorSection: View {
    var model: DocumentModel
    var address: Address
    var isCode: Bool

    var body: some View {
        let p = model.program
        let img = p.image
        let items = DataItems.forProgram(p)
        let archive = TypeArchive.forProgram(p)
        let item = items.item(containing: address)
        let global = archive.globalType(at: item?.address ?? address)
        let string = Self.string(containing: address, in: p)
        let ps = max(1, img.architecture.pointerSize)
        let bytes = img.availableBytes(at: address, count: 8)
        let big = img.architecture.isBigEndian
        let pointer = img.pointer(at: address).flatMap { img.isMapped($0) ? $0 : nil }
        let bound = img.boundImport(at: address)
        // Code is covered by the Instruction section; show values for code only when they point somewhere.
        if !isCode || item != nil || bound != nil {
            Section("Data") {
                if let item {
                    LabeledContent("Type", value: items.describe(item.type))
                    LabeledContent("Item") {
                        Text(item.address == address
                             ? "\(item.size) bytes"
                             : "\(item.address.hex) +0x\(String(address - item.address, radix: 16)) of \(item.size) bytes")
                            .font(.callout.monospaced()).textSelection(.enabled)
                    }
                }
                if let global {
                    Text(CRender.declaration(global.type, name: global.name ?? p.label(for: item?.address ?? address), resolver: archive) + ";")
                        .font(.callout.monospaced()).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let string {
                    LabeledContent("String", value: "\(string.encoding.rawValue) · \(string.length) bytes")
                    Text("\"\(string.value)\"").font(.callout.monospaced()).textSelection(.enabled).lineLimit(6)
                }
                if let bound {
                    LabeledContent("Binds", value: bound)
                } else if let pointer {
                    LabeledContent("Points To") {
                        Button(model.prettyName(p.label(for: pointer))) { model.go(to: pointer) }
                            .buttonStyle(.link).lineLimit(1).truncationMode(.middle).help(pointer.hex)
                    }
                }
                if bytes.isEmpty {
                    Text(img.isMapped(address) ? "Zero-fill memory" : "Unmapped").foregroundStyle(.secondary)
                } else if string == nil {
                    valueRow("u8", bytes, as: UInt8.self, big: big)
                    if bytes.count >= 2 { valueRow("u16", bytes, as: UInt16.self, big: big) }
                    if bytes.count >= 4 { valueRow("u32", bytes, as: UInt32.self, big: big) }
                    if bytes.count >= 8 && ps >= 8 { valueRow("u64", bytes, as: UInt64.self, big: big) }
                }
            }
        }
    }

    /// The string literal the address falls in: its start, or up to 255 bytes into it.
    static func string(containing address: Address, in p: Program) -> StringLiteral? {
        for back in 0..<UInt64(256) where back <= address {
            if let s = p.string(at: address - back) {
                return back < UInt64(max(1, s.length)) ? s : nil
            }
        }
        return nil
    }

    @ViewBuilder
    private func valueRow<T: FixedWidthInteger>(_ title: String, _ bytes: [UInt8], as t: T.Type, big: Bool) -> some View {
        if let v = HexDecode.integer(bytes, as: t, bigEndian: big) {
            LabeledContent(title) {
                // Decimal too while it fits on the line.
                Text("0x" + String(v, radix: 16) + (T.bitWidth <= 32 ? "  " + String(v) : ""))
                    .font(.callout.monospaced()).textSelection(.enabled).lineLimit(1)
                    .help("\(v) (\(big ? "big" : "little") endian)")
            }
        }
    }
}
