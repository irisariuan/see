import SwiftUI
import AppKit
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeTools

/// Data inspector for the byte at the hex cursor: integers, floats, pointer, strings.
struct HexInspectorPanel: View {
    var model: DocumentModel
    var state: HexViewState
    @AppStorage("hexInspectorBigEndian") private var bigEndian = false

    var body: some View {
        let _ = model.annotationRevision   // patched bytes
        Group {
            if let c = state.cursor {
                ScrollView {
                    content(at: c)
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                ContentUnavailableView("No Byte Selected", systemImage: "cursorarrow.rays",
                                       description: Text("Click a byte to inspect it."))
            }
        }
        .background(Color(nsColor: .windowBackgroundColor).opacity(0.5))
    }

    @ViewBuilder private func content(at c: Address) -> some View {
        let img = model.program.image
        let bytes = img.availableBytes(at: c, count: 256)
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Data Inspector").font(.headline)
                Text(c.hex).font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                let label = model.program.label(for: c)
                if label != c.hex { Text(label).font(.caption).foregroundStyle(.tertiary).lineLimit(1).truncationMode(.middle) }
            }
            Picker("Byte Order", selection: $bigEndian) {
                Text("Little Endian").tag(false)
                Text("Big Endian").tag(true)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            .accessibilityLabel("Byte order")

            if bytes.isEmpty {
                Text(img.isMapped(c) ? "Zero-fill memory (not stored in the file)" : "Unmapped")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                section("Byte") {
                    let b = bytes[0]
                    row("Hex", String(format: "0x%02x", b))
                    let bin = String(b, radix: 2)
                    row("Binary", String(repeating: "0", count: 8 - bin.count) + bin)
                    row("Octal", "0o" + String(b, radix: 8))
                    row("Char", (0x20..<0x7f).contains(b) ? "'\(Character(UnicodeScalar(b)))'" : "—")
                }
                section("Integers") {
                    ForEach(HexDecode.integerRows(bytes), id: \.title) { r in
                        row(r.title, (bigEndian ? r.big : r.little) ?? "—")
                    }
                }
                section("Floating Point") {
                    row("float32", HexDecode.format(HexDecode.float32(bytes, bigEndian: bigEndian)))
                    row("float64", HexDecode.format(HexDecode.float64(bytes, bigEndian: bigEndian)))
                }
                section("Pointer") { pointerRows(at: c, bytes: bytes) }
                section("Text") {
                    row("C string", HexDecode.cString(bytes).map { "\"\($0)\"" } ?? "—", wrap: true)
                    row("UTF-16", HexDecode.utf16String(bytes, bigEndian: bigEndian).map { "\"\($0)\"" } ?? "—", wrap: true)
                }
            }
        }
    }

    @ViewBuilder private func pointerRows(at c: Address, bytes: [UInt8]) -> some View {
        let img = model.program.image
        let ps = img.architecture.pointerSize
        let raw: UInt64? = ps == 8 ? HexDecode.integer(bytes, as: UInt64.self, bigEndian: bigEndian)
                                   : HexDecode.integer(bytes, as: UInt32.self, bigEndian: bigEndian).map(UInt64.init)
        row("Raw", raw.map { "0x" + $0.paddedHex(digits: ps * 2) } ?? "—")
        if let name = img.boundImport(at: c) {
            row("Binds", name, wrap: true)
        } else if let target = img.pointer(at: c), img.isMapped(target) {
            GridRow(alignment: .firstTextBaseline) {
                Text("Target").font(.callout).foregroundStyle(.secondary).frame(width: 62, alignment: .trailing)
                Button(model.program.label(for: target)) { model.go(to: target) }
                    .buttonStyle(.link)
                    .font(.callout.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .help("Go to \(target.hex)")
                    .accessibilityLabel("Go to pointer target \(model.program.label(for: target))")
            }
        } else {
            row("Target", "not in image")
        }
    }

    private func section<Content: View>(_ title: String, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
            Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 3) { content() }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(title)
    }

    private func row(_ label: String, _ value: String, wrap: Bool = false) -> some View {
        GridRow(alignment: .firstTextBaseline) {
            Text(label)
                .font(.callout)
                .foregroundStyle(.secondary)
                .frame(width: 62, alignment: .trailing)
            Text(value)
                .font(.callout.monospaced())
                .monospacedDigit()
                .lineLimit(wrap ? 4 : 1)
                .truncationMode(.tail)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .combine)
    }
}
