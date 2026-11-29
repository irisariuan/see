import SwiftUI
import SeeCore
import SeeLoaders

/// Hex + ASCII view over a 64 KiB window around the selection (windowing keeps it instant on
/// very large segments).
struct HexView: View {
    @Bindable var model: DocumentModel
    private let window: UInt64 = 64 * 1024

    var body: some View {
        if let sel = model.selection, let seg = model.program.image.segment(containing: sel) {
            let start = max(seg.vmaddr, (sel & ~0xf) > window / 2 ? (sel & ~0xf) - window / 2 : seg.vmaddr) & ~0xf
            let end = min(seg.vmaddr + seg.vmsize, start + window)
            let rows = Array(stride(from: start, to: end, by: 16))
            ScrollViewReader { proxy in
                ScrollView([.vertical, .horizontal]) {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        Text("\(seg.name)  \(seg.vmaddr.hex)–\((seg.vmaddr + seg.vmsize).hex)  \(seg.protection.description)")
                            .font(.callout).foregroundStyle(.secondary).padding(8)
                        ForEach(rows, id: \.self) { row in
                            HexRow(model: model, row: row, selected: sel)
                                .id(row)
                        }
                    }
                    .textSelection(.enabled)
                }
                .onAppear { proxy.scrollTo(sel & ~0xf, anchor: .center) }
                .onChange(of: sel) { _, s in proxy.scrollTo(s & ~0xf, anchor: .center) }
            }
        } else {
            ContentUnavailableView("No Data", systemImage: "number", description: Text("Select a mapped address."))
        }
    }
}

struct HexRow: View {
    var model: DocumentModel
    var row: Address
    var selected: Address

    var body: some View {
        let bytes = model.program.image.bytes(at: row, count: 16).map(Array.init) ?? []
        var s = AttributedString(row.paddedHex(digits: 9) + "  ")
        s.foregroundColor = .secondary
        for i in 0..<16 {
            var b = AttributedString(i < bytes.count ? String(format: "%02x ", bytes[i]) : "   ")
            if row + UInt64(i) == selected { b.backgroundColor = Color.accentColor.opacity(0.3) }
            if i == 7 { b += AttributedString(" ") }
            s += b
        }
        var ascii = AttributedString(" " + String(bytes.map { (0x20..<0x7f).contains($0) ? Character(UnicodeScalar($0)) : "." }))
        ascii.foregroundColor = .secondary
        s += ascii
        return Text(s).font(Theme.codeFont).padding(.horizontal, 10)
            .contentShape(Rectangle())
            .onTapGesture { model.go(to: row, origin: .history) }
    }
}
