import SwiftUI
import AppKit
import SeeCore
import SeeAnalysis
import SeeDecompiler
import SeeTypes
import SeeLoaders

// MARK: - What a force click previews

/// The object a force click previews, and so which preview it gets.
enum PeekTarget: Hashable {
    /// A function entry: a snippet of its pseudocode.
    case function(Address)
    /// A string literal: its value and the bytes around it.
    case string(Address)
    /// Other non-code data (globals, constants pointing into data): its bytes and value.
    case data(Address)
    /// Code that is not a function entry (labels, branch targets): the disassembly around it.
    case code(Address)
    /// A type known to the program's type archive: its declaration.
    case type(String)

    var address: Address? {
        switch self {
        case .function(let a), .string(let a), .data(let a), .code(let a): a
        case .type: nil
        }
    }
}

/// What the classifier needs to know about the program, as closures so it can be tested
/// without loading a binary.
struct PeekFacts {
    var isFunctionStart: (Address) -> Bool
    var isString: (Address) -> Bool
    var isExecutable: (Address) -> Bool
    var isMapped: (Address) -> Bool
    /// The archive's name for a type token's text (`struct foo` → `foo`), nil when unknown.
    var typeName: (String) -> String?
}

extension PeekFacts {
    @MainActor static func of(_ model: DocumentModel) -> PeekFacts {
        let program = model.program
        let image = program.image
        return PeekFacts(isFunctionStart: { program.function(at: $0) != nil },
                         isString: { program.string(at: $0) != nil },
                         isExecutable: image.isExecutable,
                         isMapped: image.isMapped,
                         typeName: { [weak model] in model?.archivedType(named: $0) })
    }
}

enum PeekClassifier {
    /// The preview for an address: function entries show pseudocode, strings their value,
    /// other code its disassembly and everything else its bytes.
    static func classify(address a: Address, facts: PeekFacts) -> PeekTarget {
        if facts.isFunctionStart(a) { return .function(a) }
        if facts.isString(a) { return .string(a) }
        if facts.isExecutable(a) { return .code(a) }
        return .data(a)
    }

    /// The preview for a code token: its target, a known type, or an integer literal that is a
    /// mapped address. Nil when the token names nothing previewable (a function call without a
    /// resolved target is resolved by name by the caller).
    static func classify(token t: CodeToken, facts: PeekFacts) -> PeekTarget? {
        if t.kind == .type, let name = facts.typeName(t.text) { return .type(name) }
        if let a = t.target { return classify(address: a, facts: facts) }
        if t.kind == .constant, let a = literalAddress(t.text), facts.isMapped(a) { return classify(address: a, facts: facts) }
        return nil
    }

    /// The value of an integer literal as written in pseudocode (`0x1000`, `4096`, `0x10UL`,
    /// `(char *)0x1000` is not a literal). Nil for anything else.
    static func literalAddress(_ text: String) -> Address? {
        var s = text.trimmingCharacters(in: .whitespaces)
        while let last = s.last, "uUlL".contains(last) { s.removeLast() }
        guard !s.isEmpty else { return nil }
        if s.hasPrefix("0x") || s.hasPrefix("0X") { return Address(s.dropFirst(2), radix: 16) }
        return Address(s, radix: 10)
    }
}

// MARK: - Pure helpers for the preview bodies

enum PreviewFormat {
    /// Lines of pseudocode a function preview shows.
    static let functionLineLimit = 30
    /// Bytes of hex a data or string preview shows.
    static let hexByteCount = 64

    /// Classic hex dump rows: address, 16 bytes in groups of 8, then printable ASCII.
    static func hexRows(_ bytes: [UInt8], base: Address, perRow: Int = 16) -> [String] {
        stride(from: 0, to: bytes.count, by: perRow).map { start in
            let row = bytes[start..<min(start + perRow, bytes.count)]
            var hex = ""
            for (i, b) in row.enumerated() {
                if i > 0 { hex += i == perRow / 2 ? "  " : " " }
                hex += String(format: "%02x", b)
            }
            let width = perRow * 3 - 1 + 1  // "xx " per byte, minus the trailing space, plus the group gap
            hex = hex.padding(toLength: width, withPad: " ", startingAt: 0)
            let ascii = String(row.map { (0x20..<0x7f).contains($0) ? Character(UnicodeScalar($0)) : "." })
            return "\((base + UInt64(start)).hex)  \(hex)  \(ascii)"
        }
    }

    /// A string value as a C literal body: control characters escaped, like the pseudocode.
    static func escaped(_ s: String) -> String {
        var out = ""
        for c in s.unicodeScalars {
            switch c {
            case "\n": out += "\\n"
            case "\t": out += "\\t"
            case "\r": out += "\\r"
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            default: out.unicodeScalars.append(c)
            }
        }
        return out
    }

    /// The first `limit` lines of `lines` and how many were left out.
    static func head<T>(_ lines: [T], limit: Int) -> (shown: [T], more: Int) {
        (Array(lines.prefix(limit)), max(0, lines.count - limit))
    }

    /// Pseudocode lines as styled text, coloured like the editor.
    @MainActor static func attributed(_ lines: [CodeLine], pretty: (String) -> String) -> AttributedString {
        var out = AttributedString()
        for (i, line) in lines.enumerated() {
            if i > 0 { out += AttributedString("\n") }
            out += AttributedString(String(repeating: " ", count: line.indent))
            for t in line.tokens {
                let text = (t.kind == .function || t.kind == .global) && t.originalText == nil ? pretty(t.text) : t.text
                var piece = AttributedString(text)
                piece.foregroundColor = Color(nsColor: Theme.nsColor(t.kind))
                if t.kind == .function { piece.font = Font(Theme.nsCodeFontBold) }
                out += piece
            }
        }
        return out
    }
}

// MARK: - The preview popover

/// Force-click preview of a code object: a pseudocode snippet for a function, the value and
/// bytes of a string or global, the declaration of a type, and the disassembly around other
/// code. "Go to" navigates the way ⌘-click does.
struct ObjectPreview: View {
    var model: DocumentModel
    var target: PeekTarget
    var close: (() -> Void)?
    @Environment(\.dismiss) private var dismiss

    private func done() { if let close { close() } else { dismiss() } }

    var body: some View {
        switch target {
        case .code(let a):
            ReferencePreview(model: model, address: a, close: close)
        default:
            VStack(alignment: .leading, spacing: 8) {
                header
                Divider()
                content
                if let a = target.address { PeekReferencesFooter(model: model, address: a, close: done) }
            }
            .padding(12)
            .frame(minWidth: 380, maxWidth: 640, alignment: .leading)
        }
    }

    private var title: String {
        switch target {
        case .type(let name): return name
        default: return model.prettyName(model.program.label(for: target.address ?? 0))
        }
    }

    private var kindLabel: (String, String) {
        switch target {
        case .function: ("Function", "function")
        case .string: ("String", "text.quote")
        case .data: ("Data", "square.grid.3x3")
        case .code: ("Code", "chevron.left.forwardslash.chevron.right")
        case .type: ("Type", "cube")
        }
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: kindLabel.1).foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.headline).lineLimit(1).truncationMode(.middle)
                HStack(spacing: 6) {
                    Text(kindLabel.0)
                    if let a = target.address { Text(a.hex).monospaced() }
                    if let a = target.address, let s = model.program.image.section(containing: a) { Text(s.fullName) }
                }
                .font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: 12)
            Button(goTitle) { go() }
                .controlSize(.small)
                .keyboardShortcut(.defaultAction)
        }
    }

    private var goTitle: String {
        if case .type = target { return "Open Type" }
        return "Go to"
    }

    private func go() {
        switch target {
        case .type(let name): model.inspectType(named: name)
        default: if let a = target.address { model.go(to: a) }
        }
        done()
    }

    @ViewBuilder private var content: some View {
        switch target {
        case .function(let a): FunctionSnippet(model: model, address: a)
        case .string(let a): StringSnippet(model: model, address: a)
        case .data(let a): DataSnippet(model: model, address: a)
        case .type(let name): TypeSnippet(model: model, name: name)
        case .code: EmptyView()
        }
    }
}

/// A scrollable monospaced block, sized to its content up to `maxHeight`.
private struct CodeBlock<Content: View>: View {
    var maxHeight: CGFloat = 360
    @ViewBuilder var content: Content

    var body: some View {
        ScrollView([.vertical, .horizontal]) {
            content
                .font(Font(Theme.nsCodeFont))
                .textSelection(.enabled)
                .fixedSize()
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
        }
        .frame(maxHeight: maxHeight)
        .fixedSize(horizontal: false, vertical: true)
        .background(Color(nsColor: .textBackgroundColor).opacity(0.6), in: RoundedRectangle(cornerRadius: 6))
        .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Color(nsColor: .separatorColor), lineWidth: 0.5))
    }
}

private struct FunctionSnippet: View {
    var model: DocumentModel
    var address: Address
    @State private var result: Result<DecompiledFunction, SeeError>?

    var body: some View {
        switch result {
        case nil:
            ProgressView("Decompiling…").controlSize(.small).frame(maxWidth: .infinity, minHeight: 60)
                .task(id: address) { await load() }
        case .success(let d)?:
            let head = PreviewFormat.head(d.lines, limit: PreviewFormat.functionLineLimit)
            CodeBlock { Text(PreviewFormat.attributed(head.shown, pretty: model.prettyName)) }
            if head.more > 0 {
                Text("\(head.more) more lines").font(.caption).foregroundStyle(.secondary)
            }
        case .failure(let e)?:
            Text(e.description).font(.callout).foregroundStyle(.secondary)
            ReferencePreviewLines(model: model, address: address)
        }
    }

    private func load() async {
        let dec = model.session.decompiler
        if let hit = dec.cached(address) { result = .success(hit); return }
        guard model.program.function(at: address)?.kind == .normal else {
            result = .failure(SeeError.unsupported("No body to decompile (import stub or thunk)."))
            return
        }
        do throws(SeeError) {
            result = .success(try await EngineAsync.decompile(dec, address, options: DecompileOptions(priority: .interactive)))
        } catch {
            if !Task.isCancelled { result = .failure(error) }
        }
    }
}

private struct StringSnippet: View {
    var model: DocumentModel
    var address: Address

    var body: some View {
        if let s = model.program.string(at: address) {
            CodeBlock(maxHeight: 160) {
                Text("\"" + PreviewFormat.escaped(s.value) + "\"").foregroundStyle(Color(nsColor: Theme.nsColor(.constant)))
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(width: 440, alignment: .leading)
            }
            Text("\(s.encoding.rawValue.uppercased()) · \(s.length) bytes").font(.caption).foregroundStyle(.secondary)
        }
        HexBlock(model: model, address: address)
    }
}

private struct DataSnippet: View {
    var model: DocumentModel
    var address: Address

    var body: some View {
        if let p = pointee {
            HStack(spacing: 6) {
                Text("Points to").foregroundStyle(.secondary)
                Button(model.prettyName(model.program.label(for: p))) { model.go(to: p) }
                    .buttonStyle(.link)
                Text(p.hex).monospaced().foregroundStyle(.tertiary)
            }
            .font(.callout)
        }
        HexBlock(model: model, address: address)
    }

    /// The pointer-sized value at `address`, when it is itself a mapped address.
    private var pointee: Address? {
        let image = model.program.image
        let size = image.architecture.pointerSize
        guard let raw = image.bytes(at: address, count: size) else { return nil }
        let value: Address = size == 8 ? raw.loadUnaligned(as: UInt64.self) : Address(raw.loadUnaligned(as: UInt32.self))
        return value != 0 && image.isMapped(value) ? value : nil
    }
}

private struct HexBlock: View {
    var model: DocumentModel
    var address: Address

    var body: some View {
        let bytes = Self.read(model.program.image, at: address, count: PreviewFormat.hexByteCount)
        if bytes.isEmpty {
            Text("No file bytes at \(address.hex) (zero-fill or unmapped)").font(.callout).foregroundStyle(.secondary)
        } else {
            CodeBlock(maxHeight: 140) {
                Text(PreviewFormat.hexRows(bytes, base: address).joined(separator: "\n"))
            }
        }
    }

    /// Up to `count` file-backed bytes, fewer at the end of a segment.
    static func read(_ image: LoadedImage, at address: Address, count: Int) -> [UInt8] {
        guard let seg = image.segment(containing: address), address - seg.vmaddr < seg.fileSize else { return [] }
        let n = Int(min(UInt64(count), seg.fileSize - (address - seg.vmaddr)))
        return image.bytes(at: address, count: n).map { Array($0) } ?? []
    }
}

private struct TypeSnippet: View {
    var model: DocumentModel
    var name: String

    var body: some View {
        if let decl = TypeArchive.forProgram(model.program).cDeclaration(of: name) {
            CodeBlock { Text(decl) }
        } else {
            Text("No declaration for \(name)").foregroundStyle(.secondary)
        }
    }
}

/// The disassembly lines of `ReferencePreview` without its header and footer.
private struct ReferencePreviewLines: View {
    var model: DocumentModel
    var address: Address
    @State private var lines: [ReferencePreview.Line]?

    var body: some View {
        Group {
            if let lines, !lines.isEmpty {
                CodeBlock(maxHeight: 200) {
                    Text(lines.map { "\($0.address.hex)  \($0.text)" }.joined(separator: "\n"))
                }
            } else if lines == nil {
                ProgressView().controlSize(.small).frame(maxWidth: .infinity)
            }
        }
        .task(id: address) { lines = await ReferencePreview.load(model: model, around: address) }
    }
}
