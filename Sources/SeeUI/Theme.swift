import SwiftUI
import AppKit
import SeeDecompiler

/// Fonts and syntax colours. All colours are dynamic system colours so light/dark, Increase
/// Contrast and the Liquid Glass tint setting are respected automatically.
enum Theme {
    static var codeSize: CGFloat { CGFloat(UserDefaults.standard.double(forKey: "codeFontSize").nonZero ?? 12) }
    static var codeFont: Font { .system(size: codeSize, design: .monospaced) }
    static var nsCodeFont: NSFont { .monospacedSystemFont(ofSize: codeSize, weight: .regular) }
    static var nsCodeFontBold: NSFont { .monospacedSystemFont(ofSize: codeSize, weight: .semibold) }

    static func color(_ kind: CodeTokenKind) -> Color {
        switch kind {
        case .keyword: Color(nsColor: .systemPink)
        case .type: Color(nsColor: .systemTeal)
        case .function: Color(nsColor: .systemBlue)
        case .variable: .primary
        case .parameter: Color(nsColor: .systemOrange)
        case .global: Color(nsColor: .systemGreen)
        case .constant: Color(nsColor: .systemPurple)
        case .comment: .secondary
        case .label: Color(nsColor: .systemBrown)
        case .field: Color(nsColor: .systemIndigo)
        case .error: Color(nsColor: .systemRed)
        case .text: .primary
        }
    }

    /// Stable colour per bookmark tag (djb2 hash; Swift's hashValue is seeded per process).
    static func tagColor(_ tag: String) -> Color {
        let palette: [NSColor] = [.systemBlue, .systemGreen, .systemOrange, .systemPink, .systemPurple, .systemTeal, .systemIndigo, .systemBrown, .systemMint, .systemRed]
        let h = tag.utf8.reduce(UInt32(5381)) { ($0 &<< 5) &+ $0 &+ UInt32($1) }
        return Color(nsColor: palette[Int(h % UInt32(palette.count))])
    }

    static let address = NSColor.secondaryLabelColor
    static let bytes = NSColor.tertiaryLabelColor
    static let mnemonic = NSColor.systemBlue
    static let flowMnemonic = NSColor.systemPurple
    static let operand = NSColor.labelColor
    static let comment = NSColor.systemGreen
    static let symbolRef = NSColor.systemOrange
    static let functionHeader = NSColor.systemBlue
}

extension Double {
    var nonZero: Double? { self == 0 ? nil : self }
}

extension FocusedValues {
    @Entry var documentModel: DocumentModel?
}
