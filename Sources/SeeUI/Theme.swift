import SwiftUI
import AppKit
import SeeDecompiler

/// Code font and syntax colours, read from `CodeAppearance.shared`. Palette colours are dynamic
/// (each has a light and a dark value), so light/dark mode switches without a reload.
enum Theme {
    static var codeSize: CGFloat { CodeAppearance.shared.nsFont.pointSize }
    static var codeFont: Font { Font(CodeAppearance.shared.nsFont) }
    static var nsCodeFont: NSFont { CodeAppearance.shared.nsFont }
    static var nsCodeFontBold: NSFont { CodeAppearance.shared.nsBoldFont }
    static var palette: CodePalette { CodeAppearance.shared.palette }

    static func nsColor(_ kind: CodeTokenKind) -> NSColor { palette.color(kind) }
    static func color(_ kind: CodeTokenKind) -> Color { Color(nsColor: nsColor(kind)) }

    /// Stable colour per bookmark tag (djb2 hash; Swift's hashValue is seeded per process).
    static func tagColor(_ tag: String) -> Color {
        let palette: [NSColor] = [.systemBlue, .systemGreen, .systemOrange, .systemPink, .systemPurple, .systemTeal, .systemIndigo, .systemBrown, .systemMint, .systemRed]
        let h = tag.utf8.reduce(UInt32(5381)) { ($0 &<< 5) &+ $0 &+ UInt32($1) }
        return Color(nsColor: palette[Int(h % UInt32(palette.count))])
    }

    // Listing colours.
    static var address: NSColor { palette.address }
    static var bytes: NSColor { palette.bytes }
    static var mnemonic: NSColor { palette.mnemonic }
    static var flowMnemonic: NSColor { palette.flowMnemonic }
    static var operand: NSColor { palette.text }
    static var comment: NSColor { palette.listingComment }
    static var symbolRef: NSColor { palette.symbolRef }
    static var functionHeader: NSColor { palette.function }
}

/// The user's code font and colour theme. Observable, so SwiftUI views and the AppKit
/// representables (which read `revision` in `updateNSView`) refresh when a setting changes.
@Observable
final class CodeAppearance {
    static let shared = CodeAppearance()

    static let sizeKey = "codeFontSize"
    static let familyKey = "codeFontFamily"
    static let paletteKey = "codeColorTheme"
    static let sizeRange: ClosedRange<Double> = 9...24

    @ObservationIgnored private let defaults: UserDefaults

    /// Points. Stored under the key the old size-only setting used.
    var fontSize: Double { didSet { defaults.set(fontSize, forKey: Self.sizeKey); fontsChanged() } }
    /// Font family name; empty means the system monospaced font (SF Mono).
    var fontFamily: String { didSet { defaults.set(fontFamily, forKey: Self.familyKey); fontsChanged() } }
    var paletteID: String {
        didSet {
            defaults.set(paletteID, forKey: Self.paletteKey)
            palette = CodePalette.named(paletteID)
            revision += 1
        }
    }

    private(set) var nsFont: NSFont
    private(set) var nsBoldFont: NSFont
    private(set) var palette: CodePalette
    /// Bumped on every change; views compare it to the one they last drew with.
    private(set) var revision = 0

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        let size = defaults.double(forKey: Self.sizeKey).nonZero ?? 12
        let family = defaults.string(forKey: Self.familyKey) ?? ""
        let id = defaults.string(forKey: Self.paletteKey) ?? CodePalette.system.id
        fontSize = size
        fontFamily = family
        paletteID = id
        (nsFont, nsBoldFont) = Self.fonts(family: family, size: size)
        palette = CodePalette.named(id)
    }

    func resetFont() {
        fontFamily = ""
        fontSize = 12
    }

    private func fontsChanged() {
        (nsFont, nsBoldFont) = Self.fonts(family: fontFamily, size: fontSize)
        revision += 1
    }

    /// Regular and semibold faces. A missing family (uninstalled since it was chosen) falls back
    /// to the system monospaced font; a family without a bold face uses the regular one.
    static func fonts(family: String, size: Double) -> (NSFont, NSFont) {
        let s = CGFloat(min(max(size, sizeRange.lowerBound), sizeRange.upperBound))
        let fm = NSFontManager.shared
        if !family.isEmpty, let regular = fm.font(withFamily: family, traits: [], weight: 5, size: s) {
            let bold = fm.font(withFamily: family, traits: .boldFontMask, weight: 9, size: s)
                ?? fm.convert(regular, toHaveTrait: .boldFontMask)
            return (regular, bold)
        }
        return (.monospacedSystemFont(ofSize: s, weight: .regular), .monospacedSystemFont(ofSize: s, weight: .semibold))
    }

    /// Installed fixed-pitch font families, sorted. The views lay text out on a character grid,
    /// so proportional fonts are not offered.
    static let monospacedFamilies: [String] = {
        let fm = NSFontManager.shared
        return fm.availableFontFamilies.filter { family in
            guard !family.hasPrefix("."), let f = fm.font(withFamily: family, traits: [], weight: 5, size: 12) else { return false }
            return f.isFixedPitch || fm.traits(of: f).contains(.fixedPitchFontMask)
        }
        .sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }()
}

/// A set of syntax colours used by pseudocode, disassembly and the graph.
struct CodePalette: Identifiable {
    let id: String
    let name: String
    var keyword, type, function, parameter, global, constant, comment, label, field, error, text: NSColor
    var address, bytes, mnemonic, flowMnemonic, listingComment, symbolRef: NSColor

    func color(_ kind: CodeTokenKind) -> NSColor {
        switch kind {
        case .keyword: keyword
        case .type: type
        case .function: function
        case .variable, .text: text
        case .parameter: parameter
        case .global: global
        case .constant: constant
        case .comment: comment
        case .label: label
        case .field: field
        case .error: error
        }
    }

    static func named(_ id: String) -> CodePalette { all.first { $0.id == id } ?? system }

    static let all: [CodePalette] = [system, dusk, solarized, highContrast, monochrome]

    /// The system's dynamic colours; respects Increase Contrast automatically.
    static let system = CodePalette(
        id: "system", name: "System",
        keyword: .systemPink, type: .systemTeal, function: .systemBlue, parameter: .systemOrange,
        global: .systemGreen, constant: .systemPurple, comment: .secondaryLabelColor, label: .systemBrown,
        field: .systemIndigo, error: .systemRed, text: .labelColor,
        address: .secondaryLabelColor, bytes: .tertiaryLabelColor, mnemonic: .systemBlue,
        flowMnemonic: .systemPurple, listingComment: .systemGreen, symbolRef: .systemOrange)

    /// Soft, low-saturation colours.
    static let dusk = CodePalette(
        id: "dusk", name: "Dusk",
        keyword: dyn(0xA8336B, 0xE882B4), type: dyn(0x2B7A8C, 0x7FCBD9), function: dyn(0x3B5FC0, 0x8FAEF2),
        parameter: dyn(0xB0642A, 0xE8AE7A), global: dyn(0x4E8A3A, 0xA3D08A), constant: dyn(0x7A4FB8, 0xC3A3F0),
        comment: dyn(0x8A8F98, 0x7D838C), label: dyn(0x8C6A3F, 0xCDAE82), field: dyn(0x5560B0, 0xA8B0EE),
        error: dyn(0xC4302B, 0xF2817C), text: dyn(0x2A2D33, 0xD9DCE1),
        address: dyn(0x8A8F98, 0x7D838C), bytes: dyn(0xB0B4BA, 0x5C6168), mnemonic: dyn(0x3B5FC0, 0x8FAEF2),
        flowMnemonic: dyn(0x7A4FB8, 0xC3A3F0), listingComment: dyn(0x4E8A3A, 0xA3D08A), symbolRef: dyn(0xB0642A, 0xE8AE7A))

    /// Ethan Schoonover's Solarized accent colours (base01/base1 for text).
    static let solarized = CodePalette(
        id: "solarized", name: "Solarized",
        keyword: dyn(0x859900, 0x859900), type: dyn(0xB58900, 0xB58900), function: dyn(0x268BD2, 0x268BD2),
        parameter: dyn(0xCB4B16, 0xCB4B16), global: dyn(0x2AA198, 0x2AA198), constant: dyn(0xD33682, 0xD33682),
        comment: dyn(0x93A1A1, 0x586E75), label: dyn(0xB58900, 0xB58900), field: dyn(0x6C71C4, 0x6C71C4),
        error: dyn(0xDC322F, 0xDC322F), text: dyn(0x586E75, 0x93A1A1),
        address: dyn(0x93A1A1, 0x586E75), bytes: dyn(0x93A1A1, 0x586E75), mnemonic: dyn(0x268BD2, 0x268BD2),
        flowMnemonic: dyn(0x6C71C4, 0x6C71C4), listingComment: dyn(0x859900, 0x859900), symbolRef: dyn(0xCB4B16, 0xCB4B16))

    /// Saturated colours with strong contrast against the background.
    static let highContrast = CodePalette(
        id: "high-contrast", name: "High Contrast",
        keyword: dyn(0xB0005A, 0xFF5FAF), type: dyn(0x005F73, 0x3FE0F0), function: dyn(0x0030C0, 0x6FA8FF),
        parameter: dyn(0x9A3A00, 0xFFA04D), global: dyn(0x006B00, 0x5FFF5F), constant: dyn(0x6A00B0, 0xD08AFF),
        comment: dyn(0x5A5A5A, 0xA8A8A8), label: dyn(0x7A4A00, 0xFFD24D), field: dyn(0x3A3AB0, 0xA0A0FF),
        error: dyn(0xD00000, 0xFF4040), text: dyn(0x000000, 0xFFFFFF),
        address: dyn(0x4A4A4A, 0xB8B8B8), bytes: dyn(0x6A6A6A, 0x909090), mnemonic: dyn(0x0030C0, 0x6FA8FF),
        flowMnemonic: dyn(0x6A00B0, 0xD08AFF), listingComment: dyn(0x006B00, 0x5FFF5F), symbolRef: dyn(0x9A3A00, 0xFFA04D))

    /// Greys only; function names stay bold, so structure still reads.
    static let monochrome = CodePalette(
        id: "monochrome", name: "Monochrome",
        keyword: .labelColor, type: .labelColor, function: .labelColor, parameter: .labelColor,
        global: .labelColor, constant: .secondaryLabelColor, comment: .tertiaryLabelColor, label: .secondaryLabelColor,
        field: .labelColor, error: .systemRed, text: .labelColor,
        address: .secondaryLabelColor, bytes: .tertiaryLabelColor, mnemonic: .labelColor,
        flowMnemonic: .labelColor, listingComment: .tertiaryLabelColor, symbolRef: .secondaryLabelColor)

    /// A colour with separate light and dark appearance values (0xRRGGBB).
    static func dyn(_ light: UInt32, _ dark: UInt32) -> NSColor {
        func rgb(_ v: UInt32) -> NSColor {
            NSColor(srgbRed: CGFloat((v >> 16) & 0xFF) / 255, green: CGFloat((v >> 8) & 0xFF) / 255,
                    blue: CGFloat(v & 0xFF) / 255, alpha: 1)
        }
        let l = rgb(light), d = rgb(dark)
        return NSColor(name: nil) { appearance in
            appearance.bestMatch(from: [.aqua, .darkAqua, .accessibilityHighContrastAqua, .accessibilityHighContrastDarkAqua])
                .map { $0 == .darkAqua || $0 == .accessibilityHighContrastDarkAqua } == true ? d : l
        }
    }
}

extension Double {
    var nonZero: Double? { self == 0 ? nil : self }
}

extension FocusedValues {
    @Entry var documentModel: DocumentModel?
}
