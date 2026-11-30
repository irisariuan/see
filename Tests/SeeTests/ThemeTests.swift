import Testing
import AppKit
@testable import SeeUI

@MainActor
struct ThemeTests {
    private func freshDefaults() -> UserDefaults {
        let name = "ThemeTests-\(UUID().uuidString)"
        let d = UserDefaults(suiteName: name)!
        d.removePersistentDomain(forName: name)
        return d
    }

    @Test func defaultsToSystemMonoAndSystemPalette() {
        let a = CodeAppearance(defaults: freshDefaults())
        #expect(a.fontSize == 12)
        #expect(a.fontFamily.isEmpty)
        #expect(a.palette.id == CodePalette.system.id)
        #expect(a.nsFont.isFixedPitch)
    }

    @Test func settingsPersistAndBumpRevision() {
        let d = freshDefaults()
        let a = CodeAppearance(defaults: d)
        let r0 = a.revision
        a.fontSize = 15
        a.paletteID = "solarized"
        #expect(a.revision == r0 + 2)
        #expect(a.nsFont.pointSize == 15)
        #expect(a.palette.id == "solarized")
        let b = CodeAppearance(defaults: d)
        #expect(b.fontSize == 15)
        #expect(b.palette.id == "solarized")
    }

    @Test func missingFamilyFallsBackToSystemMono() {
        let (regular, bold) = CodeAppearance.fonts(family: "No Such Font Family 123", size: 13)
        #expect(regular.pointSize == 13)
        #expect(regular.isFixedPitch)
        #expect(bold.pointSize == 13)
    }

    @Test func sizeIsClamped() {
        #expect(CodeAppearance.fonts(family: "", size: 200).0.pointSize == CGFloat(CodeAppearance.sizeRange.upperBound))
        #expect(CodeAppearance.fonts(family: "", size: 1).0.pointSize == CGFloat(CodeAppearance.sizeRange.lowerBound))
    }

    @Test func unknownPaletteFallsBackAndIDsAreUnique() {
        #expect(CodePalette.named("nope").id == CodePalette.system.id)
        #expect(Set(CodePalette.all.map(\.id)).count == CodePalette.all.count)
    }

    @Test func monospacedFamiliesAreFixedPitch() {
        #expect(CodeAppearance.monospacedFamilies.contains("Menlo"))
        #expect(!CodeAppearance.monospacedFamilies.contains("Helvetica"))
    }

    @Test func dynamicColorsDifferBetweenLightAndDark() {
        let c = CodePalette.dusk.keyword
        func resolved(_ name: NSAppearance.Name) -> NSColor {
            var out = NSColor.clear
            NSAppearance(named: name)!.performAsCurrentDrawingAppearance { out = c.usingColorSpace(.sRGB)! }
            return out
        }
        #expect(resolved(.aqua) != resolved(.darkAqua))
    }
}
