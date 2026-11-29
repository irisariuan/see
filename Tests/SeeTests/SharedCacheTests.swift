import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools

/// dyld shared cache support. Uses this machine's system cache; skipped when there is none.
@Suite(.serialized) struct SharedCacheTests {
    static let cacheURL = DyldSharedCache.systemCacheURL

    @Test(.enabled(if: cacheURL != nil)) func parsesSystemCache() throws {
        let c = try DyldSharedCache.open()
        #expect(c.images.count > 500)
        #expect(!c.mappings.isEmpty)
        #expect(c.mappings.contains { $0.slideInfoVersion != nil })
        #expect(c.uuid.count == 36)
        // Every listed subcache is mapped and its UUID was verified at open.
        #expect(c.files.count == c.subCaches.count + 1)
        let e = try c.findImage("libsystem_c.dylib")
        #expect(e.path == "/usr/lib/system/libsystem_c.dylib")
        #expect(throws: SeeError.self) { try c.findImage("definitely_not_an_image.dylib") }
    }

    @Test(.enabled(if: cacheURL != nil)) func loadsAndAnalysesLibsystemC() async throws {
        let c = try DyldSharedCache.open()
        let start = Date()
        let (img, report) = try c.loadImageWithReport(try c.findImage("libsystem_c.dylib"))
        let loadTime = Date().timeIntervalSince(start)
        #expect(img.segments.contains { $0.name == "__TEXT" })
        #expect(img.symbols.contains { $0.name == "_abs" })
        #expect(report.resolvedStubs > 100)
        #expect(loadTime < 5)

        // Bytes at the header are a Mach-O magic, read through the synthetic mapping.
        #expect(img.readInteger(UInt32.self, at: img.imageBase) == 0xfeedfacf)

        let ws = Workspace(projectsDirectory: nil)
        let s = try ws.openCacheImage(cachePath: nil, image: "libsystem_c.dylib")
        let st = await ws.waitForAnalysis(s, timeout: 240)
        #expect(st.isComplete)
        let p = s.program
        let abs = try #require(p.resolve("abs"))
        #expect(img.isExecutable(abs))
        // libsystem_c calls strlen as `_platform_strlen` (its undefined symbol) through a stub
        // island entry in another subcache; the stub must be an import stub carrying that name.
        let strlenStub = try #require(p.resolve("_platform_strlen"))
        #expect(!img.segment(containing: strlenStub)!.name.hasPrefix("__TEXT"))
        #expect(p.function(at: strlenStub)?.kind == .importStub)
        #expect(img.imports.first { $0.address == strlenStub }?.library == "/usr/lib/system/libsystem_platform.dylib")
        let strdup = try #require(p.resolve("strdup"))
        let f = try #require(p.function(at: strdup))
        let calleeNames = f.callees.compactMap { p.name(at: $0) }
        #expect(calleeNames.contains("_platform_strlen"), "callees: \(calleeNames)")
        // The stub's target is the address libsystem_platform exports under that name.
        let platform = try c.loadImage(named: "libsystem_platform.dylib")
        let target = try #require(platform.symbols.first { $0.name == "__platform_strlen" }?.address)
        #expect(c.symbolName(at: target)?.name == "__platform_strlen")

        let d = try s.decompiler.decompile(abs)
        #expect(d.text.contains("abs"))
        #expect(!d.text.isEmpty)
        // Reopening the same image returns the same session (stable key).
        let again = try ws.openCacheImage(cachePath: nil, image: "/usr/lib/system/libsystem_c.dylib")
        #expect(again.id == s.id)
    }

    @Test(.enabled(if: cacheURL != nil)) func sharedCacheTools() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let info = try await reg.call("shared_cache_info", arguments: [:])
        #expect((info.structured["images"]?.intValue ?? 0) > 500)
        let list = try await reg.call("list_cache_images", arguments: ["filter": "libsystem_", "limit": 5])
        #expect((list.structured["images"]?.arrayValue?.count ?? 0) == 5)
        let open = try await reg.call("open_binary", arguments: ["cache_image": "libsystem_m.dylib", "wait_seconds": 120])
        #expect(open.structured["binary_id"]?.stringValue != nil)
        #expect(open.structured["cache_image"]?.stringValue == "/usr/lib/system/libsystem_m.dylib")
    }
}
