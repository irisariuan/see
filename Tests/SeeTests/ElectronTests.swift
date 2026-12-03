import Testing
import Foundation
import CryptoKit
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeTools
@testable import SeeUI

// Electron: a synthetic ASAR written here (Pickle header + JSON index, packed, unpacked and
// linked files, integrity hashes), a fake .app bundle around it (Info.plist with
// ElectronAsarIntegrity, an "Electron Framework" binary carrying the fuse wire and version
// strings) and a native addon compiled with clang (skipped when clang is missing).

enum ASARFixture {
    struct File {
        var path: String
        var bytes: [UInt8]
        var unpacked = false
        var executable = false
        var integrity = false
    }

    static func sha(_ b: [UInt8]) -> String { SHA256.hash(data: b).map { String(format: "%02x", $0) }.joined() }

    static func u32(_ v: Int) -> [UInt8] { withUnsafeBytes(of: UInt32(v).littleEndian, Array.init) }

    /// Writes `<url>` (and `<url>.unpacked/` for unpacked files). Returns the header JSON string.
    @discardableResult
    static func write(_ files: [File], links: [String: String] = [:], to url: URL) throws -> String {
        var tree: [String: Any] = [:]
        var data: [UInt8] = []
        func insert(_ path: String, _ node: [String: Any]) {
            let parts = path.split(separator: "/").map(String.init)
            func go(_ dict: inout [String: Any], _ i: Int) {
                if i == parts.count - 1 { dict[parts[i]] = node; return }
                var dir = dict[parts[i]] as? [String: Any] ?? ["files": [String: Any]()]
                var sub = dir["files"] as! [String: Any]
                go(&sub, i + 1)
                dir["files"] = sub
                dict[parts[i]] = dir
            }
            go(&tree, 0)
        }
        let fm = FileManager.default
        for f in files {
            var node: [String: Any] = ["size": f.bytes.count]
            if f.unpacked {
                node["unpacked"] = true
                let u = URL(fileURLWithPath: url.path + ".unpacked").appendingPathComponent(f.path)
                try fm.createDirectory(at: u.deletingLastPathComponent(), withIntermediateDirectories: true)
                try Data(f.bytes).write(to: u)
            } else {
                node["offset"] = String(data.count)
                data += f.bytes
            }
            if f.executable { node["executable"] = true }
            if f.integrity {
                node["integrity"] = ["algorithm": "SHA256", "hash": sha(f.bytes), "blockSize": 16, "blocks": stride(from: 0, to: max(f.bytes.count, 1), by: 16).map {
                    sha(Array(f.bytes[$0..<min($0 + 16, f.bytes.count)]))
                }] as [String: Any]
            }
            insert(f.path, node)
        }
        for (p, target) in links { insert(p, ["link": target]) }
        let json = try JSONSerialization.data(withJSONObject: ["files": tree], options: [.sortedKeys])
        let L = json.count
        let padded = (L + 3) & ~3
        let payload = 4 + padded
        let headerBuf = u32(payload) + u32(L) + [UInt8](json) + [UInt8](repeating: 0, count: padded - L)
        let out = u32(4) + u32(headerBuf.count) + headerBuf + data
        try Data(out).write(to: url)
        return String(decoding: json, as: UTF8.self)
    }

    static let mainJS = """
    const { app, BrowserWindow } = require('electron')
    const path = require('path')
    function createWindow () {
      const win = new BrowserWindow({
        width: 800,
        webPreferences: {
          preload: path.join(__dirname, 'preload.js'),
          nodeIntegration: true,
          contextIsolation: false,
          sandbox: false
        }
      })
      if (process.env.ELECTRON_RUN_AS_NODE) {}
    }
    app.whenReady().then(createWindow)
    """
    static let preloadJS = "const{contextBridge:c}=require('electron');c.exposeInMainWorld('api',{ping:()=>1});"
    static let minifiedJS = "let w=new e.BrowserWindow({webPreferences:{webSecurity:!1,contextIsolation:!0}});"
    static let packageJSON = #"{"name":"demo-app","productName":"Demo","version":"1.2.3","main":"main.js","dependencies":{"left-pad":"^1.3.0"},"devDependencies":{"electron":"^30.0.0"}}"#

    static func dir(_ name: String) -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("see-electron-\(ProcessInfo.processInfo.processIdentifier)-\(name)")
        try? FileManager.default.removeItem(at: d)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    static func baseFiles(addon: [UInt8]? = nil) -> [File] {
        var f: [File] = [
            File(path: "package.json", bytes: Array(packageJSON.utf8)),
            File(path: "main.js", bytes: Array(mainJS.utf8), integrity: true),
            File(path: "preload.js", bytes: Array(preloadJS.utf8)),
            File(path: "dist/bundle.min.js", bytes: Array(minifiedJS.utf8)),
            File(path: "node_modules/left-pad/index.js", bytes: Array("module.exports=()=>{nodeIntegration: true}".utf8)),
            File(path: "assets/logo.bin", bytes: [0, 1, 2, 3, 0xff], unpacked: true),
            File(path: "bin/tool.sh", bytes: Array("#!/bin/sh\necho hi\n".utf8), executable: true),
        ]
        if let addon { f.append(File(path: "node_modules/native/build/Release/native.node", bytes: addon, unpacked: true)) }
        return f
    }

    /// A fake Electron framework binary: padding, version strings and a fuse wire.
    static func frameworkBytes(fuses: String) -> [UInt8] {
        var b = [UInt8](repeating: 0x90, count: 4096)
        b += Array("Mozilla/5.0 Chrome/124.0.6367.243 Electron/30.1.2 node/v20.14.0\0".utf8)
        b += [UInt8](repeating: 0, count: 100)
        b += ElectronFuses.sentinel + [1, UInt8(fuses.count)] + Array(fuses.utf8)
        b += [UInt8](repeating: 0, count: 64)
        return b
    }

    /// Demo.app with app.asar, Info.plist integrity record and framework binary.
    static func bundle(_ name: String, fuses: String = "1001001r1", goodHash: Bool = true, addon: [UInt8]? = nil) throws -> URL {
        let app = dir(name).appendingPathComponent("Demo.app")
        let contents = app.appendingPathComponent("Contents")
        let res = contents.appendingPathComponent("Resources")
        let fw = contents.appendingPathComponent("Frameworks/Electron Framework.framework/Versions/A")
        try FileManager.default.createDirectory(at: res, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: fw.appendingPathComponent("Resources"), withIntermediateDirectories: true)
        let json = try write(baseFiles(addon: addon), links: ["latest.js": "main.js"], to: res.appendingPathComponent("app.asar"))
        let plist: [String: Any] = [
            "CFBundleIdentifier": "com.example.demo", "CFBundleName": "Demo", "CFBundleShortVersionString": "1.2.3", "CFBundleExecutable": "Demo",
            "ElectronAsarIntegrity": ["Resources/app.asar": ["algorithm": "SHA256", "hash": goodHash ? sha(Array(json.utf8)) : String(repeating: "0", count: 64)]],
        ]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: contents.appendingPathComponent("Info.plist"))
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleVersion": "30.1.2"], format: .xml, options: 0)
            .write(to: fw.appendingPathComponent("Resources/Info.plist"))
        try Data(frameworkBytes(fuses: fuses)).write(to: fw.appendingPathComponent("Electron Framework"))
        return app
    }

    /// A dylib compiled with clang, or nil.
    static func compiledAddon() -> [UInt8]? {
        let d = dir("addon")
        let src = d.appendingPathComponent("a.c"), out = d.appendingPathComponent("native.node")
        try? "int napi_register_module_v1(void) { return 42; }\n".write(to: src, atomically: true, encoding: .utf8)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang", "-shared", "-o", out.path, src.path]
        p.standardError = FileHandle.nullDevice
        p.standardOutput = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        p.waitUntilExit()
        guard p.terminationStatus == 0, let d = FileManager.default.contents(atPath: out.path) else { return nil }
        return [UInt8](d)
    }
}

@Suite struct ElectronTests {
    // MARK: ASAR

    @Test func asarReadsPackedUnpackedAndLinks() throws {
        let url = ASARFixture.dir("asar").appendingPathComponent("app.asar")
        let json = try ASARFixture.write(ASARFixture.baseFiles(), links: ["latest.js": "main.js"], to: url)
        let file = try MappedFile(url: url)
        #expect(ASARArchive.isASAR(file.bytes))
        #expect(Loader.detectFormat(file.bytes) == "asar")
        #expect(Containers.kind(of: file.bytes) == .asar)
        let a = try ASARArchive(file: file)
        #expect(a.headerJSON == json)
        #expect(a.files.count == 7)
        #expect(a.entry("dist")?.kind == .directory)
        #expect(a.children(of: "").map(\.name).contains("node_modules"))
        #expect(try a.text(of: "main.js") == ASARFixture.mainJS)
        #expect(try a.text(of: "/latest.js") == ASARFixture.mainJS)
        #expect(try a.contents(of: "assets/logo.bin") == [0, 1, 2, 3, 0xff])
        #expect(a.entry("bin/tool.sh")?.executable == true)
        #expect(a.headerHash == ASARFixture.sha(Array(json.utf8)))
        #expect(try a.verifyIntegrity(of: "main.js")?.ok == true)
        #expect(try a.verifyIntegrity(of: "preload.js") == nil)
        #expect(throws: SeeError.self) { try a.contents(of: "missing.js") }

        let out = ASARFixture.dir("extract")
        let written = try a.extract(to: out, paths: ["dist", "assets/logo.bin"])
        #expect(Set(written) == ["dist/bundle.min.js", "assets/logo.bin"])
        #expect(FileManager.default.contents(atPath: out.appendingPathComponent("dist/bundle.min.js").path) == Data(ASARFixture.minifiedJS.utf8))
    }

    @Test func asarDetectsTamperedFile() throws {
        let url = ASARFixture.dir("tamper").appendingPathComponent("app.asar")
        try ASARFixture.write(ASARFixture.baseFiles(), to: url)
        var bytes = [UInt8](try Data(contentsOf: url))
        let a0 = try ASARArchive(url: url)
        let off = a0.dataOffset + a0.entry("main.js")!.offset! + 10
        bytes[off] ^= 0x20
        try Data(bytes).write(to: url)
        let a = try ASARArchive(url: url)
        let r = try #require(try a.verifyIntegrity(of: "main.js"))
        #expect(!r.ok)
    }

    @Test func asarRejectsGarbage() {
        let junk: [UInt8] = [4, 0, 0, 0, 0xff, 0xff, 0, 0] + [UInt8](repeating: 0, count: 32)
        junk.withUnsafeBytes { #expect(!ASARArchive.isASAR($0)) }
    }

    // MARK: Fuses

    @Test func fuseWire() {
        let b = ASARFixture.frameworkBytes(fuses: "1001001r1")
        let w = b.withUnsafeBytes { ElectronFuses.read($0) }
        #expect(w?.version == 1)
        #expect(w?.fuses.count == 9)
        #expect(w?.state("RunAsNode") == .enabled)
        #expect(w?.state("EnableCookieEncryption") == .disabled)
        #expect(w?.state("EnableEmbeddedAsarIntegrityValidation") == .disabled)
        #expect(w?.state("OnlyLoadAppFromAsar") == .disabled)
        #expect(w?.state("GrantFileProtocolExtraPrivileges") == .removed)
        #expect(w?.state("WasmTrapHandlers") == .enabled)
        [UInt8](repeating: 1, count: 100).withUnsafeBytes { #expect(ElectronFuses.read($0) == nil) }
    }

    // MARK: App

    @Test func appBundleReport() throws {
        let app = try ElectronApp(url: try ASARFixture.bundle("bundle"))
        #expect(app.layout == .macBundle)
        #expect(app.infoPlist?.identifier == "com.example.demo")
        let v = app.versions()
        #expect(v.electron == "30.1.2")
        #expect(v.chromium == "124.0.6367.243")
        #expect(v.node == "20.14.0")
        #expect(app.packageInfo()?.main == "main.js")
        #expect(app.packageInfo()?.dependencies["left-pad"] == "^1.3.0")
        #expect(app.mainEntry() == "main.js")
        #expect(app.jsFiles() == ["dist/bundle.min.js", "latest.js", "main.js", "preload.js"].filter { app.filePaths().contains($0) })

        let r = app.report()
        #expect(r.integrity?.matches == true)
        #expect(r.integrity?.filesChecked == 1)
        #expect(r.fuses?.state("RunAsNode") == .enabled)
        let scan = r.scan
        #expect(scan.browserWindows.count == 2)
        #expect(scan.preloads.first?.scripts == ["preload.js"])
        #expect(scan.preloads.first?.resolved == ["preload.js"])
        #expect(scan.exposedAPIs == ["api"])
        #expect(!scan.runAsNodeReferences.isEmpty)
        let prefs = Dictionary(scan.webPreferences.filter { $0.location.file == "main.js" }.map { ($0.key, $0.value) }, uniquingKeysWith: { a, _ in a })
        #expect(prefs == ["nodeIntegration": "true", "contextIsolation": "false", "sandbox": "false"])
        #expect(scan.webPreferences.contains { $0.key == "webSecurity" && $0.value == "false" && $0.location.file == "dist/bundle.min.js" })
        #expect(!scan.webPreferences.contains { $0.location.file.hasPrefix("node_modules") })
        let main = try #require(scan.browserWindows.first { $0.file == "main.js" })
        #expect(main.line == 4)

        let ids = Set(r.findings.map(\.id))
        for id in ["fuse-run-as-node", "fuse-no-asar-integrity", "fuse-load-from-folder", "webpref-nodeIntegration",
                   "webpref-contextIsolation", "webpref-sandbox", "webpref-webSecurity", "integrity-ok", "fuse-inspect"] {
            #expect(ids.contains(id), "missing finding \(id)")
        }
        #expect(r.findings.first?.severity == .high)
    }

    @Test func integrityMismatch() throws {
        let app = try ElectronApp(url: try ASARFixture.bundle("mismatch", fuses: "0011110", goodHash: false))
        let r = app.report()
        #expect(r.integrity?.matches == false)
        #expect(r.findings.contains { $0.id == "integrity-mismatch" && $0.severity == .high })
        #expect(!r.findings.contains { $0.id == "fuse-run-as-node" })
    }

    @Test func installFolderAndAsarPaths() throws {
        let d = ASARFixture.dir("install")
        try FileManager.default.createDirectory(at: d.appendingPathComponent("resources"), withIntermediateDirectories: true)
        try ASARFixture.write(ASARFixture.baseFiles(), to: d.appendingPathComponent("resources/app.asar"))
        let exe = d.appendingPathComponent("demo")
        try Data(ASARFixture.frameworkBytes(fuses: "0000110")).write(to: exe)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: exe.path)
        try "30.1.2\n".write(to: d.appendingPathComponent("version"), atomically: true, encoding: .utf8)
        let app = try ElectronApp(url: d)
        #expect(app.layout == .installFolder)
        #expect(app.frameworkBinary?.lastPathComponent == "demo")
        #expect(app.versions().electron == "30.1.2")
        #expect(app.fuses()?.state("OnlyLoadAppFromAsar") == .enabled)

        let viaAsar = try ElectronApp(url: d.appendingPathComponent("resources/app.asar"))
        #expect(viaAsar.layout == .asar)
        #expect(viaAsar.frameworkBinary?.lastPathComponent == "demo")
    }

    @Test func unpackedAppFolder() throws {
        let d = ASARFixture.dir("folder")
        try ASARFixture.packageJSON.write(to: d.appendingPathComponent("package.json"), atomically: true, encoding: .utf8)
        try ASARFixture.mainJS.write(to: d.appendingPathComponent("main.js"), atomically: true, encoding: .utf8)
        let app = try ElectronApp(url: d)
        #expect(app.layout == .folder)
        #expect(app.filePaths() == ["main.js", "package.json"])
        #expect(app.scanJavaScript().browserWindows.count == 1)
        #expect(app.versions().electron == "^30.0.0")
    }

    // MARK: Native addons through the container mechanism

    @Test func nativeAddonOpensAsMember() throws {
        guard let addon = ASARFixture.compiledAddon() else { return }
        let appURL = try ASARFixture.bundle("addon", addon: addon)
        let app = try ElectronApp(url: appURL)
        let addons = app.nativeAddons()
        #expect(addons.map(\.path) == ["node_modules/native/build/Release/native.node"])
        #expect(addons.first?.format == "mach-o")
        #expect(addons.first?.diskPath != nil)

        let asarURL = appURL.appendingPathComponent("Contents/Resources/app.asar")
        let listing = try Containers.members(of: asarURL)
        #expect(listing.kind == .asar)
        #expect(listing.members.first { $0.loadable }?.kind == "addon")
        var o = LoadOptions()
        o.member = "native.node"
        let image = try Loader.load(url: asarURL, options: o)
        #expect(image.format == .machO)
        #expect(image.symbols.contains { $0.name.contains("napi_register_module_v1") })
        o.member = "main.js"
        #expect(throws: SeeError.self) { try Loader.load(url: asarURL, options: o) }
        #expect(throws: SeeError.self) { try Loader.load(url: asarURL) }
    }

    // MARK: Tools

    @Test func tools() async throws {
        let appURL = try ASARFixture.bundle("tools")
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let info = try await reg.call("electron_info", arguments: ["path": .string(appURL.path)])
        let s = info.structured
        #expect(s["versions"]?["electron"]?.stringValue == "30.1.2")
        #expect(s["package"]?["main"]?.stringValue == "main.js")
        #expect(s["fuses"]?["fuses"]?.arrayValue?.first?["name"]?.stringValue == "RunAsNode")
        #expect(s["integrity"]?["matches"]?.boolValue == true)
        #expect((s["findings"]?.arrayValue?.count ?? 0) > 3)
        #expect(info.summary.contains("Electron 30.1.2"))

        let list = try await reg.call("asar_list", arguments: ["path": .string(appURL.path), "query": "js"]).structured
        #expect(list["entries"]?.arrayValue?.contains { $0["path"]?.stringValue == "main.js" && $0["integrity"]?.boolValue == true } == true)
        #expect(list["header_hash"]?.stringValue?.count == 64)

        let asar = appURL.appendingPathComponent("Contents/Resources/app.asar").path
        let text = try await reg.call("asar_extract", arguments: ["path": .string(asar), "file": "main.js"]).structured
        #expect(text["text"]?.stringValue == ASARFixture.mainJS)
        #expect(text["integrity"]?.stringValue == "ok")
        let bin = try await reg.call("asar_extract", arguments: ["path": .string(asar), "file": "assets/logo.bin"]).structured
        #expect(bin["encoding"]?.stringValue == "base64")

        let out = ASARFixture.dir("tool-extract")
        let ex = try await reg.call("asar_extract", arguments: ["path": .string(asar), "output_directory": .string(out.path)]).structured
        #expect(ex["written"]?.intValue == 7)

        let members = try await reg.call("list_members", arguments: ["path": .string(asar)]).structured
        #expect(members["container"]?.stringValue == "asar")
    }

    // MARK: Navigator model (app view)

    @MainActor @Test func navigatorModel() throws {
        let m = ElectronNavigatorModel(app: try ElectronApp(url: try ASARFixture.bundle("nav")))
        #expect(m.tree.map(\.name).prefix(4) == ["assets", "bin", "dist", "node_modules"])
        #expect(m.tree.first { $0.name == "dist" }?.children?.map(\.id) == ["dist/bundle.min.js"])
        guard case .summary = m.content else { Issue.record("expected summary"); return }
        m.selection = "main.js"
        guard case .text(let s, false) = m.content else { Issue.record("expected text"); return }
        #expect(s == ASARFixture.mainJS)
        m.selection = "assets/logo.bin"
        guard case .data(5, _) = m.content else { Issue.record("expected data"); return }
        m.selection = "dist/"
        guard case .summary = m.content else { Issue.record("expected summary for a directory"); return }
        #expect(m.mainExecutable == nil) // the fixture bundle has no executable
    }
}
