import SeeCore
import Foundation

// Text scan of app JavaScript for BrowserWindow webPreferences, preload scripts and
// ELECTRON_RUN_AS_NODE, and the security summary (docs/electron.md). This is a lexical scan:
// it sees literal options (`nodeIntegration: true`, minified `nodeIntegration:!0`) but not
// values computed at run time. Full JS analysis is a separate module.

extension ElectronApp {
    public struct SourceLocation: Sendable, Codable, Hashable {
        public var file: String
        public var line: Int
        public var column: Int
        public var snippet: String
    }

    /// One `key: value` webPreferences option found in JS text.
    public struct WebPreference: Sendable, Codable, Hashable {
        public var key: String
        /// Literal text of the value; minified `!0`/`!1` normalised to true/false.
        public var value: String
        public var location: SourceLocation
    }

    public struct Preload: Sendable, Codable, Hashable {
        /// The `preload:` expression as written.
        public var expression: String
        /// Script file names quoted in the expression ("preload.js").
        public var scripts: [String]
        /// App files matching those names.
        public var resolved: [String]
        public var location: SourceLocation
    }

    public struct ScanResult: Sendable, Codable {
        public var filesScanned: Int
        public var bytesScanned: Int
        public var truncated: Bool
        public var browserWindows: [SourceLocation]
        public var webPreferences: [WebPreference]
        public var preloads: [Preload]
        public var runAsNodeReferences: [SourceLocation]
        /// `contextBridge.exposeInMainWorld("name", …)` API names.
        public var exposedAPIs: [String]
        public var enableSandboxCalls: [SourceLocation]
    }

    public static let webPreferenceKeys = [
        "contextIsolation", "nodeIntegration", "nodeIntegrationInWorker", "nodeIntegrationInSubFrames", "sandbox", "webSecurity",
        "allowRunningInsecureContent", "enableRemoteModule", "webviewTag", "experimentalFeatures", "enableBlinkFeatures",
    ]

    /// Scans app JS files (not node_modules unless asked), up to `maxBytes` of text.
    public func scanJavaScript(includeNodeModules: Bool = false, maxBytes: Int = 64 << 20, maxHits: Int = 500) -> ScanResult {
        var r = ScanResult(filesScanned: 0, bytesScanned: 0, truncated: false, browserWindows: [], webPreferences: [], preloads: [],
                           runAsNodeReferences: [], exposedAPIs: [], enableSandboxCalls: [])
        let all = filePaths()
        let names = Set(all.map { ($0 as NSString).lastPathComponent })
        var exposed = Set<String>()
        let keys = Self.webPreferenceKeys.joined(separator: "|")
        let prefRE = try! NSRegularExpression(pattern: "[\"']?\\b(\(keys))[\"']?\\s*:\\s*(true|false|!0|!1|\"[^\"\\n]{0,80}\"|'[^'\\n]{0,80}')(?![\\w$.])")
        let winRE = try! NSRegularExpression(pattern: "new\\s+(?:[A-Za-z_$][\\w$]*\\.)?BrowserWindow\\s*\\(")
        let preloadRE = try! NSRegularExpression(pattern: "[\"']?\\bpreload[\"']?\\s*:\\s*([^\\n]{1,300})")
        let quotedJS = try! NSRegularExpression(pattern: "[\"'`]([^\"'`]*?\\.(?:c|m)?js)[\"'`]")
        let runAsNodeRE = try! NSRegularExpression(pattern: "ELECTRON_RUN_AS_NODE")
        let exposeRE = try! NSRegularExpression(pattern: "exposeInMainWorld\\s*\\(\\s*[\"'`]([^\"'`]{1,80})[\"'`]")
        let sandboxRE = try! NSRegularExpression(pattern: "\\.enableSandbox\\s*\\(\\s*\\)")
        for path in jsFiles(includeNodeModules: includeNodeModules) {
            guard r.bytesScanned < maxBytes else { r.truncated = true; break }
            guard let bytes = try? readFile(path) else { continue }
            r.filesScanned += 1
            r.bytesScanned += bytes.count
            let text = String(decoding: bytes, as: UTF8.self)
            let ns = text as NSString
            let lines = LineIndex(ns)
            let whole = NSRange(location: 0, length: ns.length)
            func loc(_ range: NSRange) -> SourceLocation {
                let (line, col) = lines.position(range.location)
                let s = max(0, range.location - 40), e = min(ns.length, range.location + range.length + 60)
                let snippet = ns.substring(with: NSRange(location: s, length: e - s)).replacingOccurrences(of: "\n", with: " ")
                return SourceLocation(file: path, line: line, column: col, snippet: snippet)
            }
            for m in winRE.matches(in: text, range: whole) where r.browserWindows.count < maxHits { r.browserWindows.append(loc(m.range)) }
            for m in prefRE.matches(in: text, range: whole) where r.webPreferences.count < maxHits {
                var v = ns.substring(with: m.range(at: 2))
                if v == "!0" { v = "true" } else if v == "!1" { v = "false" }
                r.webPreferences.append(WebPreference(key: ns.substring(with: m.range(at: 1)), value: v, location: loc(m.range)))
            }
            for m in preloadRE.matches(in: text, range: whole) where r.preloads.count < maxHits {
                let expr = Self.leadingExpression(ns.substring(with: m.range(at: 1)))
                let en = expr as NSString
                let scripts = quotedJS.matches(in: expr, range: NSRange(location: 0, length: en.length)).map { en.substring(with: $0.range(at: 1)) }
                // `preload: true` style booleans are not script paths.
                if scripts.isEmpty, ["true", "false", "!0", "!1", "null", "undefined", "void 0"].contains(expr) { continue }
                let resolved = scripts.flatMap { s -> [String] in
                    let base = (s as NSString).lastPathComponent
                    guard names.contains(base) else { return [] }
                    return all.filter { ($0 as NSString).lastPathComponent == base }.prefix(4).map { $0 }
                }
                r.preloads.append(Preload(expression: String(expr.prefix(200)), scripts: scripts, resolved: resolved, location: loc(m.range)))
            }
            for m in runAsNodeRE.matches(in: text, range: whole) where r.runAsNodeReferences.count < maxHits { r.runAsNodeReferences.append(loc(m.range)) }
            for m in exposeRE.matches(in: text, range: whole) { exposed.insert(ns.substring(with: m.range(at: 1))) }
            for m in sandboxRE.matches(in: text, range: whole) where r.enableSandboxCalls.count < maxHits { r.enableSandboxCalls.append(loc(m.range)) }
        }
        r.exposedAPIs = exposed.sorted()
        return r
    }

    /// The object-literal value at the start of `s`: up to the first `,` or `}` outside
    /// brackets and quotes (so `path.join(__dirname, 'p.js')` stays whole).
    static func leadingExpression(_ s: String) -> String {
        var depth = 0
        var quote: Character?
        var out = ""
        var prev: Character = " "
        for c in s {
            if let q = quote {
                if c == q && prev != "\\" { quote = nil }
            } else if c == "\"" || c == "'" || c == "`" {
                quote = c
            } else if "([{".contains(c) {
                depth += 1
            } else if ")]}".contains(c) {
                if depth == 0 { break }
                depth -= 1
            } else if c == ",", depth == 0 {
                break
            }
            out.append(c)
            prev = c
        }
        return out.trimmingCharacters(in: .whitespaces)
    }

    // MARK: Security summary

    public struct Finding: Sendable, Codable, Hashable {
        public enum Severity: String, Sendable, Codable, Comparable {
            case high, medium, low, info
            var rank: Int { switch self { case .high: 0; case .medium: 1; case .low: 2; case .info: 3 } }
            public static func < (a: Severity, b: Severity) -> Bool { a.rank < b.rank }
        }
        public var severity: Severity
        public var id: String
        public var message: String
        public var location: SourceLocation?
    }

    /// Everything `electron_info` reports, computed once.
    public struct Report: Sendable, Codable {
        public var root: String
        public var layout: Layout
        public var asar: String?
        public var appFolder: String?
        public var frameworkBinary: String?
        public var bundle: BundleInfo?
        public var versions: Versions
        public var package: PackageInfo?
        public var mainEntry: String
        public var fileCount: Int
        public var fuses: ElectronFuses.Wire?
        public var integrity: IntegrityCheck?
        public var scan: ScanResult
        public var nativeAddons: [NativeAddon]
        public var findings: [Finding]
    }

    public func report(includeNodeModules: Bool = false) -> Report {
        let versions = versions()
        let fuses = fuses()
        let integrity = checkIntegrity()
        let scan = scanJavaScript(includeNodeModules: includeNodeModules)
        let addons = nativeAddons()
        let major = versions.electron.flatMap { s in Int(s.drop { !$0.isNumber }.prefix { $0.isNumber }) }
        let findings = Self.findings(fuses: fuses, integrity: integrity, scan: scan, major: major, layout: layout, hasAsar: asar != nil)
        return Report(root: root.path, layout: layout, asar: asar?.url.path, appFolder: appFolder?.path, frameworkBinary: frameworkBinary?.path,
                      bundle: infoPlist, versions: versions, package: packageInfo(), mainEntry: mainEntry(), fileCount: filePaths().count,
                      fuses: fuses, integrity: integrity, scan: scan, nativeAddons: addons, findings: findings)
    }

    static func findings(fuses: ElectronFuses.Wire?, integrity: IntegrityCheck?, scan: ScanResult, major: Int?, layout: Layout, hasAsar: Bool) -> [Finding] {
        var out: [Finding] = []
        func add(_ s: Finding.Severity, _ id: String, _ m: String, _ l: SourceLocation? = nil) { out.append(Finding(severity: s, id: id, message: m, location: l)) }

        if let f = fuses {
            if f.state("RunAsNode") == .enabled {
                add(.medium, "fuse-run-as-node", "RunAsNode fuse is on: ELECTRON_RUN_AS_NODE=1 turns the signed app binary into a plain Node.js runtime (code runs with the app's identity, entitlements and TCC grants)")
            }
            if f.state("EnableNodeOptionsEnvironmentVariable") == .enabled {
                add(.medium, "fuse-node-options", "EnableNodeOptionsEnvironmentVariable is on: NODE_OPTIONS (e.g. --require) can inject code at start-up")
            }
            if f.state("EnableNodeCliInspectArguments") == .enabled {
                add(.medium, "fuse-inspect", "EnableNodeCliInspectArguments is on: --inspect/--inspect-brk attach a debugger to the main process")
            }
            switch f.state("EnableEmbeddedAsarIntegrityValidation") {
            case .enabled: if integrity?.expected == nil, hasAsar { add(.low, "integrity-no-record", "ASAR integrity validation fuse is on but no ElectronAsarIntegrity record was found (macOS keeps it in Info.plist; Windows in a resource)") }
            default: add(.medium, "fuse-no-asar-integrity", "EnableEmbeddedAsarIntegrityValidation is off: app.asar can be modified without detection")
            }
            if f.state("OnlyLoadAppFromAsar") != .enabled {
                add(.low, "fuse-load-from-folder", "OnlyLoadAppFromAsar is off: Electron also looks for resources/app and default_app.asar, which can bypass ASAR integrity")
            }
            if f.state("GrantFileProtocolExtraPrivileges") == .enabled {
                add(.low, "fuse-file-protocol", "GrantFileProtocolExtraPrivileges is on: file:// pages get extra privileges")
            }
            if f.state("EnableCookieEncryption") == .disabled {
                add(.info, "fuse-cookie-encryption", "EnableCookieEncryption is off: cookies are stored unencrypted")
            }
        } else if layout != .folder && layout != .asar {
            add(.info, "fuses-missing", "No fuse wire found in the Electron binary (Electron < 12, or the binary was not located)")
        }

        if let i = integrity, let m = i.matches {
            if m { add(.info, "integrity-ok", "app.asar header hash matches ElectronAsarIntegrity (\(i.archive))") }
            else { add(.high, "integrity-mismatch", "app.asar header hash \(i.actual) does not match ElectronAsarIntegrity \(i.expected ?? "?"): the archive was modified after signing") }
        }
        if let i = integrity, !i.fileFailures.isEmpty {
            add(.high, "file-integrity-mismatch", "\(i.fileFailures.count) file(s) fail their ASAR integrity hash: \(i.fileFailures.prefix(3).joined(separator: "; "))")
        }

        let risky: [String: (String, Finding.Severity, String)] = [
            "nodeIntegration": ("true", .high, "nodeIntegration: true gives renderer content full Node.js access"),
            "contextIsolation": ("false", .high, "contextIsolation: false lets page scripts reach preload/Electron internals"),
            "sandbox": ("false", .medium, "sandbox: false runs the renderer without the Chromium sandbox"),
            "webSecurity": ("false", .high, "webSecurity: false disables the same-origin policy"),
            "allowRunningInsecureContent": ("true", .medium, "allowRunningInsecureContent: true loads HTTP content into HTTPS pages"),
            "enableRemoteModule": ("true", .medium, "enableRemoteModule: true exposes the main process through the remote module"),
            "nodeIntegrationInWorker": ("true", .medium, "nodeIntegrationInWorker: true gives web workers Node.js access"),
            "nodeIntegrationInSubFrames": ("true", .medium, "nodeIntegrationInSubFrames: true gives iframes Node.js access"),
            "webviewTag": ("true", .low, "webviewTag: true enables <webview>, which can load content with its own preferences"),
            "experimentalFeatures": ("true", .low, "experimentalFeatures: true enables experimental Blink features"),
        ]
        for p in scan.webPreferences {
            if let (bad, sev, msg) = risky[p.key], p.value == bad { add(sev, "webpref-\(p.key)", msg, p.location) }
        }
        // Defaults when windows exist but an option is never set.
        if !scan.browserWindows.isEmpty, let major {
            let set = Set(scan.webPreferences.map(\.key))
            if major < 12, !set.contains("contextIsolation") { add(.high, "default-context-isolation", "Electron \(major) defaults contextIsolation to false and no window sets it") }
            if major < 5, !set.contains("nodeIntegration") { add(.high, "default-node-integration", "Electron \(major) defaults nodeIntegration to true and no window sets it") }
            if major < 20, !set.contains("sandbox"), scan.enableSandboxCalls.isEmpty { add(.low, "default-sandbox", "Electron \(major) does not sandbox renderers by default and no window sets sandbox") }
        }
        for l in scan.runAsNodeReferences.prefix(5) {
            add(.info, "run-as-node-reference", "JS mentions ELECTRON_RUN_AS_NODE (the app may spawn itself as Node)", l)
        }
        return out.sorted { $0.severity < $1.severity }
    }
}

/// UTF-16 offset → 1-based line/column.
struct LineIndex {
    let starts: [Int]
    init(_ s: NSString) {
        var st = [0]
        let n = s.length
        var i = 0
        while i < n {
            let r = s.range(of: "\n", options: .literal, range: NSRange(location: i, length: n - i))
            if r.location == NSNotFound { break }
            st.append(r.location + 1)
            i = r.location + 1
        }
        starts = st
    }
    func position(_ off: Int) -> (Int, Int) {
        var lo = 0, hi = starts.count - 1
        while lo < hi {
            let mid = (lo + hi + 1) / 2
            if starts[mid] <= off { lo = mid } else { hi = mid - 1 }
        }
        return (lo + 1, off - starts[lo] + 1)
    }
}
