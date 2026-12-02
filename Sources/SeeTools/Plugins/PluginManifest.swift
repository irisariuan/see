public import Foundation
public import SeeCore
import CryptoKit

/// `plugin.json`: what a plugin is and what it contributes. Contributions are declared up front
/// so the app can build menus and register tools without running plugin code; the entry script
/// supplies a handler for each one (docs/plugins.md).
public struct PluginManifest: Sendable, Hashable, Codable {
    public var id: String
    public var name: String
    public var version: String
    public var description: String?
    public var author: String?
    /// Entry script, relative to the plugin directory: `*.js` (JavaScriptCore) or `*.py` (Python 3).
    public var entry: String
    public var contributes: Contributions

    public struct Contributions: Sendable, Hashable, Codable {
        public var commands: [Command]
        public var addressActions: [Command]
        public var analysisPasses: [Command]
        public var panels: [Panel]
        public var hooks: [Hook]
        public var tools: [Tool]

        public init(commands: [Command] = [], addressActions: [Command] = [], analysisPasses: [Command] = [],
                    panels: [Panel] = [], hooks: [Hook] = [], tools: [Tool] = []) {
            self.commands = commands
            self.addressActions = addressActions
            self.analysisPasses = analysisPasses
            self.panels = panels
            self.hooks = hooks
            self.tools = tools
        }

        enum CodingKeys: String, CodingKey {
            case commands, addressActions = "address_actions", analysisPasses = "analysis_passes", panels, hooks, tools
        }

        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            commands = try c.decodeIfPresent([Command].self, forKey: .commands) ?? []
            addressActions = try c.decodeIfPresent([Command].self, forKey: .addressActions) ?? []
            analysisPasses = try c.decodeIfPresent([Command].self, forKey: .analysisPasses) ?? []
            panels = try c.decodeIfPresent([Panel].self, forKey: .panels) ?? []
            hooks = try c.decodeIfPresent([Hook].self, forKey: .hooks) ?? []
            tools = try c.decodeIfPresent([Tool].self, forKey: .tools) ?? []
        }
    }

    /// A command (menu + palette), an address action (context menus) or an analysis pass.
    public struct Command: Sendable, Hashable, Codable {
        public var id: String
        public var title: String
        public var description: String?
    }

    public struct Panel: Sendable, Hashable, Codable {
        public var id: String
        public var title: String
        /// SF Symbol name for the panel picker.
        public var icon: String?
        /// Re-run the handler when the cursor moves (default false: refresh on demand).
        public var followsCursor: Bool?

        enum CodingKeys: String, CodingKey { case id, title, icon, followsCursor = "follows_cursor" }
    }

    public enum Hook: String, Sendable, Hashable, Codable, CaseIterable {
        /// A binary was opened in the app.
        case open
        /// A name changed (event: address, name, old_name).
        case rename
        /// The cursor moved (debounced; event: address).
        case cursor
        /// Auto-analysis finished (before analysis passes run).
        case analysis
    }

    /// A tool registered in the shared registry, so the CLI, MCP and scripts can call it.
    public struct Tool: Sendable, Hashable, Codable {
        public var name: String
        public var title: String?
        public var description: String
        /// JSON Schema of the arguments (an object schema). Default: any object.
        public var inputSchema: JSONValue?
        public var readOnly: Bool?

        enum CodingKeys: String, CodingKey { case name, title, description, inputSchema = "input_schema", readOnly = "read_only" }
    }

    public enum Language: String, Sendable { case javascript, python }

    public var language: Language? {
        switch (entry as NSString).pathExtension.lowercased() {
        case "js", "mjs": .javascript
        case "py": .python
        default: nil
        }
    }

    public init(id: String, name: String, version: String, description: String? = nil, author: String? = nil,
                entry: String, contributes: Contributions = .init()) {
        self.id = id
        self.name = name
        self.version = version
        self.description = description
        self.author = author
        self.entry = entry
        self.contributes = contributes
    }

    enum CodingKeys: String, CodingKey { case id, name, version, description, author, entry, contributes }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? id
        version = try c.decode(String.self, forKey: .version)
        description = try c.decodeIfPresent(String.self, forKey: .description)
        author = try c.decodeIfPresent(String.self, forKey: .author)
        entry = try c.decode(String.self, forKey: .entry)
        contributes = try c.decodeIfPresent(Contributions.self, forKey: .contributes) ?? .init()
    }

    /// Problems that make the manifest unusable (empty when valid).
    public func validationErrors() -> [String] {
        var errors: [String] = []
        if id.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9._-]{0,127}/) == nil {
            errors.append("id '\(id)' must be letters, digits, '.', '_' or '-' (e.g. com.example.hello)")
        }
        if version.trimmingCharacters(in: .whitespaces).isEmpty { errors.append("version is empty") }
        if language == nil { errors.append("entry '\(entry)' must be a .js or .py file") }
        if entry.hasPrefix("/") || entry.split(separator: "/").contains("..") {
            errors.append("entry '\(entry)' must be a path inside the plugin directory")
        }
        func checkIDs(_ ids: [String], _ what: String) {
            var seen = Set<String>()
            for i in ids {
                if i.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9._:-]{0,127}/) == nil { errors.append("\(what) id '\(i)' is not valid") }
                if !seen.insert(i).inserted { errors.append("duplicate \(what) id '\(i)'") }
            }
        }
        checkIDs(contributes.commands.map(\.id), "command")
        checkIDs(contributes.addressActions.map(\.id), "address action")
        checkIDs(contributes.analysisPasses.map(\.id), "analysis pass")
        checkIDs(contributes.panels.map(\.id), "panel")
        var toolNames = Set<String>()
        for t in contributes.tools {
            if t.name.wholeMatch(of: /[a-z][a-z0-9_]{0,63}/) == nil {
                errors.append("tool name '\(t.name)' must be lowercase snake_case (e.g. count_functions)")
            }
            if !toolNames.insert(t.name).inserted { errors.append("duplicate tool '\(t.name)'") }
            if let s = t.inputSchema, s["type"]?.stringValue != "object" {
                errors.append("tool '\(t.name)': input_schema must be a JSON Schema with \"type\": \"object\"")
            }
        }
        return errors
    }
}

/// A plugin found on disk.
public struct Plugin: Sendable, Hashable, Identifiable {
    public var manifest: PluginManifest
    public var directory: URL
    /// SHA-256 over plugin.json and the entry script. Trust is granted to this exact content, so
    /// an edited plugin asks again.
    public var contentHash: String

    public var id: String { manifest.id }
    public var entryURL: URL { directory.appendingPathComponent(manifest.entry) }
    public var language: PluginManifest.Language { manifest.language ?? .javascript }
}

/// A plugin directory that could not be loaded.
public struct PluginLoadError: Error, Sendable, Hashable, Identifiable {
    public var directory: URL
    public var pluginID: String?
    public var message: String
    public var id: String { directory.path }
}

public enum PluginLoader {
    public static let manifestName = "plugin.json"

    /// `~/Library/Application Support/See/Plugins` (override with `$SEE_PLUGINS_DIR`).
    public static var defaultDirectory: URL {
        if let env = ProcessInfo.processInfo.environment["SEE_PLUGINS_DIR"], !env.isEmpty {
            return URL(fileURLWithPath: (env as NSString).expandingTildeInPath)
        }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("See/Plugins")
    }

    /// Load every immediate subdirectory of `directory` that has a `plugin.json`. Plugins sorted
    /// by id; a second plugin with an id already loaded is an error.
    public static func load(from directory: URL) -> (plugins: [Plugin], errors: [PluginLoadError]) {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: [.isDirectoryKey],
                                                        options: [.skipsHiddenFiles]) else { return ([], []) }
        var plugins: [Plugin] = []
        var errors: [PluginLoadError] = []
        for dir in entries.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            // Symlinked plugin folders are followed (handy while developing a plugin).
            guard (try? dir.resolvingSymlinksInPath().resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true,
                  fm.fileExists(atPath: dir.appendingPathComponent(manifestName).path) else { continue }
            switch loadPlugin(at: dir) {
            case .success(let p):
                if plugins.contains(where: { $0.id == p.id }) {
                    errors.append(PluginLoadError(directory: dir, pluginID: p.id, message: "another plugin already uses the id '\(p.id)'"))
                } else {
                    plugins.append(p)
                }
            case .failure(let e):
                errors.append(e)
            }
        }
        return (plugins.sorted { $0.id < $1.id }, errors)
    }

    /// Load and validate one plugin directory.
    public static func loadPlugin(at dir: URL) -> Result<Plugin, PluginLoadError> {
        let manifestURL = dir.appendingPathComponent(manifestName)
        guard let data = try? Data(contentsOf: manifestURL) else {
            return .failure(PluginLoadError(directory: dir, pluginID: nil, message: "cannot read \(manifestName)"))
        }
        let manifest: PluginManifest
        do {
            manifest = try JSONDecoder().decode(PluginManifest.self, from: data)
        } catch {
            return .failure(PluginLoadError(directory: dir, pluginID: nil, message: "invalid \(manifestName): \(describe(error))"))
        }
        let problems = manifest.validationErrors()
        if !problems.isEmpty {
            return .failure(PluginLoadError(directory: dir, pluginID: manifest.id, message: problems.joined(separator: "; ")))
        }
        let entry = dir.appendingPathComponent(manifest.entry)
        guard let source = try? Data(contentsOf: entry) else {
            return .failure(PluginLoadError(directory: dir, pluginID: manifest.id, message: "entry script \(manifest.entry) not found"))
        }
        var h = SHA256()
        h.update(data: data)
        h.update(data: Data([0]))
        h.update(data: source)
        let hash = h.finalize().map { String(format: "%02x", $0) }.joined()
        return .success(Plugin(manifest: manifest, directory: dir, contentHash: hash))
    }

    private static func describe(_ error: any Error) -> String {
        switch error as? DecodingError {
        case .keyNotFound(let key, _)?: "missing \"\(key.stringValue)\""
        case .typeMismatch(_, let c)?, .valueNotFound(_, let c)?, .dataCorrupted(let c)?:
            (c.codingPath.map(\.stringValue).joined(separator: ".").nilIfEmpty.map { "\($0): " } ?? "") + c.debugDescription
        default: error.localizedDescription
        }
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}

/// Which plugins are enabled and trusted, kept in `plugin-state.json` beside the Plugins
/// directory so the app and the CLI agree.
public struct PluginStateStore: Sendable {
    public struct Entry: Sendable, Hashable, Codable {
        public var enabled: Bool = true
        /// `Plugin.contentHash` the user trusted, or nil.
        public var trustedHash: String?
        enum CodingKeys: String, CodingKey { case enabled, trustedHash = "trusted_hash" }
        public init(enabled: Bool = true, trustedHash: String? = nil) {
            self.enabled = enabled
            self.trustedHash = trustedHash
        }
    }

    public let url: URL

    public init(url: URL) { self.url = url }

    /// The store that belongs to a plugins directory.
    public init(pluginsDirectory: URL) {
        self.init(url: pluginsDirectory.deletingLastPathComponent().appendingPathComponent("plugin-state.json"))
    }

    public func load() -> [String: Entry] {
        guard let data = try? Data(contentsOf: url) else { return [:] }
        return (try? JSONDecoder().decode([String: Entry].self, from: data)) ?? [:]
    }

    public func save(_ entries: [String: Entry]) throws(SeeError) {
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            try enc.encode(entries).write(to: url, options: .atomic)
        } catch {
            throw .io("cannot write \(url.path): \(error.localizedDescription)")
        }
    }

    public func update(_ id: String, _ body: (inout Entry) -> Void) throws(SeeError) {
        var all = load()
        var e = all[id] ?? Entry()
        body(&e)
        all[id] = e
        try save(all)
    }

    public func entry(_ id: String) -> Entry { load()[id] ?? Entry() }

    /// Enabled and trusted at its current content.
    public func isRunnable(_ plugin: Plugin) -> Bool {
        let e = entry(plugin.id)
        return e.enabled && e.trustedHash == plugin.contentHash
    }
}
