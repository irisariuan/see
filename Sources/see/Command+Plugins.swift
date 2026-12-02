import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see plugins list|trust|untrust|enable|disable|invoke` (docs/plugins.md).
struct Plugins: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "plugins",
        abstract: "List, trust, enable and run plugins from ~/Library/Application Support/See/Plugins.",
        discussion: """
        A plugin runs only when it is enabled and trusted at its current content (an edited plugin \
        must be trusted again). The app and the CLI share this state. Set SEE_PLUGINS_DIR to use \
        another directory.
        """,
        subcommands: [PluginsList.self, PluginsTrust.self, PluginsUntrust.self, PluginsEnable.self, PluginsDisable.self, PluginsInvoke.self],
        defaultSubcommand: PluginsList.self
    )
}

struct PluginsDirectoryOption: ParsableArguments {
    @Option(help: "Plugins directory (default: $SEE_PLUGINS_DIR or ~/Library/Application Support/See/Plugins).") var dir: String?
    var url: URL { dir.map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath) } ?? PluginLoader.defaultDirectory }
    var store: PluginStateStore { PluginStateStore(pluginsDirectory: url) }

    func plugin(_ id: String) throws -> Plugin {
        let (plugins, errors) = PluginLoader.load(from: url)
        if let p = plugins.first(where: { $0.id == id }) { return p }
        if let e = errors.first(where: { $0.pluginID == id }) { throw ValidationError("\(id): \(e.message)") }
        throw ValidationError("no plugin with id '\(id)' in \(url.path)")
    }
}

struct PluginsList: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "list", abstract: "List installed plugins, their state and load errors.")
    @OptionGroup var options: PluginsDirectoryOption
    @Flag(help: "Print JSON.") var json = false

    func run() async throws {
        let (plugins, errors) = PluginLoader.load(from: options.url)
        let state = options.store.load()
        if json {
            let list: [JSONValue] = plugins.map { p in
                let e = state[p.id] ?? .init()
                let c = p.manifest.contributes
                return ["id": .string(p.id), "name": .string(p.manifest.name), "version": .string(p.manifest.version),
                        "language": .string(p.language.rawValue), "path": .string(p.directory.path),
                        "enabled": .bool(e.enabled), "trusted": .bool(e.trustedHash == p.contentHash),
                        "commands": .int(Int64(c.commands.count)), "address_actions": .int(Int64(c.addressActions.count)),
                        "analysis_passes": .int(Int64(c.analysisPasses.count)), "panels": .int(Int64(c.panels.count)),
                        "hooks": .array(c.hooks.map { .string($0.rawValue) }), "tools": .array(c.tools.map { .string($0.name) })]
            }
            let errs: [JSONValue] = errors.map { ["path": .string($0.directory.path), "id": $0.pluginID.map { .string($0) } ?? .null, "message": .string($0.message)] }
            print(JSONValue.object(["directory": .string(options.url.path), "plugins": .array(list), "errors": .array(errs)]).jsonString(pretty: true))
            return
        }
        print("Plugins in \(options.url.path)")
        if plugins.isEmpty && errors.isEmpty { print("  (none)") }
        for p in plugins {
            let e = state[p.id] ?? .init()
            let trusted = e.trustedHash == p.contentHash
            let status = !e.enabled ? "disabled" : trusted ? "active" : (e.trustedHash == nil ? "not trusted" : "changed, not trusted")
            let c = p.manifest.contributes
            var parts: [String] = []
            if !c.commands.isEmpty { parts.append("\(c.commands.count) commands") }
            if !c.addressActions.isEmpty { parts.append("\(c.addressActions.count) actions") }
            if !c.analysisPasses.isEmpty { parts.append("\(c.analysisPasses.count) passes") }
            if !c.panels.isEmpty { parts.append("\(c.panels.count) panels") }
            if !c.hooks.isEmpty { parts.append("hooks: " + c.hooks.map(\.rawValue).joined(separator: ",")) }
            if !c.tools.isEmpty { parts.append("tools: " + c.tools.map(\.name).joined(separator: ",")) }
            print("  \(pad(p.id, 28)) \(pad(p.manifest.version, 8)) \(pad(p.language.rawValue, 10)) \(pad(status, 20)) \(parts.joined(separator: "; "))")
        }
        for e in errors {
            FileHandle.standardError.write(Data("  error: \(e.directory.lastPathComponent)\(e.pluginID.map { " (\($0))" } ?? ""): \(e.message)\n".utf8))
        }
    }
}

struct PluginsTrust: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "trust",
        abstract: "Trust a plugin at its current content (it can then run with the same permissions as your scripts).")
    @OptionGroup var options: PluginsDirectoryOption
    @Argument(help: "Plugin id.") var id: String
    func run() async throws {
        let p = try options.plugin(id)
        do { try options.store.update(id) { $0.trustedHash = p.contentHash; $0.enabled = true } } catch { throw ValidationError(error.message) }
        print("trusted \(id) \(p.manifest.version) (\(p.contentHash.prefix(12)))")
    }
}

struct PluginsUntrust: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "untrust", abstract: "Withdraw trust from a plugin.")
    @OptionGroup var options: PluginsDirectoryOption
    @Argument(help: "Plugin id.") var id: String
    func run() async throws {
        do { try options.store.update(id) { $0.trustedHash = nil } } catch { throw ValidationError(error.message) }
        print("untrusted \(id)")
    }
}

struct PluginsEnable: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "enable", abstract: "Enable a plugin.")
    @OptionGroup var options: PluginsDirectoryOption
    @Argument(help: "Plugin id.") var id: String
    func run() async throws {
        _ = try options.plugin(id)
        do { try options.store.update(id) { $0.enabled = true } } catch { throw ValidationError(error.message) }
        print("enabled \(id)")
    }
}

struct PluginsDisable: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "disable", abstract: "Disable a plugin.")
    @OptionGroup var options: PluginsDirectoryOption
    @Argument(help: "Plugin id.") var id: String
    func run() async throws {
        do { try options.store.update(id) { $0.enabled = false } } catch { throw ValidationError(error.message) }
        print("disabled \(id)")
    }
}

/// Runs one contribution headlessly: a command, an address action, an analysis pass or a panel.
struct PluginsInvoke: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "invoke",
        abstract: "Run a plugin's command, address action, analysis pass or panel against a binary.")
    @OptionGroup var options: PluginsDirectoryOption
    @Argument(help: "Plugin id.") var id: String
    @Argument(help: "Contribution id (a command, address action, analysis pass or panel).") var contribution: String
    @Option(help: "Binary to open first.") var binary: String?
    @Option(help: "Architecture slice for --binary.") var arch: String?
    @Option(help: "Address for an address action.") var address: String?
    @Option(help: "Python interpreter for Python plugins.") var python: String?
    @Flag(help: "Run even if the plugin is not trusted (for plugin development).") var allowUntrusted = false

    func run() async throws {
        let p = try options.plugin(id)
        if !allowUntrusted, !options.store.isRunnable(p) {
            throw ValidationError("\(id) is disabled or not trusted; run `see plugins trust \(id)` or pass --allow-untrusted")
        }
        let c = p.manifest.contributes
        let kind: PluginHandlerKind
        if c.commands.contains(where: { $0.id == contribution }) { kind = .command }
        else if c.addressActions.contains(where: { $0.id == contribution }) { kind = .action }
        else if c.analysisPasses.contains(where: { $0.id == contribution }) { kind = .pass }
        else if c.panels.contains(where: { $0.id == contribution }) { kind = .panel }
        else { throw ValidationError("\(id) declares no command, address action, analysis pass or panel '\(contribution)'") }

        let ws = Workspace(projectsDirectory: Workspace.defaultProjectsDirectory)
        let registry = ToolRegistry(workspace: ws)
        let host = PluginHost(registry: registry, pythonInterpreter: python)
        if options.store.isRunnable(p) || allowUntrusted { host.registerTools(of: p) }
        var binaryID: String?
        if let binary {
            var a: [String: JSONValue] = ["path": .string(binary), "wait_seconds": 600]
            if let arch { a["arch"] = .string(arch) }
            do { binaryID = try await registry.call("open_binary", arguments: a).structured["binary_id"]?.stringValue } catch {
                Context.fail(error)
            }
        }
        var context: [String: JSONValue] = [:]
        if let address { context["address"] = .string(address) }
        let r = await host.invoke(p, PluginDispatch(kind: kind, id: contribution, context: .object(context)), binaryID: binaryID,
                                  onLog: { e in
                                      let line = Data((e.message + "\n").utf8)
                                      if e.level == .warn || e.level == .error { FileHandle.standardError.write(line) } else { FileHandle.standardOutput.write(line) }
                                  },
                                  onProgress: { f, m in
                                      FileHandle.standardError.write(Data("[\(f.map { "\(Int($0 * 100))%" } ?? "…")] \(m ?? "")\n".utf8))
                                  })
        for s in ws.sessions() { s.store?.flush() }
        if let e = r.error {
            FileHandle.standardError.write(Data("error: \(e.code): \(e.message)\(e.line.map { " (line \($0))" } ?? "")\n".utf8))
            if let st = e.stack, !st.isEmpty { FileHandle.standardError.write(Data((st + "\n").utf8)) }
            throw ExitCode(e.code == "timeout" ? 3 : 1)
        }
        if r.value != .null {
            if case .string(let text) = r.value { print(text) } else { print(r.value.jsonString(pretty: true)) }
        }
    }
}
