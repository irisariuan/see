public import Foundation
import SeeCore
import Synchronization

/// The kind of handler a plugin invocation targets (`<kind>:<id>` in the entry script).
public enum PluginHandlerKind: String, Sendable, Hashable, CaseIterable {
    case command, action, pass, panel, hook, tool
}

/// One handler call: which handler, and the context it receives (binary, address, event, args).
public struct PluginDispatch: Sendable, Hashable {
    public var kind: PluginHandlerKind
    public var id: String
    public var context: JSONValue

    public init(kind: PluginHandlerKind, id: String, context: JSONValue = .object([:])) {
        self.kind = kind
        self.id = id
        self.context = context
    }
}

/// Runs plugin handlers and registers plugin tools. Shared by the app and the CLI.
///
/// Execution model: every invocation loads the entry script in a fresh JavaScript context or a
/// fresh Python process, the script registers its handlers, and the host calls the one asked
/// for. Plugins therefore keep no state between invocations except what they store in the
/// program (names, comments, bookmarks) or on disk. Plugins have the same permissions as
/// scripts: they reach the binary only through tools, but Python plugins are ordinary
/// processes with the user's file and network access. That is why each plugin must be trusted
/// before it runs (`PluginStateStore`).
public final class PluginHost: Sendable {
    public let registry: ToolRegistry
    private let python: PythonEngine
    private let engines = Mutex<[String: ScriptEngine]>([:])

    public init(registry: ToolRegistry, pythonInterpreter: String? = nil) {
        self.registry = registry
        python = PythonEngine(registry: registry, interpreter: pythonInterpreter)
    }

    /// Default time limits per handler kind.
    public static func defaultTimeout(_ kind: PluginHandlerKind) -> TimeInterval {
        switch kind {
        case .pass: 1800
        case .command, .action, .tool: 300
        case .panel, .hook: 60
        }
    }

    /// Call one handler. Never throws; failures are in `ScriptResult.error`. Cancelling the
    /// calling task cancels the handler. Progress lines (`ctx.progress`) go to `onProgress` and
    /// are left out of the logs.
    public func invoke(_ plugin: Plugin, _ dispatch: PluginDispatch, binaryID: String? = nil, selectedAddress: String? = nil,
                       timeout: TimeInterval? = nil,
                       onLog: (@Sendable (ScriptLogEntry) -> Void)? = nil,
                       onProgress: (@Sendable (Double?, String?) -> Void)? = nil) async -> ScriptResult {
        var context = dispatch.context.objectValue ?? [:]
        context["plugin"] = .string(plugin.id)
        if context["binary"] == nil, let binaryID { context["binary"] = .string(binaryID) }
        let d = PluginDispatch(kind: dispatch.kind, id: dispatch.id, context: .object(context))
        let binary = context["binary"]?.stringValue ?? binaryID
        let limit = timeout ?? Self.defaultTimeout(dispatch.kind)

        switch plugin.language {
        case .python:
            let options = ScriptOptions(timeout: limit, maxOutputBytes: 4_000_000, binaryID: binary,
                                        selectedAddress: selectedAddress, args: context["args"] ?? .null,
                                        sourceName: plugin.entryURL.path, onLog: onLog)
            return await python.runPlugin(entry: plugin.entryURL, dispatch: d, options: options, onProgress: onProgress)
        case .javascript:
            let source: String
            do { source = try String(contentsOf: plugin.entryURL, encoding: .utf8) } catch {
                var r = ScriptResult(logs: [], value: .null, error: nil, duration: 0, toolCalls: 0, truncated: false, untrustedContent: false)
                r.error = ScriptFailure(code: "io_error", message: "cannot read \(plugin.manifest.entry): \(error.localizedDescription)")
                return r
            }
            let marker = Self.progressMarker
            let options = ScriptOptions(timeout: limit, maxOutputBytes: 4_000_000, binaryID: binary,
                                        selectedAddress: selectedAddress, args: context["args"] ?? .null,
                                        sourceName: plugin.manifest.entry,
                                        onLog: { entry in
                                            if entry.level == .debug, entry.message.hasPrefix(marker) {
                                                let v = try? JSONValue.parse(String(entry.message.dropFirst(marker.count)))
                                                let f: Double? = switch v?["fraction"] {
                                                case .double(let d)?: d
                                                case .int(let i)?: Double(i)
                                                default: nil
                                                }
                                                onProgress?(f.map { min(1, max(0, $0)) }, v?["message"]?.stringValue)
                                            } else {
                                                onLog?(entry)
                                            }
                                        })
            var r = await engine(for: plugin.id).run(Self.jsProgram(entry: source, dispatch: d), options: options)
            r.logs.removeAll { $0.level == .debug && $0.message.hasPrefix(marker) }
            return r
        }
    }

    private func engine(for id: String) -> ScriptEngine {
        engines.withLock { e in
            if let x = e[id] { return x }
            let x = ScriptEngine(registry: registry)
            e[id] = x
            return x
        }
    }

    // MARK: Tools

    /// Register the `tools` contributions of `plugin` in the registry. Returns the names that
    /// could not be registered (a built-in tool of the same name) with the reason.
    @discardableResult
    public func registerTools(of plugin: Plugin) -> [String] {
        var problems: [String] = []
        for tool in plugin.manifest.contributes.tools {
            do throws(SeeError) { try registry.register(toolSpec(tool, plugin: plugin)) } catch {
                problems.append("tool \(tool.name): \(error.message)")
            }
        }
        return problems
    }

    public func unregisterTools(of plugin: Plugin) {
        for tool in plugin.manifest.contributes.tools { registry.unregister(tool.name) }
    }

    func toolSpec(_ tool: PluginManifest.Tool, plugin: Plugin) -> ToolSpec {
        let readOnly = tool.readOnly ?? false
        let schema: JSONValue = tool.inputSchema ?? ["type": "object", "additionalProperties": true]
        return ToolSpec(
            name: tool.name, title: tool.title ?? tool.name,
            description: tool.description + " (plugin \(plugin.id) \(plugin.manifest.version))",
            inputSchema: schema,
            annotations: .init(readOnly: readOnly, destructive: !readOnly, idempotent: readOnly),
            returnsTargetContent: true
        ) { [weak self] args throws(SeeError) in
            guard let self else { throw .capabilityUnavailable("plugin \(plugin.id) is no longer loaded") }
            let context: JSONValue = ["args": .object(args.raw), "binary": args.raw["binary_id"] ?? .null]
            let r = await self.invoke(plugin, PluginDispatch(kind: .tool, id: tool.name, context: context),
                                      binaryID: args.optionalString("binary_id"))
            if let e = r.error {
                let message = "plugin \(plugin.id): \(e.message)" + (e.line.map { " (line \($0))" } ?? "")
                switch e.code {
                case "invalid_argument": throw .invalidArgument(field: "arguments", message: message)
                case "not_found": throw .notFound(message)
                case "timeout": throw .timeout(message)
                case "cancelled": throw .engine("cancelled: " + message)
                default: throw .engine("\(e.code): \(message)")
                }
            }
            let structured: JSONValue = r.value.objectValue != nil ? r.value : ["value": r.value]
            return ToolOutput(structured, summary: "\(tool.name) via plugin \(plugin.id) in \(Int(r.duration * 1000)) ms", untrusted: true)
        }
    }

    /// Load the plugins in `directory`, register the tools of those that are enabled and trusted,
    /// and return them (the CLI and `see mcp` use this so plugin tools appear there too).
    public static func loadInstalled(into registry: ToolRegistry, directory: URL = PluginLoader.defaultDirectory,
                                     pythonInterpreter: String? = nil) -> (host: PluginHost, runnable: [Plugin], all: [Plugin], errors: [PluginLoadError]) {
        let host = PluginHost(registry: registry, pythonInterpreter: pythonInterpreter)
        let (plugins, errors) = PluginLoader.load(from: directory)
        let store = PluginStateStore(pluginsDirectory: directory)
        let runnable = plugins.filter { store.isRunnable($0) }
        var errs = errors
        for p in runnable {
            for problem in host.registerTools(of: p) {
                errs.append(PluginLoadError(directory: p.directory, pluginID: p.id, message: problem))
            }
        }
        return (host, runnable, plugins, errs)
    }

    // MARK: JavaScript glue

    static let progressMarker = "\u{1}see.progress "

    /// The `plugin` API, installed in front of the entry script on the same line (so the
    /// script's line numbers are unchanged), and the dispatch call after it.
    static let jsPrelude = #"const plugin = (function () { 'use strict'; const h = Object.create(null); const HOOKS = ['open', 'rename', 'cursor', 'analysis']; function reg(k, i, f) { if (typeof i !== 'string' || !i) throw new TypeError('plugin.' + k + ': id must be a non-empty string'); if (typeof f !== 'function') throw new TypeError('plugin.' + k + ': handler must be a function'); h[k + ':' + i] = f; } return Object.freeze({ command: (i, f) => reg('command', i, f), addressAction: (i, f) => reg('action', i, f), analysisPass: (i, f) => reg('pass', i, f), panel: (i, f) => reg('panel', i, f), on: (e, f) => { if (!HOOKS.includes(e)) throw new TypeError('plugin.on: unknown event ' + e + '; expected one of ' + HOOKS.join(', ')); reg('hook', e, f); }, tool: (n, f) => reg('tool', n, f), table: (columns, rows, title) => ({ type: 'table', title: title == null ? null : title, columns: columns, rows: rows.map(r => Array.isArray(r) ? r : columns.map(c => r[c])) }), tree: (nodes, title) => ({ type: 'tree', title: title == null ? null : title, nodes: nodes }), text: (text, title) => ({ type: 'text', title: title == null ? null : title, text: String(text), monospaced: true }), node: (label, address, children) => ({ label: String(label), address: address == null ? null : see.addr(address), children: children || [] }), __handler: (k, i) => h[k + ':' + i] }); })(); see.plugin = plugin; "#

    static func jsProgram(entry: String, dispatch: PluginDispatch) -> String {
        let d = JSONValue.object(["kind": .string(dispatch.kind.rawValue), "id": .string(dispatch.id), "context": dispatch.context]).jsonString()
        let marker = progressMarker.unicodeScalars.map { $0.isASCII && $0.value >= 0x20 ? String($0) : String(format: "\\u%04x", $0.value) }.joined()
        let decorator = ["command": "command", "action": "addressAction", "pass": "analysisPass", "panel": "panel", "hook": "on", "tool": "tool"][dispatch.kind.rawValue] ?? dispatch.kind.rawValue
        return jsPrelude + entry + """

        ;return (function (d) {
          const f = plugin.__handler(d.kind, d.id);
          if (!f) throw new see.SeeError({ code: 'not_found', message: 'the plugin registered no handler for ' + d.kind + " '" + d.id + "'", remediation: "Register it in the entry script, e.g. plugin.\(decorator)('" + d.id + "', ctx => …)." });
          const c = d.context || {};
          const ctx = {
            binaryId: c.binary || null, address: c.address || null, event: c.event || {}, args: c.args, pluginId: c.plugin,
            get binary() { return see.binaryHandle(c.binary); },
            progress(fraction, message) { console.debug('\(marker)' + JSON.stringify({ fraction: fraction == null ? null : fraction, message: message == null ? null : String(message) })); },
            checkCancelled() { see.checkCancelled(); },
          };
          if (d.kind === 'tool') return f(c.args || {}, ctx);
          if (d.kind === 'hook') return f(c.event || {}, ctx);
          return f(ctx);
        })(\(d));
        """
    }
}
