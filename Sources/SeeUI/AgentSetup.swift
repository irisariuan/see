import Foundation
import AppKit

/// One-click MCP setup: adds a `see` server to an AI app's own configuration file, keeping
/// everything else in it. The previous file is saved next to it as `<name>.see-backup`.
nonisolated struct AgentClient: Identifiable, Sendable {
    enum Format: Sendable, Equatable {
        /// JSON object with the servers under `key`; `typed` adds `"type": "stdio"`.
        case json(key: String, typed: Bool)
        /// Codex `config.toml`, `[mcp_servers.see]`.
        case toml
    }

    enum Status: Equatable { case absent, configured, different }

    struct Failure: LocalizedError {
        let errorDescription: String?
    }

    let id: String
    let name: String
    /// Config file, relative to the home folder.
    let config: String
    let format: Format
    /// Any of these existing means the app is installed. `~/` is the home folder.
    let markers: [String]
    var home = FileManager.default.homeDirectoryForCurrentUser

    var configURL: URL { home.appendingPathComponent(config) }

    var isInstalled: Bool {
        markers.contains {
            let path = $0.hasPrefix("~/") ? home.appendingPathComponent(String($0.dropFirst(2))).path : $0
            return FileManager.default.fileExists(atPath: path)
        }
    }

    static let all: [AgentClient] = [
        .init(id: "claude", name: "Claude", config: "Library/Application Support/Claude/claude_desktop_config.json",
              format: .json(key: "mcpServers", typed: false),
              markers: ["/Applications/Claude.app", "~/Library/Application Support/Claude"]),
        .init(id: "claude-code", name: "Claude Code", config: ".claude.json",
              format: .json(key: "mcpServers", typed: true),
              markers: ["~/.claude.json", "~/.claude", "~/.local/bin/claude"]),
        .init(id: "codex", name: "ChatGPT & Codex", config: ".codex/config.toml", format: .toml,
              markers: ["/Applications/ChatGPT.app", "/Applications/Codex.app", "~/.codex"]),
        .init(id: "lm-studio", name: "LM Studio", config: ".lmstudio/mcp.json",
              format: .json(key: "mcpServers", typed: false),
              markers: ["/Applications/LM Studio.app", "~/.lmstudio"]),
        .init(id: "cursor", name: "Cursor", config: ".cursor/mcp.json",
              format: .json(key: "mcpServers", typed: false),
              markers: ["/Applications/Cursor.app", "~/.cursor"]),
        .init(id: "vscode", name: "VS Code", config: "Library/Application Support/Code/User/mcp.json",
              format: .json(key: "servers", typed: true),
              markers: ["/Applications/Visual Studio Code.app", "~/Library/Application Support/Code"]),
    ]

    func status(command: String, args: [String]) -> Status {
        guard let text = try? read() else { return .absent }
        switch format {
        case .json(let key, _):
            guard let entry = ((try? parse(text))?[key] as? [String: Any])?["see"] as? [String: Any] else { return .absent }
            return entry["command"] as? String == command && entry["args"] as? [String] == args ? .configured : .different
        case .toml:
            let lines = text.components(separatedBy: "\n")
            guard let section = Self.tomlSection(lines) else { return .absent }
            let body = lines[section].map { $0.trimmingCharacters(in: .whitespaces) }
            return Self.tomlEntry(command: command, args: args).allSatisfy(body.contains) ? .configured : .different
        }
    }

    /// Adds or updates the `see` entry. Throws without writing if the file can't be edited safely.
    func install(command: String, args: [String]) throws {
        let old = try read()
        let new: String
        switch format {
        case .json(let key, let typed):
            var root = try parse(old)
            guard var servers = root[key, default: [String: Any]()] as? [String: Any] else {
                throw Failure(errorDescription: "\"\(key)\" in \(configURL.path) is not an object.")
            }
            var entry = servers["see"] as? [String: Any] ?? [:]
            entry["command"] = command
            entry["args"] = args
            if typed { entry["type"] = "stdio" }
            servers["see"] = entry
            root[key] = servers
            let data = try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
            new = String(decoding: data, as: UTF8.self) + "\n"
        case .toml:
            new = try Self.mergeTOML(old, command: command, args: args)
        }
        try write(new, replacing: old)
    }

    // MARK: Files

    /// Empty when the file doesn't exist; an unreadable file is an error, never overwritten.
    private func read() throws -> String {
        guard FileManager.default.fileExists(atPath: configURL.path) else { return "" }
        return try String(contentsOf: configURL, encoding: .utf8)
    }

    private func write(_ text: String, replacing old: String) throws {
        let files = FileManager.default
        // Write through symlinks (dotfile managers) rather than replacing the link.
        let target = configURL.resolvingSymlinksInPath()
        try files.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
        // These files can hold API keys: keep their permissions, and default to private.
        let mode = (try? files.attributesOfItem(atPath: target.path))?[.posixPermissions] ?? 0o600
        if !old.isEmpty {
            let backup = target.appendingPathExtension("see-backup")
            try Data(old.utf8).write(to: backup, options: .atomic)
            try files.setAttributes([.posixPermissions: mode], ofItemAtPath: backup.path)
        }
        try Data(text.utf8).write(to: target, options: .atomic)
        try files.setAttributes([.posixPermissions: mode], ofItemAtPath: target.path)
    }

    private func parse(_ text: String) throws -> [String: Any] {
        if text.allSatisfy(\.isWhitespace) { return [:] }
        guard let root = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else {
            throw Failure(errorDescription: "\(configURL.path) is not plain JSON (comments or a syntax error). Add the entry by hand.")
        }
        return root
    }

    // MARK: TOML

    private static func tomlString(_ s: String) -> String {
        "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }

    private static func tomlEntry(command: String, args: [String]) -> [String] {
        ["command = \(tomlString(command))", "args = [\(args.map(tomlString).joined(separator: ", "))]"]
    }

    /// Lines of the `[mcp_servers.see]` table body (without its header).
    private static func tomlSection(_ lines: [String]) -> Range<Int>? {
        let header = /\s*\[\s*mcp_servers\s*\.\s*(see|"see"|'see')\s*\]\s*(#.*)?/
        guard let start = lines.firstIndex(where: { $0.wholeMatch(of: header) != nil }) else { return nil }
        let end = lines[(start + 1)...].firstIndex { $0.wholeMatch(of: /\s*\[\[?[^\[\],]+\]\]?\s*(#.*)?/) != nil }
        return (start + 1)..<(end ?? lines.count)
    }

    /// Replaces `command` and `args`, keeping other keys (env, timeouts) and every other table.
    static func mergeTOML(_ text: String, command: String, args: [String]) throws -> String {
        var lines = text.components(separatedBy: "\n")
        let entry = tomlEntry(command: command, args: args)
        if let section = tomlSection(lines) {
            var kept: [String] = []
            var depth = 0  // open brackets of a multi-line value being dropped
            for line in lines[section] {
                let replaced = depth > 0 || line.prefixMatch(of: /\s*(command|args)\s*=/) != nil
                if replaced {
                    // Brackets inside strings don't count.
                    let bare = line.replacing(/"(\\.|[^"\\])*"|'[^']*'/, with: "").prefix { $0 != "#" }
                    depth += bare.count { $0 == "[" } - bare.count { $0 == "]" }
                } else {
                    kept.append(line)
                }
            }
            lines.replaceSubrange(section, with: entry + kept)
            return lines.joined(separator: "\n")
        }
        // Dotted keys or an inline table would clash with a new table and break the file.
        let inline = /(?m)^\s*(mcp_servers\s*(\.\s*see(?![A-Za-z0-9_-])|=)|\[mcp_servers\]\s*\n([^\[\n].*\n|\n)*?\s*see\s*[.=])/
        if text.contains(inline) {
            throw Failure(errorDescription: "config.toml defines mcp_servers inline. Add the entry by hand.")
        }
        var head = text
        while head.hasSuffix("\n") { head.removeLast() }
        if !head.isEmpty { head += "\n\n" }
        return head + (["[mcp_servers.see]"] + entry).joined(separator: "\n") + "\n"
    }
}
