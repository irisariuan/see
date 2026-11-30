import Testing
import Foundation
@testable import SeeUI

@Suite struct AgentSetupTests {
    let command = "/Applications/See.app/Contents/Helpers/see"
    let args = ["mcp", "--attach"]

    /// Every client, redirected to a temporary home folder.
    func clients() -> [AgentClient] {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        return AgentClient.all.map { var c = $0; c.home = home; return c }
    }

    @Test func installCreatesThenReportsConfigured() throws {
        for client in clients() {
            #expect(client.status(command: command, args: args) == .absent)
            try client.install(command: command, args: args)
            #expect(client.status(command: command, args: args) == .configured, "\(client.id)")
            #expect(client.status(command: command, args: ["mcp"]) == .different, "\(client.id)")
        }
    }

    @Test func jsonKeepsOtherSettingsAndBacksUp() throws {
        let client = clients()[0]
        let old = #"{"theme":"dark","mcpServers":{"other":{"command":"x"},"see":{"command":"old","env":{"A":"1"}}}}"#
        try FileManager.default.createDirectory(at: client.configURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(old.utf8).write(to: client.configURL)
        try client.install(command: command, args: args)
        let root = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: client.configURL)) as? [String: Any])
        let servers = try #require(root["mcpServers"] as? [String: Any])
        #expect(root["theme"] as? String == "dark")
        #expect(servers["other"] != nil)
        #expect((servers["see"] as? [String: Any])?["env"] as? [String: String] == ["A": "1"])
        #expect(try String(contentsOf: client.configURL.appendingPathExtension("see-backup"), encoding: .utf8) == old)
    }

    @Test func invalidJSONIsLeftAlone() throws {
        let client = clients()[0]
        try FileManager.default.createDirectory(at: client.configURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("{ // comment\n}".utf8).write(to: client.configURL)
        #expect(throws: AgentClient.Failure.self) { try client.install(command: command, args: args) }
        #expect(try String(contentsOf: client.configURL, encoding: .utf8) == "{ // comment\n}")
    }

    @Test func tomlReplacesOnlyCommandAndArgs() throws {
        let old = """
        model = "x"

        [mcp_servers.see]
        command = "old"
        args = [
          "a]",
          "b",
        ]
        startup_timeout_sec = 20

        [mcp_servers.see.env]
        A = "1"

        [other]
        command = "keep"
        """
        let new = try AgentClient.mergeTOML(old, command: "new", args: ["mcp"])
        #expect(new == """
        model = "x"

        [mcp_servers.see]
        command = "new"
        args = ["mcp"]
        startup_timeout_sec = 20

        [mcp_servers.see.env]
        A = "1"

        [other]
        command = "keep"
        """)
    }

    @Test func tomlAppendsAndRejectsInlineTables() throws {
        #expect(try AgentClient.mergeTOML("a = 1\n", command: "c", args: [])
            == "a = 1\n\n[mcp_servers.see]\ncommand = \"c\"\nargs = []\n")
        for inline in ["mcp_servers.see.command = \"x\"", "mcp_servers = {}", "[mcp_servers]\nsee = { command = \"x\" }\n"] {
            #expect(throws: AgentClient.Failure.self) { try AgentClient.mergeTOML(inline, command: "c", args: []) }
        }
    }
}
