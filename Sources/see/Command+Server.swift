import ArgumentParser
import Foundation
import SeeCore
import SeeTools
import SeeSimilarity

/// `see server` — host a team function-metadata database, manage its users, and point this
/// machine's clients at one (docs/team-server.md).
struct Server: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "server",
        abstract: "Host or connect to a team function-metadata server.",
        subcommands: [ServerServe.self, ServerAddUser.self, ServerRemoveUser.self, ServerUsers.self,
                      ServerLogin.self, ServerLogout.self, ServerStatus.self]
    )
}

private func openStore(_ path: String?) -> TeamStore {
    let url = path.map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath) } ?? TeamStore.defaultURL
    do throws(SeeError) { return try TeamStore(url: url) } catch { Context.fail(error) }
}

struct ServerServe: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "serve", abstract: "Run the server (until interrupted).")
    @Option(help: "Database path (default: ~/Library/Application Support/See/TeamServer/team.seeteam).") var db: String?
    @Option(help: "Address to listen on: 127.0.0.1 (this machine only) or 0.0.0.0 (every interface).") var host = "127.0.0.1"
    @Option(help: "TCP port.") var port: Int = Int(TeamWire.defaultPort)
    @Flag(help: "Log every request to stderr.") var verbose = false

    func run() async throws {
        let store = openStore(db)
        if store.users().isEmpty {
            FileHandle.standardError.write(Data("no users yet: add one with `see server add-user NAME\(db.map { " --db \($0)" } ?? "")`\n".utf8))
        }
        let verbose = verbose
        let server = TeamServer(store: store) { line in
            if verbose { FileHandle.standardError.write(Data("[\(ISO8601DateFormatter().string(from: Date()))] \(line)\n".utf8)) }
        }
        guard let p = UInt16(exactly: port) else { Context.fail(.invalidArgument(field: "port", message: "invalid port \(port)")) }
        do throws(SeeError) { try await server.start(host: host, port: p) } catch { Context.fail(error) }
        print("see team server on http://\(host):\(server.port) (database \(store.url.path))")
        if host != "127.0.0.1" && host != "localhost" {
            FileHandle.standardError.write(Data("warning: plain HTTP on \(host); put the server behind a TLS proxy so tokens are not sent in clear\n".utf8))
        }
        while true { try await Task.sleep(for: .seconds(3600)) }
    }
}

struct ServerAddUser: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "add-user", abstract: "Add a user (or issue a new token for one) and print the token.")
    @Argument(help: "User name recorded on what they push.") var name: String
    @Option(help: "Database path.") var db: String?
    func run() async throws {
        let store = openStore(db)
        do throws(SeeError) {
            let token = try store.addUser(name)
            print(token)
            FileHandle.standardError.write(Data("token for \(name) (shown once; only its hash is stored)\n".utf8))
        } catch { Context.fail(error) }
    }
}

struct ServerRemoveUser: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "remove-user", abstract: "Revoke a user's token (their records stay).")
    @Argument var name: String
    @Option(help: "Database path.") var db: String?
    func run() async throws {
        if !openStore(db).removeUser(name) { Context.fail(.notFound("no user \(name)")) }
        print("removed \(name)")
    }
}

struct ServerUsers: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "users", abstract: "List users.")
    @Option(help: "Database path.") var db: String?
    func run() async throws {
        for u in openStore(db).users() { print("\(u.name)\t\(u.created)") }
    }
}

struct ServerLogin: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "login",
        abstract: "Configure this machine's team server (used by the CLI, the MCP tools and the app). Checks the token first.")
    @Option(help: "Server URL, e.g. https://see.example.com or http://127.0.0.1:7878.") var url: String
    @Option(help: "Token from `see server add-user` (or set SEE_TEAM_TOKEN).") var token: String?
    @Flag(help: "Allow plain http:// to another machine (the token is sent in clear).") var allowInsecure = false
    @Flag(help: "Enable project sharing in the app for binaries you open.") var projectSharing = false
    func run() async throws {
        guard let token = token ?? ProcessInfo.processInfo.environment["SEE_TEAM_TOKEN"], !token.isEmpty else {
            Context.fail(.invalidArgument(field: "token", message: "pass --token or set SEE_TEAM_TOKEN"))
        }
        let cfg = TeamServerConfiguration(url: url, token: token, allowInsecure: allowInsecure, projectSharing: projectSharing)
        do throws(SeeError) {
            let st = try await TeamClient(cfg).status()
            try cfg.save()
            print("signed in to \(url) as \(st.user); configuration in \(TeamServerConfiguration.fileURL.path)")
        } catch { Context.fail(error) }
    }
}

struct ServerLogout: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "logout", abstract: "Remove the team server configuration (turns network use off).")
    func run() async throws {
        TeamServerConfiguration.remove()
        print("removed \(TeamServerConfiguration.fileURL.path)")
    }
}

struct ServerStatus: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "status", abstract: "Show the configured team server and its status.")
    @Option(help: "Output format.") var format: OutputFormat = .text
    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let out: ToolOutput
        do { out = try await reg.call("team_server_status", arguments: [:]) } catch { Context.fail(error) }
        emit(out, format: format) { _ in out.summary }
    }
}
