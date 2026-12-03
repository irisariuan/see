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
        subcommands: [ServerServe.self, ServerAddUser.self, ServerRemoveUser.self, ServerUsers.self, ServerSetRole.self,
                      ServerGrant.self, ServerRevoke.self, ServerAccess.self, ServerRollback.self,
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
    @Option(help: "PKCS#12 file (.p12) with the server certificate and key; enables HTTPS.") var tlsP12: String?
    @Option(help: "Environment variable holding the PKCS#12 password.") var tlsPasswordEnv = "SEE_TEAM_TLS_PASSWORD"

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
        var tls: TeamTLSIdentity?
        if let tlsP12 {
            let password = ProcessInfo.processInfo.environment[tlsPasswordEnv] ?? ""
            do throws(SeeError) { tls = try TeamTLSIdentity(p12: URL(fileURLWithPath: (tlsP12 as NSString).expandingTildeInPath), password: password) } catch { Context.fail(error) }
        }
        do throws(SeeError) { try await server.start(host: host, port: p, tls: tls) } catch { Context.fail(error) }
        print("see team server on \(tls == nil ? "http" : "https")://\(host):\(server.port) (database \(store.url.path))")
        if let tls {
            print("certificate SHA-256 \(tls.fingerprint) (clients: `see server login --pin \(tls.fingerprint)`)")
        } else if host != "127.0.0.1" && host != "localhost" {
            FileHandle.standardError.write(Data("warning: plain HTTP on \(host); use --tls-p12 or a TLS proxy so tokens are not sent in clear\n".utf8))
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
        for u in openStore(db).users() { print("\(u.name)\t\(u.role.rawValue)\t\(u.created)") }
    }
}

private func parseRole(_ s: String) -> TeamRole {
    guard let r = TeamRole(rawValue: s.lowercased()) else { Context.fail(.invalidArgument(field: "role", message: "admin, writer, reader or none")) }
    return r
}

struct ServerSetRole: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "set-role", abstract: "Set a user's role: admin, writer (default) or reader.")
    @Argument var name: String
    @Argument(help: "admin, writer or reader.") var role: String
    @Option(help: "Database path.") var db: String?
    func run() async throws {
        do throws(SeeError) { try openStore(db).setRole(name, parseRole(role)) } catch { Context.fail(error) }
        print("\(name) is now \(role.lowercased())")
    }
}

struct ServerGrant: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "grant",
        abstract: "Give a user access to one project (binary SHA-256). A project with any grant is restricted to the users granted (and admins).")
    @Argument(help: "Binary SHA-256.") var sha256: String
    @Argument var user: String
    @Option(help: "reader or writer (capped by the user's role); none blocks the user.") var level = "writer"
    @Option(help: "Database path.") var db: String?
    func run() async throws {
        let store = openStore(db)
        guard store.role(of: user) != nil else { Context.fail(.notFound("no user \(user)")) }
        do throws(SeeError) { try store.grant(binarySha256: sha256, user: user, level: min(parseRole(level), .writer)) } catch { Context.fail(error) }
        print("\(user): \(level.lowercased()) on \(sha256.lowercased())")
    }
}

struct ServerRevoke: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "revoke", abstract: "Remove a user's grant on one project (a project with no grants left is open to all users).")
    @Argument(help: "Binary SHA-256.") var sha256: String
    @Argument var user: String
    @Option(help: "Database path.") var db: String?
    func run() async throws {
        do throws(SeeError) { try openStore(db).grant(binarySha256: sha256, user: user, level: nil) } catch { Context.fail(error) }
        print("revoked \(user) on \(sha256.lowercased())")
    }
}

struct ServerAccess: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "access", abstract: "Show a project's access list.")
    @Argument(help: "Binary SHA-256.") var sha256: String
    @Option(help: "Database path.") var db: String?
    func run() async throws {
        let list = openStore(db).access(binarySha256: sha256)
        if list.isEmpty { print("open to every user (by role)") }
        for (u, l) in list.sorted(by: { $0.key < $1.key }) { print("\(u)\t\(l.rawValue)") }
    }
}

struct ServerRollback: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "rollback", abstract: "Restore an earlier version of one shared function record.")
    @Argument(help: "Binary SHA-256.") var sha256: String
    @Argument(help: "Function address (hex).") var address: String
    @Option(help: "Architecture (CPUArchitecture raw value, as pushed).") var architecture: String
    @Option(help: "History index, oldest first; -1 is the newest earlier version.") var version: Int = -1
    @Option(help: "User recorded on the restored version.") var user = "admin"
    @Option(help: "Database path.") var db: String?
    func run() async throws {
        guard let a = TeamWire.parseHex(address) else { Context.fail(.invalidArgument(field: "address", message: "not hex")) }
        do throws(SeeError) {
            let r = try openStore(db).rollback(binarySha256: sha256, architecture: architecture, address: a, version: version, user: user)
            print("restored \(r.name) at \(TeamWire.hex(a))")
        } catch { Context.fail(error) }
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
    @Option(help: "SHA-256 of the server certificate to pin (printed by `see server serve --tls-p12`).") var pin: String?
    func run() async throws {
        guard let token = token ?? ProcessInfo.processInfo.environment["SEE_TEAM_TOKEN"], !token.isEmpty else {
            Context.fail(.invalidArgument(field: "token", message: "pass --token or set SEE_TEAM_TOKEN"))
        }
        let cfg = TeamServerConfiguration(url: url, token: token, allowInsecure: allowInsecure, projectSharing: projectSharing, pinnedCertificateSHA256: pin)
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
