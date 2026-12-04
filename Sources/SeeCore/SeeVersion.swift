import Foundation

/// See's version, everywhere it is shown or reported (start page, About window, `see
/// --version`, the MCP server's info): `main(70038c9d+, debug)`, the git branch and short
/// commit (a trailing `+` marks uncommitted changes), then the build configuration.
///
/// The app stamps branch and commit into its Info.plist at build time (`SeeGitBranch`,
/// `SeeGitCommit`). Builds without those keys (the `see` CLI, tests) ask git about the source
/// checkout they were built from, if it is still there.
public enum SeeVersion {
    public static let string = "\(revision.branch)(\(revision.commit), \(configuration))"

    public static var configuration: String {
        #if DEBUG
        "debug"
        #else
        "release"
        #endif
    }

    public static let revision: (branch: String, commit: String) = {
        let info = Bundle.main.infoDictionary ?? [:]
        if let branch = info["SeeGitBranch"] as? String, let commit = info["SeeGitCommit"] as? String {
            return (branch, commit)
        }
        return fromSourceCheckout() ?? ("unknown", "unknown")
    }()

    /// Same rule as the app's build phase, run against the checkout this file was compiled from.
    private static func fromSourceCheckout() -> (branch: String, commit: String)? {
        let source = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
        guard FileManager.default.fileExists(atPath: source),
              let branch = git(["rev-parse", "--abbrev-ref", "HEAD"], in: source),
              var commit = git(["rev-parse", "--short=8", "HEAD"], in: source) else { return nil }
        if let status = git(["status", "--porcelain", "--untracked-files=no"], in: source), !status.isEmpty { commit += "+" }
        return (branch, commit)
    }

    private static func git(_ args: [String], in dir: String) -> String? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        p.arguments = ["-C", dir] + args
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { return nil }
        return String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
