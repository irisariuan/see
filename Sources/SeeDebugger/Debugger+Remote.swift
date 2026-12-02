import Foundation
public import SeeCore

// Remote targets (gdb-remote, LLDB platforms) and post-mortem core files. Everything goes
// through LLDB (RemoteDriverSource.python); See has no RSP client of its own because LLDB's
// gdb-remote plugin already speaks to gdbserver, qemu, OpenOCD, J-Link and debugserver.

/// How to reach a remote target.
public enum RemoteMode: String, Sendable, CaseIterable, Codable {
    /// `process connect --plugin gdb-remote <url>`: gdbserver, qemu-user / qemu-system `-g`,
    /// OpenOCD / J-Link GDB servers, debugserver, `lldb-server gdbserver`.
    case gdbRemote = "gdb-remote"
    /// `platform select <name>; platform connect <url>`, then attach or launch.
    case platform
}

public struct RemoteOptions: Sendable {
    public var mode: RemoteMode
    /// "host:port", "connect://host:port", "unix-connect://…". Bare host:port gets connect://.
    public var url: String
    /// LLDB platform for `.platform` (remote-linux, remote-ios, remote-macosx, remote-android, …).
    public var platform: String?
    /// Local copy of the executable/firmware, for symbols and the static mapping.
    public var path: String?
    /// Arch or triple hint when LLDB cannot tell (bare-metal stubs): "armv7m", "aarch64-unknown-linux-gnu", …
    public var arch: String?
    /// LLDB `target.language` (c, c++, swift, rust, …).
    public var language: String?
    /// Runtime − static for images without a dynamic loader (firmware, raw blobs). Default 0.
    public var slide: Int64?
    /// Platform mode: attach to this pid or process name, or launch `remotePath`.
    public var pid: Int?
    public var name: String?
    public var remotePath: String?
    public var arguments: [String]
    /// gdb-remote packet timeout in seconds (slow JTAG probes).
    public var packetTimeout: Int?
    /// Kill the remote process when the session ends (default: detach and leave it running).
    public var killOnClose: Bool
    public var timeout: Double

    public init(mode: RemoteMode = .gdbRemote, url: String, platform: String? = nil, path: String? = nil, arch: String? = nil,
                language: String? = nil, slide: Int64? = nil, pid: Int? = nil, name: String? = nil, remotePath: String? = nil,
                arguments: [String] = [], packetTimeout: Int? = nil, killOnClose: Bool = false, timeout: Double = 30) {
        self.mode = mode
        self.url = url
        self.platform = platform
        self.path = path
        self.arch = arch
        self.language = language
        self.slide = slide
        self.pid = pid
        self.name = name
        self.remotePath = remotePath
        self.arguments = arguments
        self.packetTimeout = packetTimeout
        self.killOnClose = killOnClose
        self.timeout = timeout
    }

    /// `host:port` → `connect://host:port`; URLs with a scheme are kept.
    public static func normalizedURL(_ text: String) -> String {
        let t = text.trimmingCharacters(in: .whitespaces)
        return t.contains("://") ? t : "connect://" + t
    }

    public var connectionDescription: String {
        switch mode {
        case .gdbRemote: "gdb-remote \(Self.normalizedURL(url))"
        case .platform: "platform \(platform ?? "remote-linux") \(Self.normalizedURL(url))"
        }
    }
}

public struct CoreOptions: Sendable {
    public var corePath: String
    /// Executable the core came from (for symbols); optional for Mach-O cores (LLDB finds images).
    public var executablePath: String?
    public var arch: String?
    public init(corePath: String, executablePath: String? = nil, arch: String? = nil) {
        self.corePath = corePath
        self.executablePath = executablePath
        self.arch = arch
    }
}

public struct SavedCore: Codable, Sendable {
    public var path: String
    public var size: Int?
}

/// Per-session remote/core details kept by `DebugSession`.
struct RemoteContext: Sendable {
    var kind = "local"
    var connection: String?
    var triple: String?
    var driverNote: String?
    /// Slide to use when the linked binary has no LLDB module (raw firmware/blob).
    var rawSlideCandidate: Int64?
    /// Static addresses equal runtime addresses + slide and every frame is "main".
    var rawImage = false

    var note: String? { driverNote }

    mutating func absorb(_ st: inout DebugState, slide: inout Int64?, hasBinding: Bool) {
        if let t = st.triple { triple = t }
        if let n = st.driverNote { driverNote = n }
        st.driverNote = nil
        if slide == nil, let m = st.mainModule, let f = m.sectionFileAddress?.value, let l = m.sectionLoadAddress?.value {
            slide = Int64(bitPattern: l &- f)
        }
        if slide == nil, hasBinding, st.mainModule?.path == nil, let r = rawSlideCandidate {
            slide = r
            rawImage = true
        }
        st.kind = kind
        st.connection = connection
        st.triple = triple
    }
}

extension DebugSession {
    func connect(_ o: RemoteOptions) async throws(SeeError) -> DebugState {
        try ensureUsable("connect")
        targetPath = o.path
        remote.kind = o.mode == .gdbRemote ? "remote" : "platform"
        remote.connection = o.connectionDescription
        remote.rawSlideCandidate = o.slide ?? 0
        var a: [String: DValue] = ["url": .string(RemoteOptions.normalizedURL(o.url)), "kill_on_close": .bool(o.killOnClose)]
        if let p = o.path { a["path"] = .string(p) }
        if let arch = o.arch ?? binding?.program.image.architecture.rawValue {
            a[arch.contains("-") ? "triple" : "arch"] = .string(arch)
        }
        if let l = o.language { a["language"] = .string(l) }
        if let s = o.slide { a["slide"] = .int(s) }
        if let t = o.packetTimeout { a["packet_timeout"] = .int(Int64(t)) }
        let cmd: String
        switch o.mode {
        case .gdbRemote:
            cmd = "connect"
        case .platform:
            cmd = "platform_connect"
            a["platform"] = .string(o.platform ?? "remote-linux")
            if let pid = o.pid { a["pid"] = .int(Int64(pid)) }
            if let n = o.name { a["name"] = .string(n) }
            if let r = o.remotePath { a["remote_path"] = .string(r) }
            a["args"] = .array(o.arguments.map { .string($0) })
        }
        do { return try await run("connect", cmd, a, wait: o.timeout) } catch {
            if case .engine(let m) = error, m.contains("connect failed") || m.contains("process start failed") {
                throw .capabilityUnavailable("\(m). Check that the stub is listening at \(RemoteOptions.normalizedURL(o.url)), that nothing else is connected to it, and (for platform mode) that lldb-server/debugserver runs in platform mode on the remote.")
            }
            throw error
        }
    }

    func loadCore(_ o: CoreOptions) async throws(SeeError) -> DebugState {
        try ensureUsable("load core")
        targetPath = o.executablePath ?? o.corePath
        remote.kind = "core"
        remote.connection = "core \(o.corePath)"
        var a: [String: DValue] = ["core": .string(o.corePath)]
        if let p = o.executablePath { a["path"] = .string(p) }
        if let arch = o.arch { a["arch"] = .string(arch) }
        return try await run("load core", "load_core", a, wait: 60)
    }

    /// Kind of session: local, remote, platform or core.
    public var targetKind: String { remote.kind }

    /// Write a core file of the stopped process (`style`: dirty, full or stack).
    public func saveCore(to path: String, style: String = "dirty") async throws(SeeError) -> SavedCore {
        try await quick("saving a core file", "save_core", ["path": .string(path), "style": .string(style)])
    }
}

extension DebuggerManager {
    /// Connect to a remote stub or LLDB platform. Continuing runs code on the remote target.
    public func connect(_ o: RemoteOptions, binding: StaticBinding?) async throws(SeeError) -> (DebugSession, DebugState) {
        guard !o.url.trimmingCharacters(in: .whitespaces).isEmpty else { throw .invalidArgument(field: "url", message: "host:port or connect:// URL required") }
        let id = try reserve()
        let d = try await DebugSession.start(id: id, binding: binding)
        do {
            let st = try await d.connect(o)
            register(d)
            return (d, st)
        } catch {
            await d.close()
            throw error
        }
    }

    /// Open a core file (Mach-O core, ELF core or Windows minidump) as a read-only stopped process.
    public func loadCore(_ o: CoreOptions, binding: StaticBinding?) async throws(SeeError) -> (DebugSession, DebugState) {
        guard FileManager.default.isReadableFile(atPath: o.corePath) else { throw .notFound("no readable core file at \(o.corePath)") }
        let info = try CoreFileInfo.read(path: o.corePath)
        let id = try reserve()
        let d = try await DebugSession.start(id: id, binding: binding)
        do {
            var st = try await d.loadCore(o)
            if st.triple == nil { st.triple = info.architecture }
            register(d)
            return (d, st)
        } catch {
            await d.close()
            throw error
        }
    }
}

extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
