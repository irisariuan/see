import SeeCore
import SeeAnalysis
import SeeDebugger
import Foundation

/// Remote targets (gdb-remote / LLDB platforms) and core files. Sessions these tools create are
/// ordinary debug sessions: debug_state, debug_registers, debug_backtrace, debug_threads,
/// debug_read_memory and (for live remote targets) debug_continue / debug_step all apply.
enum DebuggerRemoteTools {
    static var manager: DebuggerManager { .shared }

    /// binary_id, else an opened binary at `path`.
    static func binding(_ args: ToolArguments, pathKey: String) throws(SeeError) -> (StaticBinding?, String?) {
        if args.optionalString("binary_id") != nil {
            let s = try args.session()
            return (DebuggerTools.binding(for: s), s.path)
        }
        guard let p = args.optionalString(pathKey) else { return (nil, nil) }
        let path = (p as NSString).expandingTildeInPath
        return (DebuggerTools.binding(path: path, in: args.workspace), path)
    }

    /// Link to an opened binary whose UUID/path matches the main module LLDB found.
    static func autoLink(_ d: DebugSession, _ st: DebugState, _ args: ToolArguments) async -> DebugState {
        guard await d.binding == nil, let m = st.mainModule else { return st }
        guard let s = args.workspace.sessions().first(where: { StaticBinding(binaryID: $0.id, program: $0.program).matches(uuid: m.uuid, path: m.path) }) else { return st }
        try? await d.link(DebuggerTools.binding(for: s))
        return (try? await d.state()) ?? st
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "debug_connect", title: "Debug: connect to remote target",
            description: "Connect LLDB to a remote debug stub or platform. mode=gdb-remote (default) speaks the GDB remote protocol to gdbserver, qemu-user/qemu-system `-g`, OpenOCD / J-Link GDB servers, debugserver or `lldb-server gdbserver` at `url` (\"host:port\" or \"connect://host:port\"). mode=platform runs `platform connect` (platform: remote-linux, remote-ios, remote-macosx, remote-android, …) and then attaches to pid/name or launches remote_path. Give binary_id (or path) of the local copy of the program for symbols and static addresses; for raw firmware LLDB cannot read, the static address space maps with `slide` (default 0, no ASLR). `arch` is an arch or triple hint for bare-metal stubs (e.g. armv7m, aarch64-unknown-none). Continuing RUNS CODE ON THE REMOTE TARGET; a stub's target usually stops on connect. When the session ends the remote process is detached (left running) unless kill_on_close. Returns debug_id." + DebuggerTools.untrustedNote,
            inputSchema: Schema.object([
                "url": Schema.string("host:port, connect://host:port or unix-connect:// path."),
                "mode": Schema.enumeration("gdb-remote (process connect) or platform (platform connect).", RemoteMode.allCases.map(\.rawValue)),
                "platform": Schema.string("For mode=platform: LLDB platform name (default remote-linux)."),
                "binary_id": Schema.string("Opened binary the target runs (links static addresses and names)."),
                "path": Schema.string("Local executable/firmware path, if not using binary_id."),
                "arch": Schema.string("Arch or triple hint (armv7m, thumbv7em-none-eabi, aarch64-unknown-linux-gnu, x86_64, …)."),
                "language": Schema.string("LLDB target.language hint (c, c++, swift, rust, objc)."),
                "slide": Schema.string("Runtime − static address for images without a dynamic loader, as hex (\"0x0\") or decimal. Default 0."),
                "pid": Schema.integer("mode=platform: remote process id to attach to.", min: 1),
                "name": Schema.string("mode=platform: remote process name to attach to."),
                "remote_path": Schema.string("mode=platform: executable path on the remote to launch (stops at entry)."),
                "args": Schema.array("mode=platform launch arguments.", items: Schema.string("Argument.")),
                "packet_timeout": Schema.integer("gdb-remote packet timeout in seconds (slow JTAG probes).", min: 1, max: 600),
                "kill_on_close": Schema.boolean("Kill the remote process when the session ends instead of detaching.", default: false),
                "timeout": DebuggerTools.timeout,
            ], required: ["url"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false, openWorld: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (bind, path) = try binding(args, pathKey: "path")
            let modeText = args.optionalString("mode") ?? RemoteMode.gdbRemote.rawValue
            guard let mode = RemoteMode(rawValue: modeText) else { throw .invalidArgument(field: "mode", message: "gdb-remote or platform") }
            var slide: Int64?
            if let s = args.optionalString("slide")?.trimmingCharacters(in: .whitespaces) {
                let neg = s.hasPrefix("-")
                let body = neg ? String(s.dropFirst()) : s
                let v = body.lowercased().hasPrefix("0x") ? UInt64(body.dropFirst(2), radix: 16) : UInt64(body)
                guard let v, v <= UInt64(Int64.max) else { throw .invalidArgument(field: "slide", message: "hex (0x…) or decimal") }
                slide = neg ? -Int64(v) : Int64(v)
            }
            let pid = args.raw["pid"] == nil ? nil : try args.int("pid", default: 0, min: 1)
            let o = RemoteOptions(mode: mode, url: try args.string("url"), platform: args.optionalString("platform"), path: path,
                                  arch: args.optionalString("arch"), language: args.optionalString("language"), slide: slide,
                                  pid: pid, name: args.optionalString("name"), remotePath: args.optionalString("remote_path"),
                                  arguments: try DebuggerTools.stringList(args, "args"),
                                  packetTimeout: args.raw["packet_timeout"] == nil ? nil : try args.int("packet_timeout", default: 5, min: 1, max: 600),
                                  killOnClose: args.bool("kill_on_close", default: false), timeout: try DebuggerTools.timeoutArg(args))
            let (d, st) = try await manager.connect(o, binding: bind)
            return DebuggerTools.stateOutput(await autoLink(d, st, args))
        },
        ToolSpec(
            name: "debug_load_core", title: "Debug: load core file",
            description: "Open a post-mortem core file in LLDB (`target create --core`): Mach-O cores, ELF cores (Linux, FreeBSD, …) and Windows minidumps. The result is a stopped, read-only session: use debug_threads, debug_backtrace, debug_registers and debug_read_memory on its debug_id; continue/step/write are refused. Give binary_id (or executable) for the program that crashed so frames, registers and memory map onto See's static addresses through the slide; an opened binary whose UUID matches is linked automatically. Returns debug_id and a header summary (format, arch, thread and region counts)." + DebuggerTools.untrustedNote,
            inputSchema: Schema.object([
                "path": Schema.string("Core file path."),
                "binary_id": Schema.string("Opened binary the core came from."),
                "executable": Schema.string("Executable path, if not using binary_id."),
                "arch": Schema.string("Arch or triple hint."),
            ], required: ["path"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: false),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let core = (try args.string("path") as NSString).expandingTildeInPath
            let info = try CoreFileInfo.read(path: core)
            let (bind, exe) = try binding(args, pathKey: "executable")
            let (d, st) = try await manager.loadCore(CoreOptions(corePath: core, executablePath: exe, arch: args.optionalString("arch")), binding: bind)
            let final = await autoLink(d, st, args)
            var out = DebuggerTools.stateOutput(final)
            if case .object(var o) = out.structured {
                o["core"] = JSONValue.from(info)
                out = ToolOutput(.object(o), summary: out.summary + " — \(info.format.rawValue), \(info.architecture ?? "?"), \(info.threads) threads", untrusted: true)
            }
            return out
        },
        ToolSpec(
            name: "debug_save_core", title: "Debug: save core file",
            description: "Write a core file of a stopped debug session (style: dirty = modified pages, full, or stack). Load it later with debug_load_core. Dirty cores of small processes are tens of MB; full cores can be GBs.",
            inputSchema: Schema.object([
                "debug_id": DebuggerTools.debugID,
                "path": Schema.string("Output file path."),
                "style": Schema.enumeration("What memory to include.", ["dirty", "full", "stack"]),
            ], required: ["debug_id", "path"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let d = try DebuggerTools.session(args)
            let path = (try args.string("path") as NSString).expandingTildeInPath
            let saved = try await d.saveCore(to: path, style: args.optionalString("style") ?? "dirty")
            return ToolOutput(JSONValue.from(saved), summary: "saved core to \(saved.path)" + (saved.size.map { " (\($0) bytes)" } ?? ""))
        },
    ]
}
