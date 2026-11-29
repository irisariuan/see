public import SeeTools
public import SeeCore
import MCP
public import Foundation
import System
import Darwin

/// Local endpoint that lets `see mcp --attach` drive the running app: the GUI listens on a
/// Unix domain socket (0600, in Application Support) and serves one MCP session per connection,
/// sharing the app's workspace, cursor and undo stack. The CLI side is a byte proxy.
public enum AttachSocket {
    public static var socketURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("See", isDirectory: true)
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        return base.appendingPathComponent("mcp.sock")
    }

    static func makeAddress(_ path: String) -> sockaddr_un? {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for (i, b) in bytes.enumerated() { buf[i] = b }
            buf[bytes.count] = 0
        }
        return addr
    }

    /// GUI side: accept connections forever on a background thread.
    public final class Listener: @unchecked Sendable {
        private var fd: Int32 = -1
        private let registry: ToolRegistry
        public let path: String

        public init(registry: ToolRegistry, path: String = AttachSocket.socketURL.path) {
            self.registry = registry
            self.path = path
        }

        public func start() throws(SeeError) {
            unlink(path)
            fd = socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0, var addr = makeAddress(path) else { throw .io("cannot create MCP socket") }
            let rc = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
            guard rc == 0 else { throw .io("cannot bind \(path): \(String(cString: strerror(errno)))") }
            chmod(path, 0o600)
            guard listen(fd, 8) == 0 else { throw .io("cannot listen on \(path)") }
            let listenFD = fd
            let registry = self.registry
            Thread.detachNewThread {
                while true {
                    let client = accept(listenFD, nil, nil)
                    if client < 0 { if errno == EINTR { continue }; break }
                    Task.detached {
                        let server = await SeeMCPServer.make(registry: registry)
                        let transport = StdioTransport(input: FileDescriptor(rawValue: client), output: FileDescriptor(rawValue: client))
                        do {
                            try await server.start(transport: transport)
                            await server.waitUntilCompleted()
                        } catch {}
                        close(client)
                    }
                }
            }
        }

        public func stop() {
            if fd >= 0 { close(fd); fd = -1 }
            unlink(path)
        }
    }

    /// CLI side: connect and shuttle bytes between stdio and the socket until either closes.
    public static func proxyStdio(path: String = socketURL.path) throws(SeeError) -> Never {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0, var addr = makeAddress(path) else { throw .io("cannot create socket") }
        let rc = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard rc == 0 else {
            throw .capabilityUnavailable("See.app is not running or MCP attach is disabled (no listener at \(path)). Open the app, or run `see mcp` for a headless server.")
        }
        func pump(_ from: Int32, _ to: Int32) {
            var buf = [UInt8](repeating: 0, count: 65536)
            while true {
                let n = read(from, &buf, buf.count)
                if n <= 0 { break }
                var off = 0
                while off < n {
                    let w = buf.withUnsafeBytes { write(to, $0.baseAddress! + off, n - off) }
                    if w <= 0 { return }
                    off += w
                }
            }
        }
        Thread.detachNewThread {
            pump(STDIN_FILENO, fd)
            shutdown(fd, SHUT_WR)
        }
        pump(fd, STDOUT_FILENO)
        exit(0)
    }
}
