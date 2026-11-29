public import Foundation
import Darwin

/// A read-only memory-mapped file. Bytes are never copied: loaders, the SLEIGH bridge and the
/// decompiler all read through pointers into this mapping. Immutable after creation.
public final class MappedFile: @unchecked Sendable {
    public let url: URL
    public let size: Int
    public let base: UnsafeRawPointer
    private let fd: Int32

    public init(url: URL) throws(SeeError) {
        self.url = url
        let fd = open(url.path, O_RDONLY)
        guard fd >= 0 else { throw .io("cannot open \(url.path): \(String(cString: strerror(errno)))") }
        var st = stat()
        guard fstat(fd, &st) == 0 else {
            close(fd)
            throw .io("cannot stat \(url.path)")
        }
        let size = Int(st.st_size)
        guard size > 0 else {
            close(fd)
            throw .malformed("file is empty: \(url.path)")
        }
        guard let p = mmap(nil, size, PROT_READ, MAP_PRIVATE, fd, 0), p != MAP_FAILED else {
            close(fd)
            throw .io("mmap failed for \(url.path)")
        }
        madvise(p, size, MADV_RANDOM)
        self.fd = fd
        self.size = size
        self.base = UnsafeRawPointer(p)
    }

    deinit {
        munmap(UnsafeMutableRawPointer(mutating: base), size)
        close(fd)
    }

    public var bytes: UnsafeRawBufferPointer { UnsafeRawBufferPointer(start: base, count: size) }

    /// SHA-256 of the file contents (hex), computed in chunks.
    public func sha256() -> String { SHA256Hasher.hex(bytes) }
}
