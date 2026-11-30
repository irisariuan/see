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

    private let marksLock = NSLock()
    private var marks: Set<String> = []

    /// Records that a one-time change to this private mapping (e.g. load-time relocation of an
    /// object file) was made. Returns true the first time `key` is marked, false afterwards.
    public func mark(_ key: String) -> Bool {
        marksLock.lock(); defer { marksLock.unlock() }
        return marks.insert(key).inserted
    }

    /// Bytes as stored on disk (the private mapping may hold load-time or patched changes).
    public func diskBytes(at offset: Int, count: Int) -> [UInt8]? {
        guard offset >= 0, count >= 0, offset <= size, count <= size - offset else { return nil }
        var out = [UInt8](repeating: 0, count: count)
        let n = out.withUnsafeMutableBytes { pread(fd, $0.baseAddress, count, off_t(offset)) }
        return n == count ? out : nil
    }

    /// Writes into the private (copy-on-write) mapping. The file on disk is never modified.
    /// Callers own the consequences: every reader of the mapping sees the new bytes.
    public func writePrivate(_ newBytes: [UInt8], at offset: Int) -> Bool {
        guard !newBytes.isEmpty else { return true }
        guard offset >= 0, newBytes.count <= size - offset else { return false }
        let page = Int(getpagesize())
        let mutableBase = UnsafeMutableRawPointer(mutating: base)
        let pageStart = offset & ~(page - 1)
        let pageEnd = min((offset + newBytes.count + page - 1) & ~(page - 1), (size + page - 1) & ~(page - 1))
        guard mprotect(mutableBase + pageStart, pageEnd - pageStart, PROT_READ | PROT_WRITE) == 0 else { return false }
        newBytes.withUnsafeBytes { (mutableBase + offset).copyMemory(from: $0.baseAddress!, byteCount: newBytes.count) }
        mprotect(mutableBase + pageStart, pageEnd - pageStart, PROT_READ)
        return true
    }

    /// SHA-256 of the file contents (hex), computed in chunks.
    public func sha256() -> String { SHA256Hasher.hex(bytes) }
}
