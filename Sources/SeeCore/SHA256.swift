import CryptoKit

enum SHA256Hasher {
    static func hex(_ bytes: UnsafeRawBufferPointer) -> String {
        var h = SHA256()
        let chunk = 1 << 20
        var off = 0
        while off < bytes.count {
            let n = min(chunk, bytes.count - off)
            h.update(bufferPointer: UnsafeRawBufferPointer(rebasing: bytes[off..<off + n]))
            off += n
        }
        return h.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

import Foundation
