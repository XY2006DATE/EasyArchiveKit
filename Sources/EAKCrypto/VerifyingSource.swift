import EAKCore
import Foundation

/// 在读完时核对长度与校验值。
package final class VerifyingSource: ByteSource {
    private let src: any ByteSource
    private let expectedSize: UInt64?
    private var count: UInt64 = 0
    private var checks: [(any StreamDigest, @Sendable (any StreamDigest) -> Bool)] = []
    private let name: String
    private var finished = false

    package init(_ src: any ByteSource, name: String, size: UInt64?, crc32: UInt32? = nil) {
        self.src = src
        self.name = name
        expectedSize = size
        if let crc32 { add(CRC32()) { ($0 as! CRC32).value == crc32 } }
    }

    package func add(_ digest: any StreamDigest, _ check: @escaping @Sendable (any StreamDigest) -> Bool) {
        checks.append((digest, check))
    }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ n: Int) throws -> Int {
        guard !finished else { return 0 }
        let got = try src.read(dst, n)
        if got == 0 {
            finished = true
            if let expectedSize, expectedSize != count { throw corrupted("\(name) 的长度不符") }
            for (d, ok) in checks where !ok(d) { throw ArchiveKitError.checksumMismatch(name) }
            return 0
        }
        count += UInt64(got)
        if let expectedSize, count > expectedSize { throw corrupted("\(name) 的长度不符") }
        for (d, _) in checks { d.update(dst, got) }
        return got
    }
}
