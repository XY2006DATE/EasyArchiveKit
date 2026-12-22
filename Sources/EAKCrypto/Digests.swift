import CommonCrypto
import EAKCore
import Foundation
import zlib

package protocol StreamDigest: AnyObject {
    func update(_ p: UnsafePointer<UInt8>, _ count: Int)
}

package final class CRC32: StreamDigest {
    package init() {}
    package private(set) var value: UInt32 = 0
    package func update(_ p: UnsafePointer<UInt8>, _ count: Int) {
        value = UInt32(truncatingIfNeeded: crc32_z(uLong(value), p, count))
    }
    package static func of(_ bytes: [UInt8]) -> UInt32 {
        let c = CRC32()
        bytes.withUnsafeBufferPointer { if let b = $0.baseAddress { c.update(b, $0.count) } }
        return c.value
    }
    package static func of(_ bytes: ArraySlice<UInt8>) -> UInt32 { of(Array(bytes)) }

    /// 单字节查表，供 ZipCrypto 使用。
    package static let table: [UInt32] = (0..<256).map { i in
        var c = UInt32(i)
        for _ in 0..<8 { c = c & 1 != 0 ? 0xEDB8_8320 ^ (c >> 1) : c >> 1 }
        return c
    }
}

package final class CRC64: StreamDigest {
    package init() {}
    private var c: UInt64 = ~0
    package var value: UInt64 { ~c }
    package static let table: [UInt64] = (0..<256).map { i in
        var c = UInt64(i)
        for _ in 0..<8 { c = c & 1 != 0 ? 0xC96C_5795_D787_0F42 ^ (c >> 1) : c >> 1 }
        return c
    }
    package func update(_ p: UnsafePointer<UInt8>, _ count: Int) {
        Self.table.withUnsafeBufferPointer { t in
            var v = c
            for i in 0..<count { v = t[Int(UInt8(truncatingIfNeeded: v) ^ p[i])] ^ (v >> 8) }
            c = v
        }
    }
}

/// LZH 使用的 CRC-16/ARC。
package final class CRC16: StreamDigest {
    package init() {}
    package private(set) var value: UInt16 = 0
    package static let table: [UInt16] = (0..<256).map { i in
        var c = UInt16(i)
        for _ in 0..<8 { c = c & 1 != 0 ? 0xA001 ^ (c >> 1) : c >> 1 }
        return c
    }
    package func update(_ p: UnsafePointer<UInt8>, _ count: Int) {
        Self.table.withUnsafeBufferPointer { t in
            var v = value
            for i in 0..<count { v = t[Int(UInt8(truncatingIfNeeded: v) ^ p[i])] ^ (v >> 8) }
            value = v
        }
    }
}

package final class SHA256Digest: StreamDigest {
    private var ctx = CC_SHA256_CTX()
    package init() { CC_SHA256_Init(&ctx) }
    package func update(_ p: UnsafePointer<UInt8>, _ count: Int) {
        var p = p, left = count
        while left > 0 {
            let n = min(left, 1 << 30)
            CC_SHA256_Update(&ctx, p, CC_LONG(n))
            p += n
            left -= n
        }
    }
    /// 取当前摘要，不影响后续更新。
    package var value: [UInt8] {
        var copy = ctx
        var out = [UInt8](repeating: 0, count: 32)
        CC_SHA256_Final(&out, &copy)
        return out
    }
}

package final class HMACSHA1: StreamDigest {
    private var ctx = CCHmacContext()
    package init(key: [UInt8]) { CCHmacInit(&ctx, CCHmacAlgorithm(kCCHmacAlgSHA1), key, key.count) }
    package func update(_ p: UnsafePointer<UInt8>, _ count: Int) { CCHmacUpdate(&ctx, p, count) }
    package var value: [UInt8] {
        var copy = ctx
        var out = [UInt8](repeating: 0, count: 20)
        CCHmacFinal(&copy, &out)
        return out
    }
}

package func hmacSHA256(key: [UInt8], _ data: [UInt8]) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: 32)
    CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA256), key, key.count, data, data.count, &out)
    return out
}

/// 长度相同时以固定时间比较。
package func constantTimeEqual(_ a: some Collection<UInt8>, _ b: some Collection<UInt8>) -> Bool {
    guard a.count == b.count else { return false }
    return zip(a, b).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
}

/// BLAKE2s，仅实现 BLAKE2sp 所需的树形参数。
package struct BLAKE2s {
    package static let iv: [UInt32] = [
        0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
        0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
    ]
    package static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]

    private var h: [UInt32]
    private var t: UInt64 = 0
    private var buf: [UInt8] = []
    private let lastNode: Bool

    package init(nodeOffset: UInt32, nodeDepth: UInt32, lastNode: Bool) {
        h = Self.iv
        // 摘要 32 字节、无密钥、扇出 8、深度 2；内部摘要 32 字节。
        h[0] ^= 32 | 8 << 16 | 2 << 24
        h[2] ^= nodeOffset
        h[3] ^= nodeDepth << 16 | 32 << 24
        self.lastNode = lastNode
        buf.reserveCapacity(64)
    }

    package mutating func update(_ p: UnsafePointer<UInt8>, _ count: Int) {
        var p = p, n = count
        while n > 0 {
            if buf.count == 64 {
                t += 64
                buf.withUnsafeBufferPointer { compress($0.baseAddress!, h: &h, t: t, f0: 0, f1: 0) }
                buf.removeAll(keepingCapacity: true)
            }
            let k = min(n, 64 - buf.count)
            buf.append(contentsOf: UnsafeBufferPointer(start: p, count: k))
            p += k
            n -= k
        }
    }

    package mutating func finish() -> [UInt8] {
        t += UInt64(buf.count)
        let block = buf + [UInt8](repeating: 0, count: 64 - buf.count)
        block.withUnsafeBufferPointer {
            compress($0.baseAddress!, h: &h, t: t, f0: ~0, f1: lastNode ? ~0 : 0)
        }
        return h.flatMap { v in (0..<4).map { UInt8(truncatingIfNeeded: v >> UInt32($0 * 8)) } }
    }

    private func compress(_ p: UnsafePointer<UInt8>, h: inout [UInt32], t: UInt64, f0: UInt32, f1: UInt32) {
        withUnsafeTemporaryAllocation(of: UInt32.self, capacity: 32) { w in
            let m = w.baseAddress!, v = m + 16
            for i in 0..<16 {
                m[i] = UInt32(littleEndian: UnsafeRawPointer(p + i * 4).loadUnaligned(as: UInt32.self))
            }
            for i in 0..<8 { v[i] = h[i]; v[i + 8] = Self.iv[i] }
            v[12] ^= UInt32(truncatingIfNeeded: t)
            v[13] ^= UInt32(truncatingIfNeeded: t >> 32)
            v[14] ^= f0
            v[15] ^= f1
            @inline(__always) func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 { x >> n | x << (32 - n) }
            @inline(__always) func g(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32) {
                v[a] = v[a] &+ v[b] &+ x
                v[d] = rotr(v[d] ^ v[a], 16)
                v[c] = v[c] &+ v[d]
                v[b] = rotr(v[b] ^ v[c], 12)
                v[a] = v[a] &+ v[b] &+ y
                v[d] = rotr(v[d] ^ v[a], 8)
                v[c] = v[c] &+ v[d]
                v[b] = rotr(v[b] ^ v[c], 7)
            }
            for s in Self.sigma {
                s.withUnsafeBufferPointer { s in
                    g(0, 4, 8, 12, m[s[0]], m[s[1]])
                    g(1, 5, 9, 13, m[s[2]], m[s[3]])
                    g(2, 6, 10, 14, m[s[4]], m[s[5]])
                    g(3, 7, 11, 15, m[s[6]], m[s[7]])
                    g(0, 5, 10, 15, m[s[8]], m[s[9]])
                    g(1, 6, 11, 12, m[s[10]], m[s[11]])
                    g(2, 7, 8, 13, m[s[12]], m[s[13]])
                    g(3, 4, 9, 14, m[s[14]], m[s[15]])
                }
            }
            for i in 0..<8 { h[i] ^= v[i] ^ v[i + 8] }
        }
    }
}

/// RAR5 可选的文件校验算法：8 路并行 BLAKE2s。
package final class BLAKE2sp: StreamDigest {
    package init() {}
    private var leaves = (0..<8).map { BLAKE2s(nodeOffset: UInt32($0), nodeDepth: 0, lastNode: $0 == 7) }
    private var position = 0

    package func update(_ p: UnsafePointer<UInt8>, _ count: Int) {
        var p = p, n = count
        while n > 0 {
            let k = min(n, 64 - position % 64)
            leaves[position / 64].update(p, k)
            position = (position + k) % 512
            p += k
            n -= k
        }
    }

    package lazy var value: [UInt8] = {
        var root = BLAKE2s(nodeOffset: 0, nodeDepth: 1, lastNode: true)
        for i in 0..<8 {
            let d = leaves[i].finish()
            d.withUnsafeBufferPointer { root.update($0.baseAddress!, 32) }
        }
        return root.finish()
    }()
}
