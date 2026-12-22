import CommonCrypto
import EAKCore
import Foundation

package enum KeyDerivation {
    /// 7Z：SHA-256 迭代 2^power 次。
    package static func sevenZip(password: String, salt: [UInt8], power: Int) throws -> [UInt8] {
        let pw = Array(password.utf16).flatMap { [UInt8(truncatingIfNeeded: $0), UInt8($0 >> 8)] }
        if power == 0x3F {
            return Array((salt + pw + [UInt8](repeating: 0, count: 32)).prefix(32))
        }
        guard power <= 24 else { throw ArchiveKitError.limitExceeded("密钥迭代次数") }
        let sha = SHA256Digest()
        // 多个迭代拼成一批再送入哈希，减少调用开销。
        let unit = salt.count + pw.count + 8
        let perBatch = min(1 << power, 64)
        var block = [UInt8]()
        for _ in 0..<perBatch { block += salt + pw + [UInt8](repeating: 0, count: 8) }
        try block.withUnsafeMutableBytes { raw in
            var i: UInt64 = 0
            let rounds: UInt64 = 1 << UInt64(power)
            while i < rounds {
                if i & 0xFFFF == 0 { try Task.checkCancellation() }
                for j in 0..<perBatch {
                    raw.storeBytes(of: (i + UInt64(j)).littleEndian, toByteOffset: j * unit + unit - 8, as: UInt64.self)
                }
                sha.update(raw.baseAddress!.assumingMemoryBound(to: UInt8.self), raw.count)
                i += UInt64(perBatch)
            }
        }
        return sha.value
    }

    /// RAR3/4：SHA-1 迭代 2^18 次，得到 AES-128 密钥与 IV。
    package static func rar3(password: String, salt: [UInt8]) throws -> (key: [UInt8], iv: [UInt8]) {
        var pw = Array(password.utf16).prefix(127).flatMap { [UInt8(truncatingIfNeeded: $0), UInt8($0 >> 8)] }
        pw += salt
        var sha = RARSHA1()
        var iv = [UInt8](repeating: 0, count: 16)
        for i in 0..<0x40000 {
            if i & 0x3FFF == 0 { try Task.checkCancellation() }
            sha.update(&pw)
            var n = [UInt8(truncatingIfNeeded: i), UInt8(truncatingIfNeeded: i >> 8), UInt8(truncatingIfNeeded: i >> 16)]
            sha.update(&n)
            if i & 0x3FFF == 0 {
                var copy = sha
                iv[i >> 14] = UInt8(truncatingIfNeeded: copy.finish()[4])
            }
        }
        let h = sha.finish()
        // 摘要的每个 32 位字以小端序取出作为密钥。
        let key = h.prefix(4).flatMap { v in (0..<4).map { UInt8(truncatingIfNeeded: v >> UInt32($0 * 8)) } }
        return (key, iv)
    }

    package struct RAR5Keys: Sendable {
        package let key: [UInt8]
        package let hashKey: [UInt8]
        package let check: [UInt8]
    }

    /// RAR5：PBKDF2-HMAC-SHA256，迭代 2^power 次；再多 16、32 次得到校验用密钥。
    package static func rar5(password: String, salt: [UInt8], power: Int) throws -> RAR5Keys {
        guard power <= 24 else { throw ArchiveKitError.limitExceeded("密钥迭代次数") }
        let pw = Array(Array(password.utf8).prefix(127 * 4))
        func derive(_ rounds: Int) throws -> [UInt8] {
            try Task.checkCancellation()
            return try pbkdf2(kCCPRFHmacAlgSHA256, password: pw, salt: salt, rounds: rounds, length: 32)
        }
        let n = 1 << power
        let v2 = try derive(n + 32)
        var check = [UInt8](repeating: 0, count: 8)
        for i in 0..<32 { check[i & 7] ^= v2[i] }
        return RAR5Keys(key: try derive(n), hashKey: try derive(n + 16), check: check)
    }
}

/// RAR3 使用的 SHA-1。早期 RAR 在直接处理输入中的完整 64 字节块时，
/// 会把消息扩展的最后 16 个字写回输入缓冲；较长的密码会触发这个行为，必须照做。
package struct RARSHA1 {
    private var h: (UInt32, UInt32, UInt32, UInt32, UInt32) =
        (0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0)
    private var buf = [UInt8](repeating: 0, count: 64)
    private var count: UInt64 = 0

    package mutating func update(_ data: inout [UInt8]) {
        var j = Int(count & 63)
        let len = data.count
        count += UInt64(len)
        var i = 0
        if j + len > 63 {
            i = 64 - j
            for k in 0..<i { buf[j + k] = data[k] }
            _ = Self.transform(&h, buf, 0)
            while i + 63 < len {
                let w = Self.transform(&h, data, i)
                for k in 0..<16 {
                    for b in 0..<4 { data[i + k * 4 + b] = UInt8(truncatingIfNeeded: w[k] >> UInt32(b * 8)) }
                }
                i += 64
            }
            j = 0
        }
        for k in i..<len { buf[j + k - i] = data[k] }
    }

    package mutating func finish() -> [UInt32] {
        let bits = count * 8
        var j = Int(count & 63)
        buf[j] = 0x80
        j += 1
        if j > 56 {
            for k in j..<64 { buf[k] = 0 }
            _ = Self.transform(&h, buf, 0)
            j = 0
        }
        for k in j..<56 { buf[k] = 0 }
        for k in 0..<8 { buf[56 + k] = UInt8(truncatingIfNeeded: bits >> UInt64(56 - k * 8)) }
        _ = Self.transform(&h, buf, 0)
        return [h.0, h.1, h.2, h.3, h.4]
    }

    private static func transform(
        _ h: inout (UInt32, UInt32, UInt32, UInt32, UInt32), _ data: [UInt8], _ at: Int
    ) -> SIMD16<UInt32> {
        @inline(__always) func rol(_ x: UInt32, _ n: UInt32) -> UInt32 { x << n | x >> (32 - n) }
        return data.withUnsafeBytes { raw in
            withUnsafeTemporaryAllocation(of: UInt32.self, capacity: 80) { w in
                for i in 0..<16 {
                    w[i] = UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: at + i * 4, as: UInt32.self))
                }
                for i in 16..<80 { w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1) }
                var (a, b, c, d, e) = h
                for i in 0..<80 {
                    let f: UInt32, k: UInt32
                    switch i {
                    case 0..<20: f = (b & c) | (~b & d); k = 0x5A82_7999
                    case 20..<40: f = b ^ c ^ d; k = 0x6ED9_EBA1
                    case 40..<60: f = (b & c) | (b & d) | (c & d); k = 0x8F1B_BCDC
                    default: f = b ^ c ^ d; k = 0xCA62_C1D6
                    }
                    let t = rol(a, 5) &+ f &+ e &+ k &+ w[i]
                    e = d; d = c; c = rol(b, 30); b = a; a = t
                }
                h = (h.0 &+ a, h.1 &+ b, h.2 &+ c, h.3 &+ d, h.4 &+ e)
                var out = SIMD16<UInt32>()
                for i in 0..<16 { out[i] = w[64 + i] }
                return out
            }
        }
    }
}
