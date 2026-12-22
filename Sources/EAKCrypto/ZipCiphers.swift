import CommonCrypto
import EAKCore
import Foundation

/// 传统 PKWARE 加密（ZipCrypto）。
package struct ZipCryptoKeys {
    private var k0: UInt32 = 0x1234_5678
    private var k1: UInt32 = 0x2345_6789
    private var k2: UInt32 = 0x3456_7890

    package init(password: [UInt8]) {
        CRC32.table.withUnsafeBufferPointer { t in for b in password { update(b, t) } }
    }

    @inline(__always) private mutating func update(_ b: UInt8, _ t: UnsafeBufferPointer<UInt32>) {
        k0 = t[Int(UInt8(truncatingIfNeeded: k0) ^ b)] ^ (k0 >> 8)
        k1 = (k1 &+ (k0 & 0xFF)) &* 134_775_813 &+ 1
        k2 = t[Int(UInt8(truncatingIfNeeded: k2) ^ UInt8(truncatingIfNeeded: k1 >> 24))] ^ (k2 >> 8)
    }

    package mutating func decrypt(_ p: UnsafeMutablePointer<UInt8>, _ n: Int) {
        CRC32.table.withUnsafeBufferPointer { t in
            for i in 0..<n {
                let x = (k2 | 2) & 0xFFFF
                let b = p[i] ^ UInt8(truncatingIfNeeded: (x &* (x ^ 1)) >> 8)
                p[i] = b
                update(b, t)
            }
        }
    }
}

package final class ZipCryptoSource: ByteSource {
    private let src: any ByteSource
    private var keys: ZipCryptoKeys
    package init(_ src: any ByteSource, keys: ZipCryptoKeys) { self.src = src; self.keys = keys }
    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        let n = try src.read(dst, count)
        keys.decrypt(dst, n)
        return n
    }
}

/// WinZip AES（AE-1 / AE-2）：小端计数器 CTR，末尾 10 字节 HMAC-SHA1。
package final class WinZipAESSource: ByteSource {
    private let src: any ByteSource
    private let trailer: any ByteSource
    private let hmac: HMACSHA1
    private let name: String
    private var cryptor: CCCryptorRef?
    private var counter: UInt64 = 0
    private static let batch = 4096
    private let stream = UnsafeMutablePointer<UInt8>.allocate(capacity: 4096)
    private var used = 4096
    private var finished = false

    package init(_ src: any ByteSource, trailer: any ByteSource, key: [UInt8], macKey: [UInt8], name: String) throws {
        self.src = src
        self.trailer = trailer
        self.name = name
        hmac = HMACSHA1(key: macKey)
        guard CCCryptorCreate(
            CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
            key, key.count, nil, &cryptor
        ) == kCCSuccess else { throw corrupted("加密参数无效") }
    }

    deinit {
        CCCryptorRelease(cryptor)
        stream.deallocate()
    }

    private func nextKeystream() throws {
        memset(stream, 0, Self.batch)
        for i in stride(from: 0, to: Self.batch, by: 16) {
            counter += 1
            UnsafeMutableRawPointer(stream + i).storeBytes(of: counter.littleEndian, as: UInt64.self)
        }
        var moved = 0
        guard CCCryptorUpdate(cryptor, stream, Self.batch, stream, Self.batch, &moved) == kCCSuccess else {
            throw corrupted("解密失败")
        }
        used = 0
    }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        guard !finished else { return 0 }
        let n = try src.read(dst, count)
        if n == 0 {
            finished = true
            let mac = try trailer.exactly(10)
            guard constantTimeEqual(hmac.value.prefix(10), mac) else {
                throw ArchiveKitError.checksumMismatch(name)
            }
            return 0
        }
        hmac.update(dst, n)
        var i = 0
        while i < n {
            if used == Self.batch { try nextKeystream() }
            let k = min(n - i, Self.batch - used)
            for j in 0..<k { dst[i + j] ^= stream[used + j] }
            used += k
            i += k
        }
        return n
    }
}
