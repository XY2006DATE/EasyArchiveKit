import CommonCrypto
import EAKCore
import Foundation

/// AES-CBC 解密流（7Z、RAR）。密文长度必须是 16 的倍数，末尾填充由上层按长度截掉。
package final class AESCBCSource: ByteSource {
    private let src: any ByteSource
    private var cryptor: CCCryptorRef?
    private let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 65536)
    private var pos = 0
    private var end = 0

    package init(_ src: any ByteSource, key: [UInt8], iv: [UInt8]) throws {
        self.src = src
        guard iv.count == 16, [16, 32].contains(key.count),
              CCCryptorCreateWithMode(
                CCOperation(kCCDecrypt), CCMode(kCCModeCBC), CCAlgorithm(kCCAlgorithmAES),
                CCPadding(ccNoPadding), iv, key, key.count, nil, 0, 0, 0, &cryptor
              ) == kCCSuccess
        else { throw corrupted("加密参数无效") }
    }

    deinit {
        CCCryptorRelease(cryptor)
        buf.deallocate()
    }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        if pos == end {
            let n = try src.fill(buf, 65536)
            if n == 0 { return 0 }
            guard n % 16 == 0 else { throw ArchiveKitError.truncated }
            var moved = 0
            guard CCCryptorUpdate(cryptor, buf, n, buf, 65536, &moved) == kCCSuccess, moved == n else {
                throw corrupted("解密失败")
            }
            pos = 0
            end = n
        }
        let n = min(count, end - pos)
        dst.update(from: buf + pos, count: n)
        pos += n
        return n
    }
}

package func aesCBCDecrypt(_ data: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
    try AESCBCSource(SliceSource(MemoryAccess(data), offset: 0, length: UInt64(data.count)), key: key, iv: iv)
        .readAll(limit: data.count)
}

package func pbkdf2(_ hash: Int, password: [UInt8], salt: [UInt8], rounds: Int, length: Int) throws -> [UInt8] {
    var out = [UInt8](repeating: 0, count: length)
    // 空密码也必须传入非空指针。
    let pw = (password.isEmpty ? [0] : password).map { CChar(bitPattern: $0) }
    guard CCKeyDerivationPBKDF(
        CCPBKDFAlgorithm(kCCPBKDF2), pw, password.count, salt, salt.count,
        CCPseudoRandomAlgorithm(hash), UInt32(rounds), &out, length
    ) == kCCSuccess else { throw corrupted("密钥派生失败") }
    return out
}
