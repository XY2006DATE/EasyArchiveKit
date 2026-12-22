import CommonCrypto
import EAKCore
import EAKCrypto
import Testing

private func hex(_ b: [UInt8]) -> String {
    let d = Array("0123456789abcdef")
    return String(b.flatMap { [d[Int($0 >> 4)], d[Int($0 & 15)]] })
}

private func digest<D: StreamDigest>(_ d: D, _ data: [UInt8], step: Int = 7) -> D {
    // 分成不规则的小段输入，检验缓冲逻辑。
    var i = 0
    data.withUnsafeBufferPointer { p in
        while i < data.count {
            let n = min(step + i % 13, data.count - i)
            d.update(p.baseAddress! + i, n)
            i += n
        }
    }
    return d
}

@Suite struct CryptoTests {
    let check = Array("123456789".utf8)

    @Test func checksums() {
        #expect(digest(CRC32(), check).value == 0xCBF4_3926)
        #expect(digest(CRC64(), check).value == 0x995D_C9BB_DF19_39FA)
        #expect(digest(CRC16(), check).value == 0xBB3D)
        #expect(hex(digest(SHA256Digest(), Array("abc".utf8)).value)
            == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }

    /// 期望值由 Python hashlib 的 BLAKE2s 树模式计算。
    @Test(arguments: [
        (0, "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f"),
        (1, "a6b9eecc25227ad788c99d3f236debc8da408849e9a5178978727a81457f7239"),
        (64, "52603b6cbfad4966cb044cb267568385cf35f21e6c45cf30aed19832cb51e9f5"),
        (511, "8e1e8ee1ffa0a01028fff3bff0ae9df2565a82e55a04e9541bb78b9c4778336f"),
        (512, "8d9e357863298dd8364b7caf4234317f8a49f180d788b7abffb521925f1e1ff1"),
        (513, "8a4bc3330497e681f15daf24fc496044a1c32bf0a837a210399e1ae4af7e92be"),
        (5000, "654900a5431ad42ce22176aab694c795fd0fa188b2677f70849e6ba19dd2202d"),
    ]) func blake2sp(length: Int, expected: String) {
        let data = (0..<length).map { UInt8($0 % 251) }
        #expect(hex(digest(BLAKE2sp(), data).value) == expected)
        #expect(hex(digest(BLAKE2sp(), data, step: 700).value) == expected)
    }

    @Test func pbkdf2Vector() throws {
        // RFC 6070
        let k = try pbkdf2(kCCPRFHmacAlgSHA1, password: Array("password".utf8), salt: Array("salt".utf8), rounds: 4096, length: 20)
        #expect(hex(k) == "4b007901b765489abead49d926f721d065a429c1")
    }

    /// 期望值由独立的 C 实现计算，该实现生成的样本已用 UnRAR 验证。
    @Test(arguments: [
        ("secret", "31c357b1376d80dffec31a99de7e2db3 7925b7543e78586a13b94c393a7a6c88"),
        ("Long password with more than 28 chars!!!!", "cc5938a091950dda7fe8da87af33ad4a 9cadb839c86bfb5f0491d88fdee6dffd"),
    ]) func rar3Key(password: String, expected: String) throws {
        let k = try KeyDerivation.rar3(password: password, salt: Array(1...8))
        #expect(hex(k.key) + " " + hex(k.iv) == expected)
    }
}
