import EasyArchiveKit
import Foundation
import Testing

/// 随机破坏样本后解码：允许报错，不允许崩溃。
///
/// 默认只做少量迭代。`EAK_FUZZ_ITERATIONS` 指定每个样本的次数，`EAK_FUZZ_SEED` 指定起始种子。
@Suite struct FuzzTests {
    private struct Generator: RandomNumberGenerator {
        var s: UInt64
        mutating func next() -> UInt64 {
            s &+= 0x9E37_79B9_7F4A_7C15
            var z = s
            z = (z ^ z >> 30) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ z >> 27) &* 0x94D0_49BB_1331_11EB
            return z ^ z >> 31
        }
    }

    @Test(arguments: FormatTests.all) func survivesCorruption(name: String) async throws {
        let env = ProcessInfo.processInfo.environment
        let count = env["EAK_FUZZ_ITERATIONS"].flatMap(Int.init) ?? 12, base = env["EAK_FUZZ_SEED"].flatMap(UInt64.init) ?? 1
        let trace = env["EAK_FUZZ_TRACE"] != nil
        let original = try Data(contentsOf: fixture(name))
        let password = FormatTests.password[name] ?? "open-sesame"
        for i in 0..<count {
            var g = Generator(s: (base + UInt64(i)) &* 0xD134_2543_DE82_EF95), d = original
            for _ in 0..<Int.random(in: 1...6, using: &g) where !d.isEmpty {
                // 头部与尾部集中了结构信息，提高命中概率。
                let near = min(d.count, 200)
                let at: Int
                switch Int.random(in: 0..<3, using: &g) {
                case 0: at = Int.random(in: 0..<near, using: &g)
                case 1: at = d.count - 1 - Int.random(in: 0..<near, using: &g)
                default: at = Int.random(in: 0..<d.count, using: &g)
                }
                switch Int.random(in: 0..<5, using: &g) {
                case 0: d[at] = 0xFF
                case 1: d[at] ^= 1 << UInt8.random(in: 0..<8, using: &g)
                case 2: d.removeSubrange(at..<min(d.count, at + Int.random(in: 1...16, using: &g)))
                case 3: d.insert(contentsOf: d[at..<min(d.count, at + 8)], at: at)
                default: d[at] = UInt8.random(in: 0...255, using: &g)
                }
            }
            if trace { FileHandle.standardError.write(Data("FUZZ \(name) \(base + UInt64(i))\n".utf8)) }
            let a = try? await Archive(data: d, name: name, password: password)
            if let a { _ = try? await a.read(all: 32 << 20) }
        }
    }
}

extension Archive {
    /// 读取全部条目，总量超过上限即停止。
    fileprivate func read(all limit: Int) async throws {
        for e in entries.prefix(20) {
            _ = try? await data(for: e, limit: limit)
        }
    }
}
