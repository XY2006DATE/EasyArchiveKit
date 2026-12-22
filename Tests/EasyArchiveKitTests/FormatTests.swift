import EasyArchiveKit
import Foundation
import Testing

/// 样本来源见 Fixtures/README.md。每个样本都记录了校验值，`test()` 会逐一核对。
@Suite struct FormatTests {
    static let password = [
        "rar5-psw.rar": "password", "rar5-hpsw.rar": "password", "7z-encrypted-unicode-password.7z": "密碼-🔐",
        "gen-e3_hp.rar": "secret", "gen-e3_p40.rar": "Long password with more than 28 chars!!!!",
        "gen-e5_mac.rar": "秘密pw", "gen-e5_nochk.rar": "秘密pw", "gen-v5hp.part1.rar": "secret",
    ]

    static let all: [String] = {
        let skip = ["LICENSE", "README", "zipx-payload"]
        return ((try? FileManager.default.contentsOfDirectory(atPath: fixtures.path)) ?? []).filter { n in
            !skip.contains { n.hasPrefix($0) } && !n.hasPrefix(".")
                // 每组分卷只从第一个打开；其余在 volumes() 中检验。
                && n.range(of: #"(\.00[2-9]|part[2-9]\.rar|\.r\d\d|\.z\d\d)$"#, options: .regularExpression) == nil
        }.sorted()
    }()

    @Test(arguments: all) func decodes(name: String) async throws {
        let archive = try await Archive(url: fixture(name), password: Self.password[name] ?? "open-sesame")
        #expect(!archive.entries.isEmpty)
        try await archive.test()
    }

    @Test(arguments: all) func rejectsWrongPassword(name: String) async throws {
        do {
            let archive = try await Archive(url: fixture(name), password: "wrong")
            guard archive.isEncrypted else { return }
            #expect(try await archive.verifyPassword("wrong") == false)
            #expect(try await archive.verifyPassword(Self.password[name] ?? "open-sesame"))
            await #expect(throws: ArchiveKitError.wrongPassword) { try await archive.test() }
        } catch ArchiveKitError.wrongPassword {
            // 文件名也被加密，打开时即可判断。
            await #expect(throws: ArchiveKitError.passwordRequired) { try await Archive(url: fixture(name)) }
        }
    }

    @Test(arguments: [
        "7z-split.7z.003", "rar5-vols.part2.rar", "gen-v3new.part3.rar", "gen-v3old.r01", "gen-split.z02", "gen-split.zip",
    ]) func opensFromAnyVolume(name: String) async throws {
        try await Archive(url: fixture(name)).test()
    }

    @Test func reportsMissingVolume() async throws {
        let dir = try TemporaryDirectory()
        for i in [1, 2] {
            try FileManager.default.copyItem(
                at: fixture("gen-v3new.part\(i).rar"), to: dir.url.appendingPathComponent("a.part\(i).rar"))
        }
        await #expect(throws: ArchiveKitError.missingVolume("第 3 卷")) {
            try await Archive(url: dir.url.appendingPathComponent("a.part1.rar"))
        }
    }

    @Test(arguments: [
        ("gen-gbk.zip", "新建文件夹/说明文档.txt"), ("gen-sjis.zip", "日本語フォルダ/テスト.txt"),
        ("gen-big5.zip", "新增資料夾/說明文件.txt"), ("gen-kr.zip", "한국어/파일이름.txt"), ("gen-cp437.zip", "résumé.txt"),
        ("gen-u3.rar", "目录/中文文件 ab.txt"), ("gen-u3gbk.rar", "目录/简体中文说明.txt"),
    ]) func detectsNameEncoding(name: String, expected: String) async throws {
        #expect(try await Archive(url: fixture(name)).entries.first?.path == expected)
    }

    /// 同一组文件用不同格式打包，解压结果必须相同。
    @Test(arguments: all.filter { $0.hasPrefix("gen-") && $0.range(of: #"(zipcrypt|aes256|lzma\d|bzip2|ppmd|zstd|ustar|pax|gnutar|newc|odc)\.\w+$"#, options: .regularExpression) != nil && !$0.hasPrefix("gen-rar") })
    func extractsIdenticalTrees(name: String) async throws {
        let dir = try TemporaryDirectory()
        try await Archive(url: fixture(name), password: "open-sesame").extract(to: dir.url)
        let expected = (0..<4000).map { "line \($0 * 7919 % 1000)\n" }.joined()
        #expect(dir.text("a.txt") == expected)
        #expect(dir.text("dir/sub/b.txt") == "hi\n")
        #expect(dir.text("empty") == "")
        #expect(try FileManager.default.destinationOfSymbolicLink(atPath: dir.url.appendingPathComponent("link").path) == "a.txt")
        #expect(FileManager.default.isExecutableFile(atPath: dir.url.appendingPathComponent("dir/sub/b.txt").path))
        if name.hasSuffix(".tar") { #expect(dir.text("hard") == expected) }
        #expect(!dir.tree.contains { $0.hasPrefix(".easyarchive") })
    }

    @Test func singleStreamName() async throws {
        let a = try await Archive(url: fixture("gen-a.txt.gz"))
        #expect(a.format == .gzip)
        #expect(a.entries.map(\.path) == ["gen-a.txt"])
        var options = Archive.Options()
        options.expandsCompressedArchives = false
        let t = try await Archive(url: fixture("libarchive-bundle.tar.xz"), options: options)
        #expect(t.entries.map(\.path) == ["libarchive-bundle.tar"])
    }

    /// AR 样本在代码中构造：作为资源文件时会被 Xcode 的 strip 步骤改写。
    @Test func arLongNames() async throws {
        func member(_ name: String, _ body: String) -> String {
            func pad(_ s: String, _ n: Int) -> String { s + String(repeating: " ", count: n - s.count) }
            let head = pad(name, 16) + pad("0", 12) + pad("0", 6) + pad("0", 6) + pad("100644", 8) + pad("\(body.utf8.count)", 10)
            return head + "`\n" + body + (body.utf8.count % 2 == 1 ? "\n" : "")
        }
        let gnu = "!<arch>\n" + member("//", "a-very-long-member-name.txt/\n") + member("a.txt/", "hello") + member("/0", "long!!")
        let bsd = "!<arch>\n" + member("#1/28", "a-very-long-member-name.txt\0long!!") + member("a.txt", "hello")
        for text in [gnu, bsd] {
            let a = try await Archive(data: Data(text.utf8))
            #expect(Set(a.entries.map(\.path)) == ["a.txt", "a-very-long-member-name.txt"])
            for e in a.entries {
                #expect(try await String(decoding: a.data(for: e), as: UTF8.self) == (e.path == "a.txt" ? "hello" : "long!!"))
            }
        }
    }

    /// 数据流中途重置字典；7-Zip 用多线程压缩较大的文件时会产生这种结构。
    @Test func lzma2DictionaryReset() async throws {
        let base64 = """
            N3q8ryccAARBb78dWwAAAAAAAAAxAAAAAAAAAFvkgYTgAIAAKF0AMxpKrAxyv2ZppWWLNkFLPszOvjUZu70Y2AcP8TRemtTUzSpH\
            ccWAAOAAmwAkXQA5mUiRsWmWB7XxHro/xrORmsB4MuroL+b53xHqUM5pUpaM1AAAAQQGAAEJWwAHCwEAASEhAQgMgR0ACAoBv5yx\
            aAAABQERDQBhAC4AdAB4AHQAAAAAAA==
            """
        let archive = try await Archive(data: #require(Data(base64Encoded: base64)))
        try await archive.test()
        let text = try await String(decoding: archive.data(for: archive.entries[0]), as: UTF8.self)
        #expect(text.hasPrefix("first block") && text.hasSuffix("second block"))
    }

    @Test func unknownFormat() async {
        await #expect(throws: ArchiveKitError.unknownFormat) { try await Archive(data: Data("not an archive, just text".utf8)) }
    }
}
