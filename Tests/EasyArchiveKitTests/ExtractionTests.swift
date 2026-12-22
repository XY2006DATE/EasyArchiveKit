import EasyArchiveKit
import Foundation
import Testing

/// 断言解压失败；`expected` 为 nil 时接受任何 `ArchiveKitError`。
private func expectFailure(
    _ expected: ArchiveKitError?, _ archive: Archive, _ to: URL, _ options: ExtractionOptions,
    sourceLocation: SourceLocation = #_sourceLocation
) async {
    do {
        try await archive.extract(to: to, options: options)
        Issue.record("应当失败", sourceLocation: sourceLocation)
    } catch let e as ArchiveKitError {
        if let expected { #expect(e == expected, sourceLocation: sourceLocation) }
    } catch {
        Issue.record(error, sourceLocation: sourceLocation)
    }
}

@Suite struct ExtractionTests {
    // MARK: 安全

    @Test(arguments: ["../evil", "a/../../evil", "a/.."]) func rejectsTraversal(path: String) async throws {
        var t = TarBuilder()
        t.add("ok.txt", "ok")
        t.add(path, "evil")
        let dir = try TemporaryDirectory()
        let archive = try await t.archive()
        await #expect(throws: ArchiveKitError.unsafePath(path)) { _ = try await archive.extract(to: dir.url) }
        #expect(dir.tree.isEmpty)

        var options = ExtractionOptions()
        options.skipsUnsafeEntries = true
        let r = try await archive.extract(to: dir.url, options: options)
        #expect(dir.tree == ["ok.txt"])
        #expect(r.skipped.map(\.path) == [path])
    }

    @Test func absolutePathStaysInside() async throws {
        var t = TarBuilder()
        t.add("/etc/hosts", "x")
        let dir = try TemporaryDirectory()
        try await t.archive().extract(to: dir.url)
        #expect(dir.tree == ["etc", "etc/hosts"])
    }

    @Test(arguments: ["/etc/passwd", "../outside", "dir/../../x", ""]) func rejectsUnsafeLink(target: String) async throws {
        var t = TarBuilder()
        t.add("link", type: "2", link: target)
        let dir = try TemporaryDirectory()
        let archive = try await t.archive()
        await #expect(throws: ArchiveKitError.self) { _ = try await archive.extract(to: dir.url) }
        #expect(dir.tree.isEmpty)
    }

    /// 先放一个指向外部的链接，再经由它写文件，是最常见的攻击方式。
    @Test func doesNotWriteThroughLink() async throws {
        let outside = try TemporaryDirectory(), dir = try TemporaryDirectory()
        var t = TarBuilder()
        t.add("d", type: "2", link: outside.url.path)
        t.add("d/evil", "evil")
        var options = ExtractionOptions()
        options.skipsUnsafeEntries = true
        try await t.archive().extract(to: dir.url, options: options)
        #expect(outside.tree.isEmpty)
        #expect(dir.text("d/evil") == "evil")
    }

    /// 目标文件夹中原有的链接也不能被跟随。
    @Test func doesNotFollowExistingLink() async throws {
        let outside = try TemporaryDirectory(), dir = try TemporaryDirectory()
        try FileManager.default.createSymbolicLink(at: dir.url.appendingPathComponent("d"), withDestinationURL: outside.url)
        var t = TarBuilder()
        t.add("d/file", "new")
        var options = ExtractionOptions()
        options.conflictPolicy = .overwrite
        try await t.archive().extract(to: dir.url, options: options)
        #expect(outside.tree.isEmpty)
        #expect(dir.text("d/file") == "new")
    }

    @Test func dropsSetuid() async throws {
        var t = TarBuilder()
        t.add("s", "x", mode: 0o6755)
        let dir = try TemporaryDirectory()
        try await t.archive().extract(to: dir.url)
        let p = try FileManager.default.attributesOfItem(atPath: dir.url.appendingPathComponent("s").path)[.posixPermissions] as? Int
        #expect(p == 0o755)
    }

    @Test func limits() async throws {
        let dir = try TemporaryDirectory()
        var t = TarBuilder()
        t.add("a", String(repeating: "x", count: 5000))
        let a = try await t.archive()
        var options = ExtractionOptions()
        options.maximumTotalSize = 4999
        await expectFailure(nil, a, dir.url, options)
        // 单流格式没有记录大小，只能在写入时发现。
        options.maximumTotalSize = 100
        let g = try await Archive(url: fixture("gen-a.txt.gz"))
        await expectFailure(nil, g, dir.url, options)
        options.maximumTotalSize = nil
        options.maximumExpansionRatio = 1
        await expectFailure(nil, g, dir.url, options)
        #expect(dir.tree.isEmpty)
        await #expect(throws: ArchiveKitError.self) { try await a.data(for: a.entries[0], limit: 10) }
    }

    // MARK: 冲突

    private func sample() async throws -> Archive {
        var t = TarBuilder()
        t.add("dir/a.txt", "new a")
        t.add("dir/b.txt", "new b")
        t.add("top.tar.gz", "new top")
        return try await t.archive()
    }

    private func existing() throws -> TemporaryDirectory {
        let d = try TemporaryDirectory()
        try d.write("old a", "dir/a.txt")
        try d.write("keep", "dir/keep.txt")
        try d.write("old top", "top.tar.gz")
        return d
    }

    @Test func renames() async throws {
        let d = try existing()
        let r = try await sample().extract(to: d.url)
        #expect(Set(d.tree) == Set(["dir", "dir 2", "dir 2/a.txt", "dir 2/b.txt", "dir/a.txt", "dir/keep.txt", "top 2.tar.gz", "top.tar.gz"]))
        #expect(d.text("dir/a.txt") == "old a")
        #expect(r.topLevelItems.map(\.lastPathComponent) == ["dir 2", "top 2.tar.gz"])
        #expect(r.locations[0]?.path.hasSuffix("dir 2/a.txt") == true)
    }

    @Test func fails() async throws {
        let d = try existing(), before = d.tree
        var o = ExtractionOptions()
        o.conflictPolicy = .fail
        let a = try await sample()
        await expectFailure(ArchiveKitError.destinationExists("dir/a.txt"), a, d.url, o)
        #expect(d.tree == before)
        try FileManager.default.removeItem(at: d.url.appendingPathComponent("dir/a.txt"))
        try FileManager.default.removeItem(at: d.url.appendingPathComponent("top.tar.gz"))
        try await a.extract(to: d.url, options: o)
        #expect(d.text("dir/a.txt") == "new a")
        #expect(d.text("dir/keep.txt") == "keep")
    }

    @Test func skips() async throws {
        let d = try existing()
        var o = ExtractionOptions()
        o.conflictPolicy = .skip
        let r = try await sample().extract(to: d.url, options: o)
        #expect(d.text("dir/a.txt") == "old a")
        #expect(d.text("dir/b.txt") == "new b")
        #expect(d.text("top.tar.gz") == "old top")
        #expect(r.skipped.map(\.path) == ["dir/a.txt", "top.tar.gz"])
    }

    @Test func overwrites() async throws {
        let d = try existing()
        var o = ExtractionOptions()
        o.conflictPolicy = .overwrite
        try await sample().extract(to: d.url, options: o)
        #expect(d.text("dir/a.txt") == "new a")
        #expect(d.text("dir/keep.txt") == "keep")
        #expect(d.text("top.tar.gz") == "new top")
        #expect(d.tree.count == 5)
    }

    /// 提交阶段失败时，已经替换的文件要恢复原状。
    @Test func rollsBackCommit() async throws {
        let d = try existing()
        try d.write("x", "locked/old.txt")
        var t = TarBuilder()
        t.add("dir/a.txt", "new a")
        t.add("locked/old.txt", "new")
        let a = try await t.archive()
        let locked = d.url.appendingPathComponent("locked").path
        chmod(locked, 0o555)
        defer { chmod(locked, 0o755) }
        var o = ExtractionOptions()
        o.conflictPolicy = .overwrite
        await expectFailure(nil, a, d.url, o)
        #expect(d.text("dir/a.txt") == "old a")
        #expect(d.text("locked/old.txt") == "x")
        #expect(d.tree.count == 7 - 1)
    }

    @Test func failureLeavesNothing() async throws {
        let d = try TemporaryDirectory(), target = d.url.appendingPathComponent("out")
        let a = try await Archive(url: fixture("gen-aes256.zip"))
        await #expect(throws: ArchiveKitError.passwordRequired) { _ = try await a.extract(to: target) }
        await #expect(throws: ArchiveKitError.wrongPassword) { _ = try await a.extract(to: target, password: "no") }
        #expect(d.tree.isEmpty)
    }

    @Test func cancellationLeavesNothing() async throws {
        let d = try TemporaryDirectory()
        let a = try await Archive(url: fixture("gen-rar3-filters.rar"))
        let url = d.url
        let task = Task { _ = try await a.extract(to: url) }
        task.cancel()
        await #expect(throws: CancellationError.self) { _ = try await task.value }
        #expect(d.tree.isEmpty)
    }

    // MARK: 名称与选择

    @Test func duplicateNames() async throws {
        var t = TarBuilder()
        t.add("A.txt", "1")
        t.add("a.txt", "2")
        t.add("x", "file")
        t.add("x/y", "nested")
        let d = try TemporaryDirectory()
        try await t.archive().extract(to: d.url)
        #expect(Set(d.tree) == Set(["A.txt", "a 2.txt", "x", "x 2", "x/y"]))
        #expect(d.text("a 2.txt") == "2")
    }

    /// 只选择硬链接时，仍然得到完整的内容。
    @Test func selectedHardLink() async throws {
        let a = try await Archive(url: fixture("gen-pax.tar")), d = try TemporaryDirectory()
        let link = try #require(a.entries.first { $0.kind == .hardLink })
        try await a.extract(to: d.url, entries: [link])
        #expect(d.tree == [link.path])
        #expect(d.text(link.path)?.hasPrefix("line 0\n") == true)
    }

    @Test func partialSolidExtraction() async throws {
        let a = try await Archive(url: fixture("rar5-solid.rar")), d = try TemporaryDirectory()
        let last = try #require(a.entries.last)
        try await a.extract(to: d.url, entries: [last])
        #expect(d.tree.last == last.path)
        #expect(try await a.data(for: last).count == Int(last.size!))
    }

    @Test func progress() async throws {
        final class Box: @unchecked Sendable { var last: ExtractionProgress?; let lock = NSLock() }
        let box = Box(), d = try TemporaryDirectory()
        try await sample().extract(to: d.url) { p in box.lock.withLock { box.last = p } }
        let p = box.lock.withLock { box.last }
        #expect(p?.completedEntries == 3)
        #expect(p?.fractionCompleted == 1)
    }

    @Test func propagatesQuarantine() async throws {
        let d = try TemporaryDirectory(), src = d.url.appendingPathComponent("a.zip"), out = d.url.appendingPathComponent("out")
        try FileManager.default.copyItem(at: fixture("gen-zipcrypt.zip"), to: src)
        let value = Array("0081;00000000;Test;".utf8)
        try #require(setxattr(src.path, "com.apple.quarantine", value, value.count, 0, 0) == 0)
        try await Archive(url: src, password: "open-sesame").extract(to: out)
        #expect(getxattr(out.appendingPathComponent("a.txt").path, "com.apple.quarantine", nil, 0, 0, 0) > 0)
    }
}
