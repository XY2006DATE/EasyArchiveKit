import EAKCore
import Foundation

/// 一次解压操作：规划路径、写入临时目录、提交到目标文件夹。
final class Extractor {
    private struct Item {
        var entry: ArchiveEntry
        /// 相对路径的各段，已去重并确认安全。
        var path: [String]
    }

    private let archive: Archive
    private let root: URL
    private let staging: URL
    private let options: ExtractionOptions
    private var items: [Item] = []
    private var result = ExtractionResult()
    private var links: [(item: Item, target: String)] = []

    private var fresh: URL { staging.appendingPathComponent("new", isDirectory: true) }
    private var old: URL { staging.appendingPathComponent("old", isDirectory: true) }
    /// 未被选中、但被硬链接引用的内容。
    private var extra: URL { staging.appendingPathComponent("extra", isDirectory: true) }

    init(_ archive: Archive, _ root: URL, _ selection: [ArchiveEntry], _ options: ExtractionOptions) throws {
        self.archive = archive
        self.root = root
        self.options = options
        staging = root.appendingPathComponent(".easyarchive-\(UUID().uuidString)", isDirectory: true)
        guard selection.count <= options.maximumEntryCount else { throw ArchiveKitError.limitExceeded("条目数量") }
        try plan(selection)
    }

    static func wrap(_ e: any Error) -> any Error {
        if e is ArchiveKitError || e is CancellationError { return e }
        return ArchiveKitError.io((e as NSError).localizedDescription)
    }

    // MARK: 规划

    /// 把条目路径拆成安全的相对路径。开头的 “/” 与 “.” 段去掉，含 “..” 的路径拒绝。
    static func components(_ path: String) throws -> [String] {
        let parts = path.split(separator: "/").map(String.init).filter { $0 != "." }
        guard !parts.contains(".."), !path.utf8.contains(0) else { throw ArchiveKitError.unsafePath(path) }
        return parts
    }

    /// 大小写与 Unicode 规范化形式不同的名称在 APFS 上是同一个文件。
    private static func key(_ parent: String, _ name: String) -> String {
        parent + "/" + name.precomposedStringWithCanonicalMapping.lowercased()
    }

    private func plan(_ selection: [ArchiveEntry]) throws {
        var parsed: [(ArchiveEntry, [String])] = []
        for e in selection {
            do {
                if e.kind == .other { result.skipped.append(e); continue }
                let c = try Self.components(e.path)
                if !c.isEmpty { parsed.append((e, c)) }
            } catch ArchiveKitError.unsafePath(let p) {
                guard options.skipsUnsafeEntries else { throw ArchiveKitError.unsafePath(p) }
                result.skipped.append(e)
            }
        }
        // 先确定全部文件夹的名称，同名文件再改名避让。
        var used: [String: String] = [:]
        func directory(_ parts: ArraySlice<String>) -> (key: String, path: [String]) {
            var k = "", out: [String] = []
            for p in parts {
                k = Self.key(k, p)
                if used[k] == nil { used[k] = p }
                out.append(used[k]!)
            }
            return (k, out)
        }
        for (e, c) in parsed { _ = directory(e.kind == .directory ? c[...] : c.dropLast()) }
        for (e, c) in parsed {
            if e.kind == .directory { items.append(Item(entry: e, path: directory(c[...]).path)); continue }
            let (parent, path) = directory(c.dropLast())
            let name = Self.unique(c.last!) { used[Self.key(parent, $0)] != nil }
            used[Self.key(parent, name)] = name
            items.append(Item(entry: e, path: path + [name]))
        }
    }

    static func unique(_ name: String, _ taken: (String) -> Bool) -> String {
        guard taken(name) else { return name }
        let ns = name as NSString
        var ext = ns.pathExtension, stem = ns.deletingPathExtension
        if stem.lowercased().hasSuffix(".tar") {
            stem = (stem as NSString).deletingPathExtension
            ext = "tar." + ext
        }
        var i = 2
        while true {
            let n = ext.isEmpty ? "\(stem) \(i)" : "\(stem) \(i).\(ext)"
            if !taken(n) { return n }
            i += 1
        }
    }

    // MARK: 写入

    func run(password: String?, progress: (@Sendable (ExtractionProgress) -> Void)?) throws -> ExtractionResult {
        if options.conflictPolicy == .fail {
            for i in items {
                // 已有文件夹可以合并，其余情况视为冲突。
                for n in 1...i.path.count {
                    guard let mode = Self.mode(url(root, Array(i.path.prefix(n)))) else { break }
                    if mode == S_IFDIR, n < i.path.count || i.entry.kind == .directory { continue }
                    throw ArchiveKitError.destinationExists(i.path.prefix(n).joined(separator: "/"))
                }
            }
        }
        if let need = ProgressMeter.totalSize(items.map(\.entry)) {
            if let m = options.maximumTotalSize, need > m { throw ArchiveKitError.limitExceeded("解压后的总大小") }
            let free = Self.freeSpace(root)
            if let free, need > free { throw ArchiveKitError.insufficientDiskSpace(required: need, available: free) }
        }
        let fm = FileManager.default
        try fm.createDirectory(at: fresh, withIntermediateDirectories: true)
        defer { Self.remove(staging) }
        try write(password, progress)
        try Task.checkCancellation()
        try finishMetadata()
        try commit()
        return result
    }

    private func url(_ base: URL, _ path: [String]) -> URL { path.reduce(base) { $0.appendingPathComponent($1) } }

    private func write(_ password: String?, _ progress: (@Sendable (ExtractionProgress) -> Void)?) throws {
        let fm = FileManager.default
        for i in items {
            let dir = i.entry.kind == .directory ? i.path : Array(i.path.dropLast())
            try fm.createDirectory(at: url(fresh, dir), withIntermediateDirectories: true)
        }

        // 硬链接指向的条目即使没有被选中，也要取得其内容。
        let selected = Dictionary(items.map { ($0.entry.id, $0) }) { a, _ in a }
        var hardLinks: [(Item, Int)] = [], extras = Set<Int>()
        let hard = items.filter { $0.entry.kind == .hardLink }
        if !hard.isEmpty {
            func normalized(_ p: String) -> String { ((try? Self.components(p)) ?? []).joined(separator: "/") }
            var byPath: [String: ArchiveEntry] = [:]
            for e in archive.entries where e.kind == .file { byPath[normalized(e.path)] = e }
            var alias: [String: String] = [:]
            for e in archive.entries where e.kind == .hardLink { alias[normalized(e.path)] = normalized(e.linkTarget ?? "") }
            for i in hard {
                var t = normalized(i.entry.linkTarget ?? ""), hops = 0
                while byPath[t] == nil, let next = alias[t], hops < 64 { t = next; hops += 1 }
                guard let target = byPath[t] else { throw corrupted("硬链接目标不存在：\(i.entry.path)") }
                hardLinks.append((i, target.id))
                if selected[target.id] == nil { extras.insert(target.id) }
            }
            if !extras.isEmpty { try fm.createDirectory(at: extra, withIntermediateDirectories: true) }
        }

        var limit = options.maximumTotalSize ?? .max
        if let r = options.maximumExpansionRatio {
            limit = min(limit, UInt64(max(0, min(r * Double(archive.fileSize), 0x1p62))))
        }
        var meter = ProgressMeter(items.map(\.entry), archive.tracker, progress)
        let quarantine = options.propagatesQuarantine ? archive.sourceURL.flatMap(Self.quarantine) : nil
        try archive.reader.forEach(Set(selected.keys).union(extras), password: password) { e, src in
            meter.begin(e)
            defer { meter.end() }
            if e.kind == .symbolicLink {
                var target = e.linkTarget
                if target == nil { target = String(decoding: try src.readAll(limit: 4096), as: UTF8.self) }
                if let i = selected[e.id] { links.append((i, target!)) }
                return
            }
            guard e.kind == .file else { return }
            let to = selected[e.id].map { url(fresh, $0.path) } ?? extra.appendingPathComponent(String(e.id))
            // 临时目录中此时没有任何符号链接，写入不会离开目标文件夹。
            let fd = open(to.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else { throw Self.posix(e.path) }
            defer { close(fd) }
            try src.forEachChunk { chunk in
                guard UInt64(chunk.count) <= limit - min(limit, meter.bytes) else {
                    throw ArchiveKitError.limitExceeded("解压后的总大小")
                }
                var p = chunk.baseAddress!, left = chunk.count
                while left > 0 {
                    let n = Darwin.write(fd, p, left)
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw Self.posix(e.path)
                    }
                    p += n
                    left -= n
                }
                meter.add(chunk.count)
            }
            if let quarantine { _ = quarantine.withUnsafeBytes { fsetxattr(fd, Self.quarantineName, $0.baseAddress, $0.count, 0, 0) } }
            apply(e, fd: fd)
        }
        for (i, target) in hardLinks {
            let from = selected[target].map { url(fresh, $0.path) } ?? extra.appendingPathComponent(String(target))
            let to = url(fresh, i.path)
            // 部分文件系统不支持硬链接，退回复制。
            if link(from.path, to.path) != 0 { try fm.copyItem(at: from, to: to) }
        }
        for (i, target) in links {
            guard Self.isSafeLink(target, depth: i.path.count - 1) else {
                guard options.skipsUnsafeEntries || options.skipsUnsafeLinks else { throw ArchiveKitError.unsafePath("\(i.entry.path) → \(target)") }
                result.skipped.append(i.entry)
                items.removeAll { $0.entry.id == i.entry.id }
                continue
            }
            guard symlink(target, url(fresh, i.path).path) == 0 else { throw Self.posix(i.entry.path) }
        }
    }

    /// 符号链接目标必须是相对路径且留在目标文件夹内。
    ///
    /// “..” 只允许出现在开头：链接所在的各级文件夹都是真实文件夹，开头的 “..” 可以按字面计算；
    /// 经过其他链接之后的 “..” 则可能到达别处。
    static func isSafeLink(_ target: String, depth: Int) -> Bool {
        guard !target.isEmpty, !target.hasPrefix("/"), !target.utf8.contains(0) else { return false }
        var up = 0, descended = false
        for c in target.split(separator: "/") where c != "." {
            if c == ".." {
                if descended { return false }
                up += 1
            } else {
                descended = true
            }
        }
        return up <= depth
    }

    private func apply(_ e: ArchiveEntry, fd: Int32) {
        if options.restoresPermissions, let p = e.permissions {
            fchmod(fd, mode_t(p & 0o777) | (e.kind == .directory ? 0o700 : 0o600))
        } else {
            fchmod(fd, e.kind == .directory ? 0o755 : 0o644)
        }
        if options.restoresModificationDates, let d = e.modificationDate {
            let t = d.timeIntervalSince1970, s = t.rounded(.down)
            guard abs(s) < 1e15 else { return }
            let m = timespec(tv_sec: Int(s), tv_nsec: Int((t - s) * 1e9))
            var times = (timespec(tv_sec: 0, tv_nsec: Int(UTIME_NOW)), m)
            withUnsafePointer(to: &times) {
                _ = $0.withMemoryRebound(to: timespec.self, capacity: 2) { futimens(fd, $0) }
            }
        }
    }

    /// 文件夹的时间会被写入内容改变，最后由深到浅设置。
    private func finishMetadata() throws {
        for i in items.filter({ $0.entry.kind == .directory }).sorted(by: { $0.path.count > $1.path.count }) {
            let fd = open(url(fresh, i.path).path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { continue }
            apply(i.entry, fd: fd)
            close(fd)
        }
    }

    // MARK: 提交

    /// 把临时目录中的内容移动到目标文件夹；任何一步失败都撤销已完成的移动。
    private func commit() throws {
        let fm = FileManager.default
        var undo: [() throws -> Void] = []
        var renamed: [String: String] = [:]
        var kept = Set<[String]>()

        func move(_ from: URL, _ to: URL) throws {
            // rename(2) 会静默替换已有文件，优先使用不允许覆盖的版本。
            if renamex_np(from.path, to.path, UInt32(RENAME_EXCL)) != 0 {
                guard errno == ENOTSUP || errno == EINVAL else { throw Self.posix(to.lastPathComponent) }
                guard Self.mode(to) == nil else { throw ArchiveKitError.destinationExists(to.lastPathComponent) }
                guard rename(from.path, to.path) == 0 else { throw Self.posix(to.lastPathComponent) }
            }
            undo.append { try fm.moveItem(at: to, to: from) }
        }

        func merge(_ path: [String]) throws {
            let from = url(fresh, path), to = url(root, path)
            guard let existing = Self.mode(to) else { return try move(from, to) }
            if existing == S_IFDIR, Self.mode(from) == S_IFDIR {
                for n in try fm.contentsOfDirectory(atPath: from.path).sorted() { try merge(path + [n]) }
                return
            }
            switch options.conflictPolicy {
            case .overwrite:
                try fm.createDirectory(at: old, withIntermediateDirectories: true)
                try move(to, old.appendingPathComponent(UUID().uuidString))
                try move(from, to)
            case .skip: kept.insert(path)
            case .rename, .fail: throw ArchiveKitError.destinationExists(path.joined(separator: "/"))
            }
        }

        do {
            for top in try fm.contentsOfDirectory(atPath: fresh.path).sorted() {
                if options.conflictPolicy == .rename {
                    let name = Self.unique(top) { Self.mode(root.appendingPathComponent($0)) != nil }
                    try move(fresh.appendingPathComponent(top), root.appendingPathComponent(name))
                    renamed[top] = name
                } else {
                    try merge([top])
                }
                result.topLevelItems.append(root.appendingPathComponent(renamed[top] ?? top))
            }
        } catch {
            for u in undo.reversed() { try? u() }
            throw error
        }

        for i in items {
            if (1...i.path.count).contains(where: { kept.contains(Array(i.path.prefix($0))) }) {
                result.skipped.append(i.entry)
                continue
            }
            var p = i.path
            // 目录列表返回的名称可能与写入时的规范化形式不同，按等价比较查找。
            if let n = renamed[p[0]] { p[0] = n }
            result.locations[i.entry.id] = url(root, p)
        }
    }

    // MARK: 系统调用

    /// 文件类型；不跟随符号链接，不存在时为 nil。
    private static func mode(_ u: URL) -> mode_t? {
        var s = stat()
        return lstat(u.path, &s) == 0 ? s.st_mode & S_IFMT : nil
    }

    private static func freeSpace(_ u: URL) -> UInt64? {
        var s = statfs()
        return statfs(u.path, &s) == 0 ? UInt64(s.f_bavail) * UInt64(s.f_bsize) : nil
    }

    private static func posix(_ what: String) -> ArchiveKitError {
        .io("\(what)：\(String(cString: strerror(errno)))")
    }

    private static func remove(_ u: URL) { try? FileManager.default.removeItem(at: u) }

    private static let quarantineName = "com.apple.quarantine"
    private static func quarantine(_ u: URL) -> [UInt8]? {
        let n = getxattr(u.path, quarantineName, nil, 0, 0, 0)
        guard n > 0 else { return nil }
        var b = [UInt8](repeating: 0, count: n)
        return getxattr(u.path, quarantineName, &b, n, 0, 0) == n ? b : nil
    }
}
