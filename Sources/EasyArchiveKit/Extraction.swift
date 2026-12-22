import EAKCore
import Foundation

/// 解压选项。
public struct ExtractionOptions: Sendable {
    /// 目标位置已有同名项目时的处理方式。
    public enum ConflictPolicy: Sendable {
        /// 保留已有项目，把解压出的顶层文件或文件夹改名为 “名称 2”。
        case rename
        /// 在开始解压前抛出 ``ArchiveKitError/destinationExists(_:)``。
        case fail
        /// 合并文件夹，保留已有文件。
        case skip
        /// 合并文件夹，替换已有文件。
        case overwrite
    }

    public var conflictPolicy = ConflictPolicy.rename
    /// 跳过路径或链接目标超出目标文件夹的条目；为 false 时遇到此类条目即失败。
    public var skipsUnsafeEntries = false
    /// 只跳过指向目标文件夹之外的符号链接；其他不安全的条目仍然报错。
    public var skipsUnsafeLinks = false
    /// 解压后总大小的上限。
    public var maximumTotalSize: UInt64?
    /// 解压后总大小与压缩包大小之比的上限，用于防范压缩炸弹。
    public var maximumExpansionRatio: Double?
    public var maximumEntryCount = 1_000_000
    /// 恢复权限位。setuid、setgid 与 sticky 位始终丢弃。
    public var restoresPermissions = true
    public var restoresModificationDates = true
    /// 把压缩包的隔离标记（来自互联网）传递给解压出的文件，使 Gatekeeper 继续生效。
    public var propagatesQuarantine = true
    public init() {}
}

/// 解压进度。
public struct ExtractionProgress: Sendable {
    public var currentEntry: ArchiveEntry
    public var completedEntries: Int
    public var totalEntries: Int
    public var completedBytes: UInt64
    /// 有条目没有记录大小时为 nil。
    public var totalBytes: UInt64?

    /// 总大小未知时，根据已读取的压缩数据估算。
    var estimatedFraction: Double?

    public var fractionCompleted: Double? {
        guard let totalBytes else { return estimatedFraction }
        return totalBytes == 0 ? 1 : min(1, Double(completedBytes) / Double(totalBytes))
    }
}

/// 解压结果。
public struct ExtractionResult: Sendable {
    /// 目标文件夹中新建或合并的顶层项目。
    public var topLevelItems: [URL] = []
    /// 条目序号对应的最终位置，不含被跳过的条目。
    public var locations: [ArchiveEntry.ID: URL] = [:]
    /// 没有解压的条目：不安全的条目、设备文件，以及按冲突策略保留了已有文件的条目。
    public var skipped: [ArchiveEntry] = []
}

/// 汇总进度并限制回调频率。
struct ProgressMeter {
    private let report: (@Sendable (ExtractionProgress) -> Void)?
    private var state: ExtractionProgress?
    private let tracker: TrackingAccess?
    private let total: Int
    private let totalBytes: UInt64?
    private var done = 0
    private(set) var bytes: UInt64 = 0
    private var last = DispatchTime(uptimeNanoseconds: 0)

    init(_ entries: [ArchiveEntry], _ tracker: TrackingAccess?, _ report: (@Sendable (ExtractionProgress) -> Void)?) {
        self.report = report
        self.tracker = tracker
        total = entries.count
        totalBytes = Self.totalSize(entries)
    }

    static func totalSize(_ entries: [ArchiveEntry]) -> UInt64? {
        var sum: UInt64 = 0
        for e in entries where e.kind == .file {
            guard let s = e.size else { return nil }
            let (v, overflow) = sum.addingReportingOverflow(s)
            if overflow { return nil }
            sum = v
        }
        return sum
    }

    mutating func begin(_ e: ArchiveEntry) {
        state = ExtractionProgress(
            currentEntry: e, completedEntries: done, totalEntries: total, completedBytes: bytes, totalBytes: totalBytes
        )
    }
    mutating func add(_ n: Int) {
        bytes += UInt64(n)
        send(force: false)
    }
    mutating func end() {
        done += 1
        send(force: done == total)
    }
    private mutating func send(force: Bool) {
        guard let report, var s = state else { return }
        let now = DispatchTime.now()
        guard force || now.uptimeNanoseconds - last.uptimeNanoseconds > 50_000_000 else { return }
        last = now
        s.completedBytes = bytes
        s.completedEntries = done
        s.estimatedFraction = tracker?.fraction
        report(s)
    }
}

extension Archive {
    /// 解压到文件夹。
    ///
    /// 内容先写入目标文件夹内的临时目录，全部通过校验后才移动到最终位置。中途失败或取消时，目标文件夹保持原样。
    ///
    /// - Parameters:
    ///   - directory: 目标文件夹，不存在时自动创建。
    ///   - selection: 要解压的条目；为 nil 时解压全部。选择文件夹条目不会自动包含其中的内容。
    ///     修改条目的 `path` 可以改变它在目标文件夹中的位置。
    ///   - password: 为 nil 时使用打开压缩包时提供的密码。
    ///   - progress: 在后台调用，每秒至多约 20 次。
    @discardableResult
    public func extract(
        to directory: URL, entries selection: [ArchiveEntry]? = nil, password: String? = nil,
        options: ExtractionOptions = ExtractionOptions(),
        progress: (@Sendable (ExtractionProgress) -> Void)? = nil
    ) async throws -> ExtractionResult {
        try await background { [self] in
            let fm = FileManager.default
            let existed = fm.fileExists(atPath: directory.path)
            do {
                try fm.createDirectory(at: directory, withIntermediateDirectories: true)
                let e = try Extractor(self, directory.resolvingSymlinksInPath(), selection ?? entries, options)
                return try e.run(password: password ?? self.password, progress: progress)
            } catch {
                // 只删除自己创建且仍为空的文件夹。
                if !existed { rmdir(directory.path) }
                throw Extractor.wrap(error)
            }
        }
    }
}
