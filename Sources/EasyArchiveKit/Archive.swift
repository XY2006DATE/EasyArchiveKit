import EAKCore
import EAKFormats
import Foundation

/// 一个已打开的压缩包。
///
/// ```swift
/// let archive = try await Archive(url: url, password: "secret")
/// for entry in archive.entries { print(entry.path) }
/// try await archive.extract(to: directory)
/// ```
///
/// 实例不可变，可以在任务之间传递并同时使用。所有耗时操作都在后台执行，并响应任务取消。
public struct Archive: Sendable {
    public struct Options: Sendable {
        /// 没有声明编码的文件名使用的编码；为 nil 时自动判断。
        public var nameEncoding: String.Encoding?
        /// 把 `.tar.gz` 这类文件直接当作 TAR 打开，而不是只含一个 `.tar` 的压缩包。
        public var expandsCompressedArchives = true
        /// 按命名规则自动查找同目录下的其他分卷。
        ///
        /// 沙盒中的 App 通常只有所选文件的权限，此时请让用户选择全部分卷并使用 ``Archive/init(volumes:password:options:)``。
        public var locatesVolumes = true
        public init() {}
    }

    /// 压缩包的格式。对 `.tar.gz` 等文件为 `.tar`。
    public let format: ArchiveFormat
    /// 全部条目，按压缩包中的顺序排列。
    public let entries: [ArchiveEntry]
    /// 条目共享压缩上下文。逐个读取会重复解码前面的内容，应尽量一次解压所需的全部条目。
    public let isSolid: Bool
    /// 压缩包文件的总大小，包含全部分卷。
    public let fileSize: UInt64

    let reader: any ArchiveReader
    let password: String?
    /// 用于把隔离标记传递给解压出的文件。
    let sourceURL: URL?
    /// 只有一个数据流且没有记录大小时，用已读取的压缩数据估算进度。
    let tracker: TrackingAccess?

    /// 是否有条目需要密码才能读取。
    public var isEncrypted: Bool { entries.contains(where: \.isEncrypted) }

    /// 打开压缩包并读取目录。格式由文件内容决定，与扩展名无关。
    ///
    /// - Parameter password: 只有加密了文件名的压缩包在打开时就需要密码；其他情况可在解压时再提供。
    /// - Throws: 需要密码而没有提供时抛出 ``ArchiveKitError/passwordRequired``，密码不正确时抛出
    ///   ``ArchiveKitError/wrongPassword``。
    public init(url: URL, password: String? = nil, options: Options = Options()) async throws {
        self = try await background {
            let urls = options.locatesVolumes ? VolumeSet.locate(url) : [url]
            return try Archive(files: urls, name: url.lastPathComponent, password: password, options: options)
        }
    }

    /// 打开由多个分卷组成的压缩包。
    /// - Parameter volumes: 按顺序排列的全部分卷。`.z01` 形式的 ZIP 分卷中，`.zip` 排在最后。
    public init(volumes: [URL], password: String? = nil, options: Options = Options()) async throws {
        guard let first = volumes.first else { throw ArchiveKitError.unknownFormat }
        self = try await background {
            try Archive(files: volumes, name: first.lastPathComponent, password: password, options: options)
        }
    }

    /// 打开内存中的压缩包。
    /// - Parameter name: 原文件名，用于推导 `.gz` 等单流格式的输出名称。
    public init(data: Data, name: String = "", password: String? = nil, options: Options = Options()) async throws {
        self = try await background {
            try Archive([MemoryAccess([UInt8](data))], name: name, password: password, options: options, source: nil)
        }
    }

    private init(files: [URL], name: String, password: String?, options: Options) throws {
        // “x.7z.001” 的输出名称不应包含分卷编号。
        let name = files.count > 1 && Int((name as NSString).pathExtension) != nil
            ? (name as NSString).deletingPathExtension : name
        try self.init(files.map { try FileAccess(url: $0) }, name: name, password: password, options: options, source: files.first)
    }

    private init(
        _ volumes: [any RandomAccess], name: String, password: String?, options: Options, source: URL?
    ) throws {
        let password = password?.isEmpty == true ? nil : password
        let tracking = volumes.count == 1 ? TrackingAccess(volumes[0]) : nil
        let volumes = tracking.map { [$0] } ?? volumes
        reader = try FormatDetector.open(volumes, name: name, options: .init(
            password: password, nameEncoding: options.nameEncoding,
            expandsCompressedArchives: options.expandsCompressedArchives
        ))
        format = reader.format
        entries = reader.entries
        isSolid = reader.isSolid
        fileSize = volumes.reduce(0) { $0 + $1.size }
        self.password = password
        sourceURL = source
        tracker = reader.format.isSingleStream ? tracking : nil
    }

    // MARK: 读取

    /// 检查密码能否读取加密内容，用于在解压前提示用户重新输入。
    ///
    /// 只读取一个条目的开头，因此很快。没有加密内容时返回 true。ZipCrypto、RAR4 与 7Z 没有可靠的密码校验值，
    /// 条目很大时错误的密码有极小概率通过检查，但解压时仍会因校验失败而报错。
    public func verifyPassword(_ password: String) async throws -> Bool {
        let candidates = entries.filter { $0.isEncrypted && $0.kind != .directory && $0.size != 0 }
        let pick = isSolid ? candidates.first : candidates.min { $0.size ?? .max < $1.size ?? .max }
        guard let pick else { return true }
        return try await background { [reader] in
            struct Enough: Error {}
            do {
                try reader.forEach([pick.id], password: password) { _, src in
                    var left = 4 << 20
                    try src.forEachChunk {
                        left -= $0.count
                        if left < 0 { throw Enough() }
                    }
                }
            } catch is Enough {
                return true
            } catch ArchiveKitError.wrongPassword {
                return false
            }
            return true
        }
    }

    /// 把一个条目读入内存。
    /// - Parameter limit: 允许的最大长度，防止异常数据耗尽内存。
    public func data(for entry: ArchiveEntry, password: String? = nil, limit: Int = 256 << 20) async throws -> Data {
        try await background { [self] in
            var out = Data()
            try read(entry, password) {
                guard out.count + $0.count <= limit else { throw ArchiveKitError.limitExceeded("条目大小") }
                out.append(contentsOf: $0)
            }
            return out
        }
    }

    /// 分块读取一个条目，不在内存中保留全部内容。
    ///
    /// 长度与校验值在最后才能核对，因此方法正常返回之前，收到的数据都不应视为可信。
    /// - Parameter chunk: 在后台依次调用；缓冲区只在调用期间有效。
    public func read(
        _ entry: ArchiveEntry, password: String? = nil,
        chunk: @escaping @Sendable (UnsafeRawBufferPointer) throws -> Void
    ) async throws {
        try await background { [self] in try read(entry, password, chunk) }
    }

    private func read(_ entry: ArchiveEntry, _ password: String?, _ chunk: (UnsafeRawBufferPointer) throws -> Void) throws {
        try reader.forEach([entry.id], password: password ?? self.password) { _, src in try src.forEachChunk(chunk) }
    }

    /// 解码全部条目并核对校验值，不写入任何文件。
    public func test(
        password: String? = nil, progress: (@Sendable (ExtractionProgress) -> Void)? = nil
    ) async throws {
        try await background { [self] in
            var meter = ProgressMeter(entries, tracker, progress)
            try reader.forEach(Set(entries.map(\.id)), password: password ?? self.password) { e, src in
                meter.begin(e)
                try src.forEachChunk { meter.add($0.count) }
                meter.end()
            }
        }
    }
}

extension ByteSource {
    func forEachChunk(_ body: (UnsafeRawBufferPointer) throws -> Void) throws {
        let size = 1 << 18
        let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: size)
        defer { buf.deallocate() }
        while true {
            try Task.checkCancellation()
            let n = try fill(buf, size)
            if n > 0 { try body(UnsafeRawBufferPointer(start: buf, count: n)) }
            if n < size { return }
        }
    }
}

/// 在后台执行同步工作，并把调用方的取消传递过去。
func background<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    let task = Task.detached(priority: Task.currentPriority) { try work() }
    return try await withTaskCancellationHandler { try await task.value } onCancel: { task.cancel() }
}
