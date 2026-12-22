import Foundation

/// 压缩包中的一个条目。
public struct ArchiveEntry: Sendable, Identifiable, Hashable {
    public enum Kind: Sendable, Hashable {
        case file
        case directory
        /// 目标路径存放在条目数据中时，`linkTarget` 为 nil，解压时才读取。
        case symbolicLink
        case hardLink
        /// 设备文件、管道等不会被解压的类型。
        case other
    }

    /// 在压缩包中的序号，从 0 开始。
    public let id: Int
    /// 压缩包内记录的路径，未经安全处理，不要直接用来拼接输出位置。
    public var path: String
    public var kind: Kind
    /// 解压后的大小；格式没有记录时为 nil。
    public var size: UInt64?
    /// 压缩后的大小；固实压缩包无法按条目统计，为 nil。
    public var compressedSize: UInt64?
    public var modificationDate: Date?
    /// POSIX 权限位（低 12 位）；格式没有记录时为 nil。
    public var permissions: UInt16?
    public var isEncrypted: Bool
    /// 压缩方法名称，例如 "Deflate"、"LZMA2"。
    public var method: String
    public var linkTarget: String?

    package init(
        id: Int, path: String, kind: Kind, size: UInt64? = nil, compressedSize: UInt64? = nil,
        modificationDate: Date? = nil, permissions: UInt16? = nil, isEncrypted: Bool = false,
        method: String = "Store", linkTarget: String? = nil
    ) {
        self.id = id
        self.path = path
        self.kind = kind
        self.size = size
        self.compressedSize = compressedSize
        self.modificationDate = modificationDate
        self.permissions = permissions
        self.isEncrypted = isEncrypted
        self.method = method
        self.linkTarget = linkTarget
    }

    /// 路径的最后一段。
    public var name: String {
        path.split(whereSeparator: { $0 == "/" || $0 == "\\" }).last.map(String.init) ?? path
    }
}
