/// 压缩包的外层格式。
public enum ArchiveFormat: String, Sendable, CaseIterable, Hashable {
    case zip, sevenZip, rar, tar, cpio, ar, lzh
    case gzip, bzip2, xz, lzma, lzip, zstandard, lz4, brotli, zlib, compress

    /// 只压缩单个数据流的格式。
    public var isSingleStream: Bool {
        switch self {
        case .zip, .sevenZip, .rar, .tar, .cpio, .ar, .lzh: return false
        default: return true
        }
    }
}
