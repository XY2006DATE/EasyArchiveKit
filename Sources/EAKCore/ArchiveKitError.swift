import Foundation

/// 解压过程中可能抛出的错误。取消操作统一抛出 `CancellationError`。
public enum ArchiveKitError: Error, Equatable, Sendable {
    /// 无法识别文件格式。
    case unknownFormat
    /// 格式能识别，但使用了尚未支持的特性（附说明）。
    case unsupported(String)
    /// 需要密码。
    case passwordRequired
    /// 密码错误。对没有独立校验值的格式（7Z、RAR3），
    /// 加密数据本身损坏也会表现为此错误。
    case wrongPassword
    /// 数据损坏（附说明）。
    case corrupted(String)
    /// 数据提前结束。
    case truncated
    /// 校验值不匹配（附条目路径）。
    case checksumMismatch(String)
    /// 缺少分卷（附文件名）。
    case missingVolume(String)
    /// 路径不安全，会写到目标目录之外。
    case unsafePath(String)
    /// 超出安全限制。
    case limitExceeded(String)
    /// 目标位置已有同名文件。
    case destinationExists(String)
    /// 磁盘空间不足。
    case insufficientDiskSpace(required: UInt64, available: UInt64)
    /// 系统读写错误。
    case io(String)
}

extension ArchiveKitError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .unknownFormat: return "无法识别的压缩格式"
        case .unsupported(let s): return "暂不支持：\(s)"
        case .passwordRequired: return "需要密码"
        case .wrongPassword: return "密码错误"
        case .corrupted(let s): return "压缩包已损坏：\(s)"
        case .truncated: return "压缩包不完整"
        case .checksumMismatch(let s): return "校验失败：\(s)"
        case .missingVolume(let s): return "缺少分卷：\(s)"
        case .unsafePath(let s): return "压缩包包含不安全路径：\(s)"
        case .limitExceeded(let s): return "超出安全限制：\(s)"
        case .destinationExists(let s): return "目标位置已存在：\(s)"
        case .insufficientDiskSpace: return "磁盘空间不足"
        case .io(let s): return "读写失败：\(s)"
        }
    }
}

package func corrupted(_ what: String) -> ArchiveKitError { .corrupted(what) }
