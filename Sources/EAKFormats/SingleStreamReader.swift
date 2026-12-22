import EAKCodecs
import EAKCore
import Foundation

extension ArchiveFormat {
    /// 打开单流格式的解码器；非单流格式返回 nil。
    package func openStream(_ src: any ByteSource) throws -> (any ByteSource)? {
        switch self {
        case .gzip: return GzipSource(src)
        case .bzip2: return BZip2Source(src)
        case .xz: return XZSource(src)
        case .lzma: return try openLZMAAlone(src)
        case .lzip: return LzipSource(src)
        case .zstandard: return ZstandardSource(src)
        case .lz4: return try LZ4Source(src)
        case .brotli: return try BrotliSource(src)
        case .zlib: return try InflateSource(InputBuffer(src), wrapper: .zlib)
        case .compress: return LZWSource(src)
        default: return nil
        }
    }
}

/// 只含一个数据流的压缩文件，表现为只有一个条目的压缩包。
package final class SingleStreamReader: ArchiveReader {
    package let format: ArchiveFormat
    package let entries: [ArchiveEntry]
    package let isSolid = false
    private let access: any RandomAccess

    package init(_ access: any RandomAccess, format: ArchiveFormat, name: String) {
        self.access = access
        self.format = format
        entries = [ArchiveEntry(id: 0, path: name, kind: .file, compressedSize: access.size, method: format.rawValue)]
    }

    package func forEach(
        _ wanted: Set<Int>, password: String?, _ body: (ArchiveEntry, any ByteSource) throws -> Void
    ) throws {
        guard wanted.contains(0) else { return }
        guard let s = try format.openStream(SliceSource(access, offset: 0, length: access.size)) else {
            throw ArchiveKitError.unknownFormat
        }
        try body(entries[0], s)
    }
}
