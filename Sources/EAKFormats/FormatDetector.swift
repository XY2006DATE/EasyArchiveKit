import EAKCore
import Foundation

/// 根据文件内容识别格式并创建读取器。扩展名只在没有特征码的格式上起作用。
package enum FormatDetector {
    package struct Options: Sendable {
        package var password: String?
        package var nameEncoding: String.Encoding?
        package var expandsCompressedArchives: Bool
        package init(password: String?, nameEncoding: String.Encoding?, expandsCompressedArchives: Bool) {
            self.password = password
            self.nameEncoding = nameEncoding
            self.expandsCompressedArchives = expandsCompressedArchives
        }
    }

    /// - Parameters:
    ///   - volumes: 按顺序排列的分卷；普通文件只有一个元素。
    ///   - name: 文件名，用于扩展名判断与推导单流格式的输出名称。
    package static func open(_ volumes: [any RandomAccess], name: String, options o: Options) throws -> any ArchiveReader {
        let access: any RandomAccess = volumes.count == 1 ? volumes[0] : ConcatenatedAccess(volumes)
        let head = try access.prefix(at: 0, count: 1024)
        guard !head.isEmpty else { throw ArchiveKitError.truncated }

        if head.starts(with: RARReader.signature5) || head.starts(with: RARReader.signature4) {
            return try RARReader(volumes, password: o.password, nameEncoding: o.nameEncoding)
        }
        if head.starts(with: SevenZipReader.signature) { return try SevenZipReader(access, password: o.password) }
        if head.starts(with: [0x50, 0x4B, 3, 4]) || head.starts(with: [0x50, 0x4B, 5, 6])
            || head.starts(with: [0x50, 0x4B, 7, 8]) || head.starts(with: [0x50, 0x4B, 0x30, 0x30]) {
            return try ZIPReader(access, nameEncoding: o.nameEncoding)
        }
        if let r = try sequential(head, o, isSolid: false, open: { try SliceSource(access, offset: 0, length: access.size) }) {
            return r
        }
        if let f = streamFormat(head, name) {
            let open: @Sendable () throws -> any ByteSource = {
                try f.openStream(SliceSource(access, offset: 0, length: access.size))!
            }
            if o.expandsCompressedArchives {
                var inner = [UInt8](repeating: 0, count: 1024)
                let n = try inner.withUnsafeMutableBufferPointer { try open().fill($0.baseAddress!, 1024) }
                if let r = try sequential(Array(inner[..<n]), o, isSolid: true, open: open) { return r }
            }
            let recorded = f == .gzip ? gzipName(head, o.nameEncoding) : nil
            return SingleStreamReader(access, format: f, name: recorded ?? outputName(name, f))
        }
        // 自解压程序：可执行文件之后附带压缩包。
        if head.starts(with: [0x4D, 0x5A]) || head.starts(with: [0x7F, 0x45, 0x4C, 0x46]) || head.starts(with: [0x23, 0x21]) {
            if let r = try selfExtracting(volumes, o) { return r }
        }
        // ZIP 允许在前部附加任意数据，只能从末尾判断。
        if let zip = try? ZIPReader(access, nameEncoding: o.nameEncoding), !zip.entries.isEmpty { return zip }
        throw ArchiveKitError.unknownFormat
    }

    private static func sequential(
        _ head: [UInt8], _ o: Options, isSolid: Bool, open: @escaping @Sendable () throws -> any ByteSource
    ) throws -> SequentialReader? {
        func make(
            _ f: ArchiveFormat, _ walk: @escaping SequentialReader.Walk, _ resolve: (inout [ArchiveEntry]) -> Void = { _ in }
        ) throws -> SequentialReader {
            try SequentialReader(f, isSolid: isSolid, nameEncoding: o.nameEncoding, open: open, walk: walk, resolve: resolve)
        }
        if TARFormat.isHeader(head) { return try make(.tar, TARFormat.walk) }
        if head.starts(with: ARFormat.signature) { return try make(.ar, ARFormat.walk) }
        if CPIOFormat.isHeader(head) { return try make(.cpio, CPIOFormat.walk, CPIOFormat.resolveLinks) }
        if LZHFormat.isHeader(head) { return try make(.lzh, LZHFormat.walk) }
        return nil
    }

    static func streamFormat(_ h: [UInt8], _ name: String) -> ArchiveFormat? {
        if h.starts(with: [0x1F, 0x8B]) { return .gzip }
        if h.starts(with: [0x1F, 0x9D]) { return .compress }
        if h.starts(with: [0x42, 0x5A, 0x68]) { return .bzip2 }
        if h.starts(with: [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0]) { return .xz }
        if h.starts(with: [0x4C, 0x5A, 0x49, 0x50]) { return .lzip }
        if h.starts(with: [0x28, 0xB5, 0x2F, 0xFD]) { return .zstandard }
        if h.starts(with: [0x04, 0x22, 0x4D, 0x18]) || h.starts(with: [0x02, 0x21, 0x4C, 0x18]) { return .lz4 }
        if h.count >= 4, (0x50...0x5F).contains(h[0]), Array(h[1..<4]) == [0x2A, 0x4D, 0x18] {
            return name.lowercased().hasSuffix("lz4") ? .lz4 : .zstandard
        }
        switch (name as NSString).pathExtension.lowercased() {
        case "lzma", "tlz": return h.count >= 13 && h[0] < 225 ? .lzma : nil
        case "br", "tbr": return .brotli
        case "zlib", "zz": return isZlib(h) ? .zlib : nil
        default: break
        }
        if isZlib(h), h[1] & 0x20 == 0 { return .zlib }
        // 默认参数的 .lzma：props 0x5D，字典为 2 的幂，长度高位为 0 或未知。
        if h.count >= 13, h[0] == 0x5D, h[1] == 0, h[2] == 0, (h[11] == 0 && h[12] == 0) || h[5..<13].allSatisfy({ $0 == 0xFF }) {
            return .lzma
        }
        return nil
    }

    private static func isZlib(_ h: [UInt8]) -> Bool {
        h.count >= 2 && h[0] & 0x0F == 8 && h[0] >> 4 <= 7 && (Int(h[0]) << 8 | Int(h[1])) % 31 == 0
    }

    /// GZip 头中记录的原文件名，只取最后一段。
    private static func gzipName(_ h: [UInt8], _ encoding: String.Encoding?) -> String? {
        guard h.count > 10, h[3] & 8 != 0 else { return nil }
        var at = 10
        if h[3] & 4 != 0, h.count > 12 { at += 2 + Int(h[10]) + Int(h[11]) << 8 }
        guard at < h.count, let end = h[at...].firstIndex(of: 0) else { return nil }
        let raw = Array(h[at..<end])
        let path = TextDecoder(detecting: [raw], preferred: encoding).decode(raw)
        guard let name = path.split(whereSeparator: { $0 == "/" || $0 == "\\" }).last, name != ".", name != ".." else { return nil }
        return String(name)
    }

    private static func outputName(_ name: String, _ f: ArchiveFormat) -> String {
        let ns = name as NSString
        switch ns.pathExtension.lowercased() {
        case "gz", "bz2", "bz", "xz", "lzma", "lz", "zst", "zstd", "lz4", "br", "z", "zlib", "zz":
            let s = ns.deletingPathExtension
            return s.isEmpty ? "data" : s
        case "tgz", "tbz", "tbz2", "txz", "tlz", "tzst", "tbr", "taz":
            return ns.deletingPathExtension + ".tar"
        default: return name.isEmpty ? "data" : name + ".out"
        }
    }

    private static func selfExtracting(_ volumes: [any RandomAccess], _ o: Options) throws -> (any ArchiveReader)? {
        let first = volumes[0]
        let window = try first.prefix(at: 0, count: 4 << 20)
        var i = 0
        while i + 32 <= window.count {
            let b = window[i]
            if b == 0x52 || b == 0x37 {
                let s = window[i..<(i + 8)]
                let v = [OffsetAccess(first, start: UInt64(i)) as any RandomAccess] + volumes.dropFirst()
                if s.starts(with: RARReader.signature5) || s.starts(with: RARReader.signature4) {
                    if let r = try attempt({ try RARReader(v, password: o.password, nameEncoding: o.nameEncoding) }) { return r }
                } else if s.starts(with: SevenZipReader.signature) {
                    if let r = try attempt({ try SevenZipReader(v.count == 1 ? v[0] : ConcatenatedAccess(v), password: o.password) }) {
                        return r
                    }
                }
            }
            i += 1
        }
        return nil
    }

    /// 程序代码中可能偶然出现特征码，解析失败时继续查找；密码类错误说明确实是压缩包。
    private static func attempt(_ make: () throws -> any ArchiveReader) throws -> (any ArchiveReader)? {
        do { return try make() } catch let e as ArchiveKitError {
            switch e {
            case .corrupted, .truncated: return nil
            default: throw e
            }
        }
    }
}
