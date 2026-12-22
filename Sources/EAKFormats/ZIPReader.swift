import EAKCodecs
import EAKCore
import EAKCrypto
import CommonCrypto
import Foundation

/// ZIP / ZIPX，支持 ZIP64、分卷、ZipCrypto 与 WinZip AES。
package final class ZIPReader: ArchiveReader {
    private struct Item: Sendable {
        var flags = 0
        var method = 0
        var crc: UInt32 = 0
        var time: UInt32 = 0
        var packed: UInt64 = 0
        var size: UInt64 = 0
        var offset: UInt64 = 0
        /// WinZip AES：版本（1 或 2）与强度（1...3）。
        var aes: (version: Int, strength: Int)?
    }

    package let format = ArchiveFormat.zip
    package let entries: [ArchiveEntry]
    package let isSolid = false
    private let access: any RandomAccess
    private let items: [Item]

    package init(_ access: any RandomAccess, nameEncoding: String.Encoding?) throws {
        self.access = access
        let dir = try Self.locateDirectory(access)
        var c = ByteCursor(try access.bytes(at: dir.offset, count: dir.size))
        var items: [Item] = [], entries: [ArchiveEntry] = []
        var rawNames: [[UInt8]?] = [], backslashed: [Int] = []

        while c.remaining >= 46 {
            guard try c.u32() == 0x0201_4B50 else { break }
            var it = Item()
            let madeBy = try c.u16() >> 8
            _ = try c.u16()
            it.flags = try c.u16()
            it.method = try c.u16()
            it.time = try c.u32()
            it.crc = try c.u32()
            it.packed = UInt64(try c.u32())
            it.size = UInt64(try c.u32())
            let nameLen = try c.u16(), extraLen = try c.u16(), commentLen = try c.u16()
            var disk = try c.u16()
            _ = try c.u16()
            let attributes = try c.u32()
            var offset = UInt64(try c.u32())
            let raw = try c.bytes(nameLen)
            var name: String?
            if it.flags & 0x800 != 0 { name = String(bytes: raw, encoding: .utf8) }
            var date = Date(dosTime: it.time)
            // 一些 Windows 工具用反斜杠作为分隔符。
            let backslash = madeBy != 3 && madeBy != 19 && raw.contains(0x5C) && !raw.contains(0x2F)

            var x = ByteCursor(try c.bytes(extraLen))
            while x.remaining >= 4 {
                let id = try x.u16(), n = try x.u16()
                guard n <= x.remaining else { break }
                var f = ByteCursor(try x.bytes(n))
                switch id {
                case 0x0001:
                    if it.size == 0xFFFF_FFFF { it.size = try f.u64() }
                    if it.packed == 0xFFFF_FFFF { it.packed = try f.u64() }
                    if offset == 0xFFFF_FFFF { offset = try f.u64() }
                    if disk == 0xFFFF { disk = Int(try f.u32()) }
                case 0x7075 where n > 5:
                    let version = try f.u8(), crc = try f.u32()
                    if version == 1, crc == CRC32.of(raw) { name = String(bytes: try f.bytes(f.remaining), encoding: .utf8) }
                case 0x5455 where n >= 5:
                    if try f.u8() & 1 != 0 { date = Date(timeIntervalSince1970: Double(Int32(bitPattern: try f.u32()))) }
                case 0x000A where n >= 32:
                    try f.skip(8)
                    date = Date(fileTime: try f.u64())
                case 0x9901 where n >= 7:
                    let version = try f.u16()
                    _ = try f.u16()
                    it.aes = (version, Int(try f.u8()))
                    it.method = try f.u16()
                default: break
                }
            }
            try c.skip(commentLen)

            it.offset = try dir.resolve(disk: disk, offset: offset)
            let mode = Int(attributes >> 16)
            let unix = madeBy == 3 || madeBy == 19
            var kind = unix ? entryKind(mode: mode) ?? .file : .file
            if raw.last == 0x2F || (backslash && raw.last == 0x5C) || (kind == .file && attributes & 0x10 != 0 && it.size == 0) { kind = .directory }
            if backslash { backslashed.append(entries.count) }
            rawNames.append(name == nil ? raw : nil)
            entries.append(ArchiveEntry(
                id: entries.count, path: name ?? "", kind: kind, size: it.size, compressedSize: it.packed,
                modificationDate: date, permissions: unix && mode != 0 ? UInt16(mode & 0xFFF) : nil,
                isEncrypted: it.flags & 1 != 0, method: Self.methodName(it.method)
            ))
            items.append(it)
        }
        guard entries.count == dir.count || dir.count == 0xFFFF || dir.count & 0xFFFF == entries.count & 0xFFFF else {
            throw corrupted("ZIP 中央目录")
        }
        let decoder = TextDecoder(detecting: rawNames.compactMap { $0 }, preferred: nameEncoding)
        for (i, raw) in rawNames.enumerated() { if let raw { entries[i].path = decoder.decode(raw) } }
        for i in backslashed { entries[i].path = entries[i].path.replacingOccurrences(of: "\\", with: "/") }
        self.items = items
        self.entries = entries
    }

    // MARK: 目录定位

    private struct Directory {
        var offset: UInt64
        var size: Int
        var count: Int
        /// 分卷时每个磁盘的起点；单文件时为文件前部附加数据的长度。
        var diskStarts: [UInt64]
        var base: UInt64

        func resolve(disk: Int, offset: UInt64) throws -> UInt64 {
            if diskStarts.isEmpty { return base + offset }
            guard disk < diskStarts.count else { throw corrupted("ZIP 分卷编号") }
            return diskStarts[disk] + offset
        }
    }

    private static func locateDirectory(_ a: any RandomAccess) throws -> Directory {
        let tailSize = Int(min(a.size, 65557))
        let tailStart = a.size - UInt64(tailSize)
        let tail = try a.bytes(at: tailStart, count: tailSize)
        var at = tailSize - 22
        while at >= 0 {
            if tail[at] == 0x50, tail[at + 1] == 0x4B, tail[at + 2] == 5, tail[at + 3] == 6 {
                let comment = Int(tail[at + 20]) | Int(tail[at + 21]) << 8
                // 允许文件末尾有少量附加数据。
                if at + 22 + comment <= tailSize { break }
            }
            at -= 1
        }
        guard at >= 0 else { throw a.size == 0 ? ArchiveKitError.truncated : corrupted("找不到 ZIP 中央目录") }
        var c = ByteCursor(tail, at: at + 4)
        var disk = try c.u16()
        var dirDisk = try c.u16()
        _ = try c.u16()
        var count = try c.u16()
        var size = UInt64(try c.u32())
        var offset = UInt64(try c.u32())
        var end = tailStart + UInt64(at)

        let starts = (a as? ConcatenatedAccess)?.starts ?? []
        if at >= 20 {
            var l = ByteCursor(tail, at: at - 20)
            if try l.u32() == 0x0706_4B50 {
                let zDisk = Int(try l.u32())
                var pos = try l.u64()
                if disk > 0, zDisk < starts.count { pos += starts[zDisk] }
                // 前部有附加数据时记录的位置会偏小，改为从定位记录往前找。
                var h = try a.prefix(at: pos, count: 56)
                if h.count < 56 || Array(h[0..<4]) != [0x50, 0x4B, 6, 6], end >= 76 {
                    pos = end - 76
                    h = try a.bytes(at: pos, count: 56)
                }
                var z = ByteCursor(h)
                guard try z.u32() == 0x0606_4B50 else { throw corrupted("ZIP64 目录") }
                try z.skip(12)
                disk = Int(try z.u32())
                dirDisk = Int(try z.u32())
                try z.skip(8)
                let n = try z.u64()
                guard n <= 1 << 31 else { throw corrupted("ZIP64 目录") }
                count = Int(n)
                size = try z.u64()
                offset = try z.u64()
                end = pos
            }
        }
        guard size <= 1 << 31, size <= end else { throw corrupted("ZIP 中央目录") }
        if disk > 0 {
            guard disk + 1 == starts.count else {
                throw ArchiveKitError.missingVolume("ZIP 分卷，共 \(disk + 1) 个")
            }
            guard dirDisk < starts.count else { throw corrupted("ZIP 分卷编号") }
            return Directory(offset: starts[dirDisk] + offset, size: Int(size), count: count, diskStarts: starts, base: 0)
        }
        let actual = end - size
        guard actual >= offset else { throw ArchiveKitError.truncated }
        return Directory(offset: actual, size: Int(size), count: count, diskStarts: [], base: actual - offset)
    }

    private static func methodName(_ m: Int) -> String {
        switch m {
        case 0: return "Store"
        case 8: return "Deflate"
        case 9: return "Deflate64"
        case 12: return "BZip2"
        case 14: return "LZMA"
        case 20, 93: return "Zstandard"
        case 95: return "XZ"
        case 98: return "PPMd"
        default: return "Method \(m)"
        }
    }

    // MARK: 读取

    package func forEach(
        _ wanted: Set<Int>, password: String?, _ body: (ArchiveEntry, any ByteSource) throws -> Void
    ) throws {
        for (e, it) in zip(entries, items) where wanted.contains(e.id) {
            try Task.checkCancellation()
            try body(e, e.kind == .directory ? EmptySource() : try open(e, it, password))
        }
    }

    private func open(_ e: ArchiveEntry, _ it: Item, _ password: String?) throws -> any ByteSource {
        var h = ByteCursor(try access.bytes(at: it.offset, count: 30))
        guard try h.u32() == 0x0403_4B50 else { throw corrupted("ZIP 本地文件头：\(e.path)") }
        try h.skip(22)
        var offset = it.offset + 30 + UInt64(try h.u16())
        offset += UInt64(try h.u16())
        var packed = it.packed
        var src: any ByteSource
        var crc: UInt32? = it.crc

        if it.flags & 1 != 0 {
            if it.flags & 0x40 != 0 { throw ArchiveKitError.unsupported("PKWARE 强加密") }
            guard let password else { throw ArchiveKitError.passwordRequired }
            if let aes = it.aes {
                guard (1...3).contains(aes.strength) else { throw corrupted("ZIP AES 参数") }
                let keyLen = 8 + 8 * aes.strength, saltLen = keyLen / 2
                guard packed >= UInt64(saltLen + 12) else { throw ArchiveKitError.truncated }
                let head = try access.bytes(at: offset, count: saltLen + 2)
                offset += UInt64(saltLen + 2)
                packed -= UInt64(saltLen + 12)
                var found: [UInt8]?
                for p in Self.passwordBytes(password) {
                    let k = try pbkdf2(
                        kCCPRFHmacAlgSHA1, password: p, salt: Array(head[..<saltLen]), rounds: 1000, length: keyLen * 2 + 2
                    )
                    if Array(k[(keyLen * 2)...]) == Array(head[saltLen...]) { found = k; break }
                }
                guard let k = found else { throw ArchiveKitError.wrongPassword }
                src = try WinZipAESSource(
                    SliceSource(access, offset: offset, length: packed),
                    trailer: SliceSource(access, offset: offset + packed, length: 10),
                    key: Array(k[..<keyLen]), macKey: Array(k[keyLen..<(keyLen * 2)]), name: e.path
                )
                // AE-2 不记录 CRC，完整性由 HMAC 保证。
                if aes.version == 2 { crc = nil }
            } else {
                guard packed >= 12 else { throw ArchiveKitError.truncated }
                let head = try access.bytes(at: offset, count: 12)
                offset += 12
                packed -= 12
                let check = UInt8(truncatingIfNeeded: it.flags & 8 != 0 ? it.time >> 8 : it.crc >> 24)
                var found: ZipCryptoKeys?
                for p in Self.passwordBytes(password) {
                    var keys = ZipCryptoKeys(password: p), h = head
                    h.withUnsafeMutableBufferPointer { keys.decrypt($0.baseAddress!, 12) }
                    if h[11] == check || (it.flags & 8 != 0 && h[11] == UInt8(it.crc >> 24)) { found = keys; break }
                }
                guard let keys = found else { throw ArchiveKitError.wrongPassword }
                src = ZipCryptoSource(try SliceSource(access, offset: offset, length: packed), keys: keys)
            }
        } else {
            src = try SliceSource(access, offset: offset, length: packed)
        }
        let decoded = try decode(src, it, size: it.size)
        let verified: any ByteSource = VerifyingSource(decoded, name: e.path, size: it.size, crc32: crc)
        // ZipCrypto 只有 1 字节校验，错误密码有 1/256 的概率通过，表现为数据错误。
        guard it.flags & 1 != 0 else { return verified }
        return it.aes == nil ? PasswordErrorSource(verified) : AuthenticatedSource(verified, src)
    }

    private func decode(_ s: any ByteSource, _ it: Item, size: UInt64) throws -> any ByteSource {
        // 有的工具为空文件写入的压缩数据不完整。
        if size == 0 { return EmptySource() }
        switch it.method {
        case 0: return s
        case 8: return try InflateSource(s)
        case 9: return try Deflate64Source(s, outputSize: size)
        case 12: return BZip2Source(s)
        case 14:
            let input = InputBuffer(s)
            _ = try input.le16()
            guard try input.le16() == 5 else { throw corrupted("ZIP LZMA 参数") }
            let props = try input.byte(), dict = try input.le32()
            return try LZMASource(input, properties: props, dictionary: UInt64(dict), outputSize: size)
        case 20, 93: return ZstandardSource(s)
        case 95: return XZSource(s)
        case 98: return try PPMd8Source(s, outputSize: size)
        default: throw ArchiveKitError.unsupported("ZIP 压缩方法 \(it.method)")
        }
    }

    /// ZIP 没有规定密码编码，依次尝试 UTF-8 与常见的本地编码。
    static func passwordBytes(_ p: String) -> [[UInt8]] {
        var out = [Array(p.utf8)]
        if p.utf8.contains(where: { $0 >= 0x80 }) {
            for e in [TextDecoder.gb18030, TextDecoder.shiftJIS, TextDecoder.big5, TextDecoder.korean, TextDecoder.cp437] {
                if let d = p.data(using: e) { let b = Array(d); if !out.contains(b) { out.append(b) } }
            }
        }
        return out
    }
}

/// 解码器可能在读完全部密文之前就结束；此处保证密文读尽，从而一定核对 HMAC。
private final class AuthenticatedSource: ByteSource {
    private let src: any ByteSource
    private let cipher: any ByteSource
    private var done = false
    init(_ src: any ByteSource, _ cipher: any ByteSource) { self.src = src; self.cipher = cipher }
    func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        let n = try src.read(dst, count)
        if n == 0, !done {
            done = true
            try cipher.drain()
        }
        return n
    }
}
