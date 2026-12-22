import EAKCodecs
import EAKCore
import EAKCrypto
import Foundation

/// 7Z，支持固实压缩、过滤器链、BCJ2、内容加密与文件名加密。
package final class SevenZipReader: ArchiveReader {
    private struct Coder: Sendable {
        var id: UInt64
        var inputs: Int
        var properties: [UInt8]
    }

    private struct Folder: Sendable {
        var coders: [Coder] = []
        /// 输入流序号 → 输出流（即编码器）序号。
        var binds: [Int: Int] = [:]
        /// 打包流依次对应的输入流序号。
        var packed: [Int] = []
        var sizes: [UInt64] = []
        var crc: UInt32?
        var firstPack = 0
        var main = 0

        var size: UInt64 { sizes[main] }
        var isEncrypted: Bool { coders.contains { $0.id == 0x06F1_0701 } }
    }

    private struct Streams {
        var packOffsets: [UInt64] = []
        var packSizes: [UInt64] = []
        var folders: [Folder] = []
        /// 每个 folder 内各文件的大小与 CRC。
        var substreams: [[(UInt64, UInt32?)]] = []
    }

    package let format = ArchiveFormat.sevenZip
    package let entries: [ArchiveEntry]
    package let isSolid: Bool
    private let access: any RandomAccess
    private let folders: [Folder]
    private let packOffsets: [UInt64]
    private let packSizes: [UInt64]
    /// 每个 folder 内的条目：（条目序号，大小，CRC）。
    private let contents: [[(id: Int, size: UInt64, crc: UInt32?)]]
    private let keys = KeyCache<[UInt8]>()

    package static let signature: [UInt8] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]

    package init(_ access: any RandomAccess, password: String?) throws {
        self.access = access
        var h = ByteCursor(try access.bytes(at: 0, count: 32))
        guard try h.bytes(6) == Self.signature else { throw corrupted("7Z 文件头") }
        guard try h.u8() == 0 else { throw ArchiveKitError.unsupported("7Z 版本") }
        _ = try h.u8()
        let startCRC = try h.u32()
        guard CRC32.of(h.data[12..<32]) == startCRC else { throw corrupted("7Z 文件头") }
        let nextOffset = try h.u64(), nextSize = try h.u64(), nextCRC = try h.u32()

        var streams = Streams()
        var entries: [ArchiveEntry] = []
        var contents: [[(id: Int, size: UInt64, crc: UInt32?)]] = []
        if nextSize > 0 {
            guard nextSize <= 1 << 30, nextOffset <= access.size, nextSize <= access.size - nextOffset else {
                throw ArchiveKitError.truncated
            }
            var header = try access.bytes(at: 32 + nextOffset, count: Int(nextSize))
            guard CRC32.of(header) == nextCRC else { throw corrupted("7Z 目录") }
            while header.first == 0x17 {
                var c = ByteCursor(header, at: 1)
                let s = try Self.readStreams(&c)
                guard let f = s.folders.first else { throw corrupted("7Z 目录") }
                guard f.size <= 1 << 30 else { throw ArchiveKitError.limitExceeded("7Z 目录大小") }
                do {
                    let src = try Self.open(f, access, s.packOffsets, s.packSizes, password, keys)
                    header = try src.exactly(Int(f.size))
                    if let crc = f.crc, CRC32.of(header) != crc { throw ArchiveKitError.checksumMismatch("7Z 目录") }
                } catch {
                    throw f.isEncrypted ? PasswordErrorSource.map(error) : error
                }
            }
            if !header.isEmpty {
                var c = ByteCursor(header)
                guard try c.u8() == 0x01 else { throw corrupted("7Z 目录") }
                try Self.readHeader(&c, &streams, &entries, &contents)
            }
        }
        folders = streams.folders
        packOffsets = streams.packOffsets
        packSizes = streams.packSizes
        self.entries = entries
        self.contents = contents
        isSolid = contents.contains { $0.count > 1 }
    }

    // MARK: 目录解析

    private static func number(_ c: inout ByteCursor) throws -> UInt64 {
        let first = try c.u8()
        var mask: UInt8 = 0x80, v: UInt64 = 0
        for i in 0..<8 {
            if first & mask == 0 { return v | UInt64(first & (mask - 1)) << UInt64(8 * i) }
            v |= UInt64(try c.u8()) << UInt64(8 * i)
            mask >>= 1
        }
        return v
    }

    /// 读取数量。每个元素至少占若干位，借此拒绝虚假的巨大数量。
    private static func count(_ c: inout ByteCursor, limit: Int = 1 << 24) throws -> Int {
        let n = try number(&c)
        guard n <= UInt64(limit) else { throw corrupted("7Z 目录数量") }
        return Int(n)
    }

    private static func bitVector(_ c: inout ByteCursor, _ n: Int) throws -> [Bool] {
        let b = try c.bytes((n + 7) / 8)
        return (0..<n).map { b[$0 >> 3] & (0x80 >> UInt8($0 & 7)) != 0 }
    }

    private static func optionalBitVector(_ c: inout ByteCursor, _ n: Int) throws -> [Bool] {
        try c.u8() != 0 ? [Bool](repeating: true, count: n) : bitVector(&c, n)
    }

    private static func digests(_ c: inout ByteCursor, _ n: Int) throws -> [UInt32?] {
        try optionalBitVector(&c, n).map { $0 ? try c.u32() : nil }
    }

    private static func readStreams(_ c: inout ByteCursor) throws -> Streams {
        var s = Streams()
        var id = try c.u8()
        if id == 0x06 {
            var offset = 32 &+ (try number(&c))
            let n = try count(&c)
            id = try c.u8()
            while id != 0 {
                if id == 0x09 {
                    guard n <= c.remaining else { throw corrupted("7Z 打包流") }
                    for _ in 0..<n {
                        let size = try number(&c)
                        s.packOffsets.append(offset)
                        s.packSizes.append(size)
                        offset = offset &+ size
                    }
                } else if id == 0x0A {
                    _ = try digests(&c, n)
                } else {
                    throw corrupted("7Z 打包流")
                }
                id = try c.u8()
            }
            guard s.packSizes.count == n else { throw corrupted("7Z 打包流") }
            id = try c.u8()
        }
        if id == 0x07 {
            guard try c.u8() == 0x0B else { throw corrupted("7Z 编码信息") }
            let n = try count(&c)
            guard try c.u8() == 0 else { throw ArchiveKitError.unsupported("7Z 外部目录") }
            var pack = 0
            for _ in 0..<n {
                var f = try readFolder(&c)
                f.firstPack = pack
                pack += f.packed.count
                s.folders.append(f)
            }
            guard pack <= s.packSizes.count else { throw corrupted("7Z 编码信息") }
            guard try c.u8() == 0x0C else { throw corrupted("7Z 编码信息") }
            for i in 0..<n { s.folders[i].sizes = try s.folders[i].coders.map { _ in try number(&c) } }
            id = try c.u8()
            if id == 0x0A {
                for (i, d) in try digests(&c, n).enumerated() { s.folders[i].crc = d }
                id = try c.u8()
            }
            guard id == 0 else { throw corrupted("7Z 编码信息") }
            id = try c.u8()
        }
        s.substreams = s.folders.map { [($0.size, $0.crc)] }
        if id == 0x08 {
            var counts = [Int](repeating: 1, count: s.folders.count)
            id = try c.u8()
            if id == 0x0D {
                for i in counts.indices { counts[i] = try count(&c) }
                id = try c.u8()
            }
            var sizes: [[UInt64]] = []
            for (i, f) in s.folders.enumerated() {
                var left = f.size, list: [UInt64] = []
                if counts[i] > 1, id != 0x09 { throw corrupted("7Z 子流") }
                for _ in 0..<max(0, counts[i] - 1) {
                    let v = try number(&c)
                    guard v <= left else { throw corrupted("7Z 子流") }
                    left -= v
                    list.append(v)
                }
                if counts[i] > 0 { list.append(left) }
                sizes.append(list)
            }
            if id == 0x09 { id = try c.u8() }
            var crcs: [UInt32?] = []
            while id != 0 {
                guard id == 0x0A else { throw corrupted("7Z 子流") }
                let missing = zip(s.folders, counts).reduce(0) { $0 + ($1.1 == 1 && $1.0.crc != nil ? 0 : $1.1) }
                crcs = try digests(&c, missing)
                id = try c.u8()
            }
            var k = 0
            for (i, f) in s.folders.enumerated() {
                s.substreams[i] = sizes[i].map { size in
                    if counts[i] == 1, let crc = f.crc { return (size, crc) }
                    defer { k += 1 }
                    return (size, k < crcs.count ? crcs[k] : nil)
                }
            }
            id = try c.u8()
        }
        guard id == 0 else { throw corrupted("7Z 流信息") }
        return s
    }

    private static func readFolder(_ c: inout ByteCursor) throws -> Folder {
        var f = Folder()
        let n = try count(&c, limit: 32)
        guard n > 0 else { throw corrupted("7Z 编码器") }
        var inputs = 0
        for _ in 0..<n {
            let b = try c.u8()
            guard b & 0xC0 == 0 else { throw ArchiveKitError.unsupported("7Z 编码器") }
            let id = try c.bytes(Int(b & 15)).reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
            var nIn = 1
            if b & 0x10 != 0 {
                nIn = try count(&c, limit: 32)
                guard try count(&c, limit: 32) == 1 else { throw ArchiveKitError.unsupported("7Z 多输出编码器") }
            }
            let props = b & 0x20 != 0 ? try c.bytes(try count(&c)) : []
            f.coders.append(Coder(id: id, inputs: nIn, properties: props))
            inputs += nIn
        }
        for _ in 0..<(n - 1) {
            let i = try count(&c, limit: inputs - 1), o = try count(&c, limit: n - 1)
            guard f.binds.updateValue(o, forKey: i) == nil else { throw corrupted("7Z 编码器") }
        }
        let bound = Set(f.binds.values)
        guard bound.count == n - 1, let main = (0..<n).first(where: { !bound.contains($0) }) else { throw corrupted("7Z 编码器") }
        f.main = main
        let packs = inputs - (n - 1)
        guard packs > 0 else { throw corrupted("7Z 编码器") }
        if packs == 1 {
            f.packed = (0..<inputs).filter { f.binds[$0] == nil }
        } else {
            for _ in 0..<packs { f.packed.append(try count(&c, limit: inputs - 1)) }
        }
        guard Set(f.packed).union(f.binds.keys).count == inputs else { throw corrupted("7Z 编码器") }
        return f
    }

    private static func readHeader(
        _ c: inout ByteCursor, _ s: inout Streams, _ entries: inout [ArchiveEntry],
        _ contents: inout [[(id: Int, size: UInt64, crc: UInt32?)]]
    ) throws {
        var id = try c.u8()
        if id == 0x02 {
            while try c.u8() != 0 { try c.skip(try count(&c)) }
            id = try c.u8()
        }
        if id == 0x03 { _ = try readStreams(&c); id = try c.u8() }
        if id == 0x04 { s = try readStreams(&c); id = try c.u8() }
        contents = [[(id: Int, size: UInt64, crc: UInt32?)]](repeating: [], count: s.folders.count)
        if id == 0 { return }
        guard id == 0x05 else { throw corrupted("7Z 目录") }
        let n = try count(&c)
        // 每个条目至少需要两个字节的文件名结束符。
        guard n * 2 <= c.remaining || n == 0 else { throw corrupted("7Z 目录数量") }
        var names = [String](repeating: "", count: n)
        var empty = [Bool](repeating: false, count: n), emptyFile: [Bool] = [], anti: [Bool] = []
        var times = [UInt64?](repeating: nil, count: n), attributes = [UInt32?](repeating: nil, count: n)
        while true {
            let type = try c.u8()
            if type == 0 { break }
            let size = try count(&c, limit: c.remaining)
            var p = ByteCursor(c.data, at: c.pos, count: size)
            try c.skip(size)
            let empties = empty.lazy.filter { $0 }.count
            switch type {
            case 0x0E: empty = try bitVector(&p, n)
            case 0x0F: emptyFile = try bitVector(&p, empties)
            case 0x10: anti = try bitVector(&p, empties)
            case 0x11:
                guard try p.u8() == 0 else { throw ArchiveKitError.unsupported("7Z 外部目录") }
                for i in 0..<n {
                    var units: [UInt16] = []
                    while true {
                        let u = UInt16(try p.u16())
                        if u == 0 { break }
                        units.append(u)
                    }
                    names[i] = String(decoding: units, as: UTF16.self)
                }
            case 0x14, 0x15:
                let defined = try optionalBitVector(&p, n)
                guard try p.u8() == 0 else { throw ArchiveKitError.unsupported("7Z 外部目录") }
                for i in 0..<n where defined[i] {
                    if type == 0x14 { times[i] = try p.u64() } else { attributes[i] = try p.u32() }
                }
            default: break
            }
        }

        let slots = s.substreams.enumerated().flatMap { f, list in list.map { (f, $0.0, $0.1) } }
        var slot = 0, emptyIndex = 0
        for i in 0..<n {
            let attr = attributes[i] ?? 0
            let mode = attr & 0x8000 != 0 ? Int(attr >> 16) : 0
            var e = ArchiveEntry(
                id: i, path: names[i], kind: entryKind(mode: mode) ?? .file, size: 0,
                modificationDate: times[i].map(Date.init(fileTime:)),
                permissions: mode != 0 ? UInt16(mode & 0xFFF) : nil
            )
            if attr & 0x400 != 0, mode == 0 { e.kind = .symbolicLink }
            if empty[i] {
                let isFile = emptyIndex < emptyFile.count && emptyFile[emptyIndex]
                if emptyIndex < anti.count, anti[emptyIndex] { e.kind = .other } else if !isFile { e.kind = .directory }
                emptyIndex += 1
            } else {
                guard slot < slots.count else { throw corrupted("7Z 目录") }
                let (f, size, crc) = slots[slot]
                slot += 1
                contents[f].append((i, size, crc))
                e.size = size
                e.isEncrypted = s.folders[f].isEncrypted
                e.method = methodName(s.folders[f])
                if attr & 0x10 != 0, mode == 0, size == 0 { e.kind = .directory }
                if contents[f].count == 1, s.substreams[f].count == 1 {
                    let first = s.folders[f].firstPack
                    e.compressedSize = s.packSizes[first..<(first + s.folders[f].packed.count)].reduce(0, &+)
                }
            }
            entries.append(e)
        }
    }

    private static func methodName(_ f: Folder) -> String {
        for c in f.coders {
            switch c.id {
            case 0x21: return "LZMA2"
            case 0x03_0101: return "LZMA"
            case 0x03_0401: return "PPMd"
            case 0x04_0108: return "Deflate"
            case 0x04_0109: return "Deflate64"
            case 0x04_0202: return "BZip2"
            case 0x04F7_1101: return "Zstandard"
            case 0x04F7_1104: return "LZ4"
            default: continue
            }
        }
        return "Store"
    }

    // MARK: 解码链

    private static func open(
        _ f: Folder, _ access: any RandomAccess, _ offsets: [UInt64], _ sizes: [UInt64],
        _ password: String?, _ keys: KeyCache<[UInt8]>
    ) throws -> any ByteSource {
        var inputStart: [Int] = [], total = 0
        for c in f.coders { inputStart.append(total); total += c.inputs }

        func input(_ i: Int, _ depth: Int) throws -> any ByteSource {
            if let o = f.binds[i] { return try output(o, depth + 1) }
            guard let k = f.packed.firstIndex(of: i) else { throw corrupted("7Z 编码器") }
            let p = f.firstPack + k
            return try SliceSource(access, offset: offsets[p], length: sizes[p])
        }

        func output(_ i: Int, _ depth: Int) throws -> any ByteSource {
            guard depth <= f.coders.count else { throw corrupted("7Z 编码器") }
            let c = f.coders[i], size = f.sizes[i], p = c.properties
            guard c.inputs == (c.id == 0x0303_011B ? 4 : 1) else { throw corrupted("7Z 编码器") }
            func one() throws -> any ByteSource { try input(inputStart[i], depth) }
            let s: any ByteSource
            switch c.id {
            case 0: s = try one()
            case 0x21:
                guard p.count == 1 else { throw corrupted("7Z LZMA2 参数") }
                s = try LZMA2Source(InputBuffer(one()), dictionaryCode: p[0], outputSize: size)
            case 0x03_0101:
                guard p.count == 5 else { throw corrupted("7Z LZMA 参数") }
                var q = ByteCursor(p, at: 1)
                s = try LZMASource(InputBuffer(one()), properties: p[0], dictionary: UInt64(q.u32()), outputSize: size)
            case 0x03_0401:
                guard p.count == 5 else { throw corrupted("7Z PPMd 参数") }
                var q = ByteCursor(p, at: 1)
                s = try PPMd7Source(one(), order: Int(p[0]), memory: Int(q.u32()), outputSize: size)
            case 0x04_0108: s = try InflateSource(one())
            case 0x04_0109: s = try Deflate64Source(one(), outputSize: size)
            case 0x04_0202: s = BZip2Source(try one())
            case 0x04F7_1101: s = ZstandardSource(try one())
            case 0x04F7_1104: s = try LZ4Source(one())
            case 0x03:
                guard p.count == 1 else { throw corrupted("7Z Delta 参数") }
                s = try BranchFilterSource(one(), .delta(Int(p[0]) + 1))
            case 0x04...0x0B:
                var start: UInt32 = 0
                if p.count == 4 { var q = ByteCursor(p); start = try q.u32() }
                s = try BranchFilterSource(one(), BranchFilter(shortID: c.id)!, start: start)
            case 0x0303_0103: s = try BranchFilterSource(one(), .x86)
            case 0x0303_0205: s = try BranchFilterSource(one(), .powerPC)
            case 0x0303_0401: s = try BranchFilterSource(one(), .ia64)
            case 0x0303_0501: s = try BranchFilterSource(one(), .arm)
            case 0x0303_0701: s = try BranchFilterSource(one(), .armThumb)
            case 0x0303_0805: s = try BranchFilterSource(one(), .sparc)
            case 0x0303_011B:
                let b = inputStart[i]
                s = try BCJ2Source(
                    main: input(b, depth), call: input(b + 1, depth), jump: input(b + 2, depth), rc: input(b + 3, depth),
                    outputSize: size
                )
            case 0x06F1_0701:
                guard let password else { throw ArchiveKitError.passwordRequired }
                guard p.count >= 1 else { throw corrupted("7Z 加密参数") }
                let power = Int(p[0] & 0x3F)
                var salt: [UInt8] = [], iv = [UInt8](repeating: 0, count: 16)
                if p[0] & 0xC0 != 0 {
                    guard p.count >= 2 else { throw corrupted("7Z 加密参数") }
                    let saltLen = Int(p[0] >> 7) + Int(p[1] >> 4), ivLen = Int(p[0] >> 6 & 1) + Int(p[1] & 15)
                    guard p.count >= 2 + saltLen + ivLen else { throw corrupted("7Z 加密参数") }
                    salt = Array(p[2..<(2 + saltLen)])
                    for k in 0..<ivLen { iv[k] = p[2 + saltLen + k] }
                }
                let key = try keys.value(password: password, salt: salt, power: power) {
                    try KeyDerivation.sevenZip(password: password, salt: salt, power: power)
                }
                s = try AESCBCSource(one(), key: key, iv: iv)
            default:
                throw ArchiveKitError.unsupported("7Z 编码器 \(String(c.id, radix: 16))")
            }
            return LimitedSource(s, size)
        }
        return try output(f.main, 0)
    }

    package func forEach(
        _ wanted: Set<Int>, password: String?, _ body: (ArchiveEntry, any ByteSource) throws -> Void
    ) throws {
        let inFolders = Set(contents.joined().map(\.id))
        for e in entries where wanted.contains(e.id) && !inFolders.contains(e.id) { try body(e, EmptySource()) }
        for (i, f) in folders.enumerated() {
            guard let last = contents[i].lastIndex(where: { wanted.contains($0.id) }) else { continue }
            func guarded<T>(_ work: () throws -> T) throws -> T {
                do { return try work() } catch { throw f.isEncrypted ? PasswordErrorSource.map(error) : error }
            }
            let stream = try guarded { try Self.open(f, access, packOffsets, packSizes, password, keys) }
            for item in contents[i][...last] {
                try Task.checkCancellation()
                let part = LimitedSource(stream, item.size)
                if wanted.contains(item.id) {
                    let e = entries[item.id]
                    var s: any ByteSource = VerifyingSource(part, name: e.path, size: item.size, crc32: item.crc)
                    if f.isEncrypted { s = PasswordErrorSource(s) }
                    try body(e, s)
                }
                if part.left > 0 { try guarded { try part.skip(part.left) } }
            }
        }
    }
}
