import EAKCodecs
import EAKCore
import EAKCrypto
import CommonCrypto
import Foundation

/// RAR 2.9–4.x、RAR5 与 RAR7，支持固实、分卷、内容加密与文件名加密。
package final class RARReader: ArchiveReader {
    fileprivate enum Cipher: Sendable, Equatable {
        case rar3(salt: [UInt8])
        case rar5(power: Int, salt: [UInt8], iv: [UInt8], check: [UInt8]?)
    }

    fileprivate struct Part: Sendable {
        var volume: Int
        var offset: UInt64
        var size: UInt64
    }

    fileprivate struct Item: Sendable {
        var parts: [Part] = []
        var size: UInt64 = 0
        var sizeUnknown = false
        var stored = false
        var solid = false
        var crc: UInt32?
        var blake: [UInt8]?
        var hashIsMAC = false
        var cipher: Cipher?
        /// RAR3 为 29；RAR5 为 50 或 70。
        var version = 0
        var dictionary: UInt64 = 0
        var continues = false
    }

    package let format = ArchiveFormat.rar
    package let entries: [ArchiveEntry]
    package let isSolid: Bool
    private let volumes: [any RandomAccess]
    private let items: [Item]
    private let rar5Keys: KeyCache<KeyDerivation.RAR5Keys>
    private let rar3Keys: KeyCache<[[UInt8]]>

    package static let signature4: [UInt8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00]
    package static let signature5: [UInt8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00]

    package init(_ volumes: [any RandomAccess], password: String?, nameEncoding: String.Encoding?) throws {
        self.volumes = volumes
        var p = Parser(password: password)
        for (i, v) in volumes.enumerated() { try p.parse(v, index: i) }
        if p.items.last?.continues == true || p.moreVolumes { throw ArchiveKitError.missingVolume("第 \(volumes.count + 1) 卷") }
        if p.firstVolume > 0 { throw ArchiveKitError.missingVolume("第 1 卷") }
        let decoder = TextDecoder(detecting: p.rawNames.map(\.1), preferred: nameEncoding)
        for (i, raw) in p.rawNames { p.entries[i].path = decoder.decode(raw).replacingOccurrences(of: "\\", with: "/") }
        entries = p.entries
        items = p.items
        isSolid = p.solid
        rar3Keys = p.rar3Keys
        rar5Keys = p.rar5Keys
    }

    // MARK: 读取

    package func forEach(
        _ wanted: Set<Int>, password: String?, _ body: (ArchiveEntry, any ByteSource) throws -> Void
    ) throws {
        // 固实链从最近的非固实条目开始，之前的内容不需要解码。
        var needed = Set<Int>()
        for id in wanted where items.indices.contains(id) && !items[id].stored {
            var i = id
            while i >= 0 {
                if !items[i].parts.isEmpty, !items[i].stored {
                    if !needed.insert(i).inserted { break }
                    if !items[i].solid { break }
                }
                i -= 1
            }
        }
        var decoder: RARDecoder?, configuration = (0, UInt64(0))
        for (e, it) in zip(entries, items) {
            let want = wanted.contains(e.id)
            guard want || needed.contains(e.id) else { continue }
            try Task.checkCancellation()
            if it.parts.isEmpty || (e.kind != .file && it.size == 0) {
                if want { try body(e, EmptySource()) }
                continue
            }
            let (src, macKey) = try decrypt(it, password, name: e.path)
            var out: any ByteSource
            if it.stored {
                out = it.sizeUnknown ? src : LimitedSource(src, it.size)
            } else {
                if !it.solid || decoder == nil || configuration.0 != it.version || configuration.1 < it.dictionary {
                    guard !it.solid || decoder == nil else { throw corrupted("RAR 固实数据") }
                    decoder = nil
                    switch it.version {
                    case 29: decoder = try RAR3Decoder()
                    case 50, 70:
                        // 非固实文件的字典不必超过文件本身。
                        let dict = isSolid || it.sizeUnknown ? it.dictionary : min(it.dictionary, max(it.size, 1 << 18))
                        decoder = try RAR5Decoder(dictionary: dict, wideDistances: it.version == 70)
                    default: throw ArchiveKitError.unsupported("RAR \(Double(it.version) / 10) 压缩算法")
                    }
                    configuration = (it.version, it.dictionary)
                }
                let d = decoder!
                do {
                    try d.begin(src, size: it.sizeUnknown ? .max : it.size, solid: it.solid)
                } catch {
                    throw isUnverified(it) ? PasswordErrorSource.map(error) : error
                }
                out = d
            }
            let v = VerifyingSource(out, name: e.path, size: it.sizeUnknown ? nil : it.size)
            if let crc = it.crc {
                v.add(CRC32()) { Self.crc(($0 as! CRC32).value, macKey) == crc }
            }
            if let blake = it.blake {
                v.add(BLAKE2sp()) {
                    let h = ($0 as! BLAKE2sp).value
                    return (macKey.map { hmacSHA256(key: $0, h) } ?? h) == blake
                }
            }
            let s: any ByteSource = isUnverified(it) ? PasswordErrorSource(v) : v
            if want { try body(e, s) }
            // 固实链中的后续文件依赖完整的窗口内容。
            if !it.stored { try s.drain() }
        }
    }

    /// 加密且没有密码校验值，只能靠解码结果判断密码是否正确。
    private func isUnverified(_ it: Item) -> Bool {
        switch it.cipher {
        case nil: return false
        case .rar3: return true
        case .rar5(_, _, _, let check): return check == nil
        }
    }

    /// 启用 MAC 时，CRC 先用密钥变换，避免泄露明文校验值。
    private static func crc(_ v: UInt32, _ macKey: [UInt8]?) -> UInt32 {
        guard let macKey else { return v }
        let h = hmacSHA256(key: macKey, (0..<4).map { UInt8(truncatingIfNeeded: v >> UInt32($0 * 8)) })
        return (0..<8).reduce(0) { r, i in
            r ^ (0..<4).reduce(UInt32(0)) { $0 | UInt32(h[i * 4 + $1]) << UInt32($1 * 8) }
        }
    }

    private func decrypt(_ it: Item, _ password: String?, name: String) throws -> (any ByteSource, [UInt8]?) {
        let chain = ChainSource(try it.parts.map { try SliceSource(volumes[$0.volume], offset: $0.offset, length: $0.size) })
        guard let cipher = it.cipher else { return (chain, nil) }
        guard let password else { throw ArchiveKitError.passwordRequired }
        switch cipher {
        case .rar3(let salt):
            let k = try Self.rar3Key(password, salt, rar3Keys)
            return (try AESCBCSource(chain, key: k[0], iv: k[1]), nil)
        case .rar5(let power, let salt, let iv, let check):
            let k = try Self.rar5Key(password, salt, power, rar5Keys)
            if let check, check != k.check { throw ArchiveKitError.wrongPassword }
            return (try AESCBCSource(chain, key: k.key, iv: iv), it.hashIsMAC ? k.hashKey : nil)
        }
    }

    fileprivate static func rar3Key(_ p: String, _ salt: [UInt8], _ c: KeyCache<[[UInt8]]>) throws -> [[UInt8]] {
        try c.value(password: p, salt: salt, power: 0) {
            let k = try KeyDerivation.rar3(password: p, salt: salt)
            return [k.key, k.iv]
        }
    }

    fileprivate static func rar5Key(
        _ p: String, _ salt: [UInt8], _ power: Int, _ c: KeyCache<KeyDerivation.RAR5Keys>
    ) throws -> KeyDerivation.RAR5Keys {
        try c.value(password: p, salt: salt, power: power) { try KeyDerivation.rar5(password: p, salt: salt, power: power) }
    }
}

// MARK: - 头部解析

private struct Parser {
    let password: String?
    var entries: [ArchiveEntry] = []
    var items: [RARReader.Item] = []
    /// 需要猜测编码的 RAR4 文件名。
    var rawNames: [(Int, [UInt8])] = []
    var solid = false
    var moreVolumes = false
    /// 第一个分卷的编号，正常应为 0。
    var firstVolume = 0
    let rar3Keys = KeyCache<[[UInt8]]>()
    let rar5Keys = KeyCache<KeyDerivation.RAR5Keys>()

    init(password: String?) { self.password = password }

    mutating func parse(_ v: any RandomAccess, index: Int) throws {
        moreVolumes = false
        let head = try v.prefix(at: 0, count: 8)
        if head.starts(with: RARReader.signature5) {
            try parse5(v, index)
        } else if head.starts(with: RARReader.signature4) {
            try parse4(v, index)
        } else {
            throw corrupted("RAR 文件头")
        }
    }

    /// 把跨卷条目的后续部分并入前一个条目；返回是否已合并。
    private mutating func merge(_ it: RARReader.Item, splitBefore: Bool, _ volume: Int) throws -> Bool {
        guard splitBefore else {
            if items.last?.continues == true { throw ArchiveKitError.missingVolume("第 \(volume + 1) 卷不连续") }
            return false
        }
        guard let last = items.indices.last, items[last].continues else {
            throw ArchiveKitError.missingVolume("第 \(volume) 卷")
        }
        items[last].parts += it.parts
        items[last].continues = it.continues
        // 完整文件的校验值与长度记录在最后一部分。
        items[last].crc = it.crc
        items[last].blake = it.blake
        items[last].hashIsMAC = it.hashIsMAC
        if !it.sizeUnknown {
            items[last].size = it.size
            items[last].sizeUnknown = false
            entries[last].size = it.size
        }
        entries[last].compressedSize = items[last].parts.reduce(0) { $0 + $1.size }
        return true
    }

    // MARK: RAR 2.9–4.x

    private mutating func parse4(_ v: any RandomAccess, _ index: Int) throws {
        var pos: UInt64 = 7
        var encrypted = false
        while pos < v.size {
            var h: [UInt8]
            var next: UInt64
            if encrypted {
                guard v.size - pos >= 24 else { break }
                guard let password else { throw ArchiveKitError.passwordRequired }
                let salt = try v.bytes(at: pos, count: 8)
                let k = try RARReader.rar3Key(password, salt, rar3Keys)
                let probe = try aesCBCDecrypt(try v.bytes(at: pos + 8, count: 16), key: k[0], iv: k[1])
                let size = Int(probe[5]) | Int(probe[6]) << 8
                let padded = (size + 15) & ~15
                guard size >= 7, UInt64(padded) <= v.size - pos - 8 else { throw ArchiveKitError.wrongPassword }
                h = Array(try aesCBCDecrypt(try v.bytes(at: pos + 8, count: padded), key: k[0], iv: k[1])[..<size])
                next = pos + 8 + UInt64(padded)
                guard CRC32.of(h[2...]) & 0xFFFF == UInt32(h[0]) | UInt32(h[1]) << 8 else { throw ArchiveKitError.wrongPassword }
            } else {
                guard v.size - pos >= 7 else { break }
                let base = try v.bytes(at: pos, count: 7)
                let size = Int(base[5]) | Int(base[6]) << 8
                guard size >= 7 else { throw corrupted("RAR 块头") }
                h = try v.bytes(at: pos, count: size)
                next = pos + UInt64(size)
            }
            var c = ByteCursor(h)
            let crc = try c.u16(), type = try c.u8(), flags = try c.u16()
            _ = try c.u16()
            var added: UInt64 = 0
            if flags & 0x8000 != 0 || type == 0x74 { added = UInt64(try c.u32()) }

            switch type {
            case 0x73:
                guard Int(CRC32.of(h[2..<min(13, h.count)]) & 0xFFFF) == crc else { throw corrupted("RAR 主头") }
                if flags & 8 != 0 { solid = true }
                encrypted = flags & 0x80 != 0
                if index == 0, flags & 1 != 0, flags & 0x110 == 0x10 { firstVolume = 1 }
            case 0x74:
                let unpLow = UInt64(try c.u32()), host = try c.u8(), fileCRC = try c.u32()
                let time = try c.u32(), version = Int(try c.u8()), method = try c.u8()
                let nameSize = try c.u16(), attr = try c.u32()
                var unp = unpLow
                if flags & 0x100 != 0 {
                    added |= UInt64(try c.u32()) << 32
                    unp |= UInt64(try c.u32()) << 32
                }
                let raw = try c.bytes(nameSize)
                var it = RARReader.Item()
                if flags & 0x400 != 0 { it.cipher = .rar3(salt: try c.bytes(8)) } else if flags & 4 != 0 {
                    it.cipher = .rar3(salt: [])
                }
                // 带注释或扩展时间时，CRC 覆盖范围相同，都是整个块头。
                guard Int(CRC32.of(h[2...]) & 0xFFFF) == crc else { throw corrupted("RAR 文件头") }
                it.parts = [.init(volume: index, offset: next, size: added)]
                it.size = unp
                it.stored = method == 0x30
                it.solid = flags & 0x10 != 0
                it.crc = fileCRC
                it.version = version == 36 ? 29 : version
                it.dictionary = 4 << 20
                it.continues = flags & 2 != 0
                if flags & 4 != 0, version < 29 { throw ArchiveKitError.unsupported("RAR 2.x 加密") }
                if try !merge(it, splitBefore: flags & 1 != 0, index) {
                    let mode = host == 3 ? Int(attr) : 0
                    var kind = entryKind(mode: mode) ?? .file
                    if flags & 0xE0 == 0xE0 { kind = .directory }
                    if kind == .directory { it.parts = [] }
                    var name = ""
                    if flags & 0x200 != 0, let zero = raw.firstIndex(of: 0) {
                        name = Self.unicodeName(Array(raw[..<zero]), Array(raw[(zero + 1)...]))
                    } else if flags & 0x200 != 0, let s = String(bytes: raw, encoding: .utf8) {
                        name = s
                    } else {
                        rawNames.append((entries.count, raw))
                    }
                    entries.append(ArchiveEntry(
                        id: entries.count, path: name.replacingOccurrences(of: "\\", with: "/"), kind: kind, size: unp,
                        compressedSize: added, modificationDate: Date(dosTime: time),
                        permissions: mode != 0 ? UInt16(mode & 0xFFF) : nil, isEncrypted: flags & 4 != 0,
                        method: it.stored ? "Store" : "RAR3"
                    ))
                    items.append(it)
                }
            case 0x7B:
                moreVolumes = flags & 1 != 0
                return
            default: break
            }
            guard added <= v.size, next <= v.size - added else { throw ArchiveKitError.truncated }
            pos = next + added
        }
    }

    /// RAR4 的 Unicode 文件名以本地编码名称为基础做差分。
    private static func unicodeName(_ ascii: [UInt8], _ enc: [UInt8]) -> String {
        guard let high = enc.first else { return String(decoding: ascii, as: UTF8.self) }
        var out: [UInt16] = [], i = 1, flags: UInt8 = 0, bits = 0
        while i < enc.count {
            if bits == 0 {
                flags = enc[i]
                i += 1
                bits = 8
                if i >= enc.count { break }
            }
            let op = flags >> 6
            flags <<= 2
            bits -= 2
            switch op {
            case 0: out.append(UInt16(enc[i])); i += 1
            case 1: out.append(UInt16(enc[i]) | UInt16(high) << 8); i += 1
            case 2:
                guard i + 1 < enc.count else { i = enc.count; break }
                out.append(UInt16(enc[i]) | UInt16(enc[i + 1]) << 8)
                i += 2
            default:
                let n = Int(enc[i])
                i += 1
                if n & 0x80 != 0 {
                    guard i < enc.count else { break }
                    let add = enc[i]
                    i += 1
                    for _ in 0..<((n & 0x7F) + 2) where out.count < ascii.count {
                        out.append(UInt16(ascii[out.count] &+ add) | UInt16(high) << 8)
                    }
                } else {
                    for _ in 0..<(n + 2) where out.count < ascii.count { out.append(UInt16(ascii[out.count])) }
                }
            }
        }
        return String(decoding: out, as: UTF16.self)
    }

    // MARK: RAR5

    private mutating func parse5(_ v: any RandomAccess, _ index: Int) throws {
        var pos: UInt64 = 8
        var key: [UInt8]?
        while pos < v.size {
            var iv: [UInt8] = []
            var start = pos
            if key != nil {
                iv = try v.bytes(at: pos, count: 16)
                start += 16
            }
            // 先读出块头长度：4 字节 CRC 加最多 3 字节的变长整数。
            var probe = try v.prefix(at: start, count: 16)
            guard probe.count >= 7 else { break }
            if let key {
                guard probe.count == 16 else { throw ArchiveKitError.truncated }
                probe = try aesCBCDecrypt(probe, key: key, iv: iv)
            }
            var c = ByteCursor(probe, at: 4)
            let size = try c.vintInt()
            let total = c.pos + size
            guard size > 0, size <= 2 << 20 else { throw key != nil ? ArchiveKitError.wrongPassword : corrupted("RAR5 块头") }
            let stored = key != nil ? (total + 15) & ~15 : total
            var h = try v.bytes(at: start, count: stored)
            if let key { h = Array(try aesCBCDecrypt(h, key: key, iv: iv)[..<total]) }
            var crc = ByteCursor(h)
            guard try crc.u32() == CRC32.of(h[4...]) else { throw key != nil ? ArchiveKitError.wrongPassword : corrupted("RAR5 块头") }

            c = ByteCursor(h, at: c.pos)
            let type = try c.vintInt(), flags = try c.vintInt()
            let extraSize = flags & 1 != 0 ? try c.vintInt() : 0
            let dataSize = flags & 2 != 0 ? try c.vint() : 0
            let next = start + UInt64(stored)
            guard extraSize <= c.remaining else { throw corrupted("RAR5 块头") }
            guard dataSize <= v.size, next <= v.size - dataSize else { throw ArchiveKitError.truncated }

            switch type {
            case 1:
                let f = try c.vintInt()
                if f & 4 != 0 { solid = true }
                if index == 0, f & 2 != 0 { firstVolume = try c.vintInt() }
            case 2:
                let extra = ByteCursor(h, at: total - extraSize)
                try file5(&c, extra, flags, .init(volume: index, offset: next, size: dataSize), index)
            case 4:
                guard try c.vint() == 0 else { throw ArchiveKitError.unsupported("RAR5 加密版本") }
                let f = try c.vintInt(), power = Int(try c.u8()), salt = try c.bytes(16)
                guard let password else { throw ArchiveKitError.passwordRequired }
                let k = try RARReader.rar5Key(password, salt, power, rar5Keys)
                if f & 1 != 0, try c.bytes(8) != k.check { throw ArchiveKitError.wrongPassword }
                key = k.key
            case 5:
                moreVolumes = try c.vintInt() & 1 != 0
                return
            default: break
            }
            pos = next + dataSize
        }
    }

    private mutating func file5(
        _ c: inout ByteCursor, _ extraCursor: ByteCursor, _ flags: Int, _ part: RARReader.Part, _ index: Int
    ) throws {
        var it = RARReader.Item()
        let ff = try c.vintInt()
        it.size = try c.vint()
        it.sizeUnknown = ff & 8 != 0
        let attr = try c.vint()
        var date: Date?
        if ff & 2 != 0 { date = Date(timeIntervalSince1970: Double(try c.u32())) }
        if ff & 4 != 0 { it.crc = try c.u32() }
        let info = try c.vintInt(), host = try c.vint()
        let name = String(decoding: try c.bytes(try c.vintInt()), as: UTF8.self)
        let version = info & 0x3F, method = info >> 7 & 7
        it.stored = method == 0
        it.solid = info & 0x40 != 0
        switch version {
        case 0:
            it.version = 50
            it.dictionary = 0x20000 << UInt64(info >> 10 & 15)
        case 1:
            it.version = info & 0x10_0000 != 0 ? 50 : 70
            let base: UInt64 = 0x20000 << UInt64(info >> 10 & 31)
            it.dictionary = base + base / 32 * UInt64(info >> 15 & 31)
        default:
            if !it.stored { throw ArchiveKitError.unsupported("RAR 压缩算法版本 \(version)") }
        }
        it.parts = [part]
        it.continues = flags & 0x10 != 0

        var kind = host == 1 ? entryKind(mode: Int(attr & 0xFFFF)) ?? .file : .file
        if ff & 1 != 0 { kind = .directory }
        var link: String?
        var x = extraCursor
        while x.remaining > 1 {
            let n = try x.vintInt()
            guard n <= x.remaining else { throw corrupted("RAR5 附加数据") }
            var r = ByteCursor(x.data, at: x.pos, count: n)
            try x.skip(n)
            switch try r.vint() {
            case 1:
                guard try r.vint() == 0 else { throw ArchiveKitError.unsupported("RAR5 加密版本") }
                let f = try r.vintInt(), power = Int(try r.u8())
                let salt = try r.bytes(16), iv = try r.bytes(16)
                it.cipher = .rar5(power: power, salt: salt, iv: iv, check: f & 1 != 0 ? try r.bytes(8) : nil)
                it.hashIsMAC = f & 2 != 0
            case 2:
                if try r.vint() == 0 { it.blake = try r.bytes(32) }
            case 3:
                let f = try r.vintInt()
                if f & 2 != 0 {
                    date = f & 1 != 0 ? Date(timeIntervalSince1970: Double(try r.u32())) : Date(fileTime: try r.u64())
                }
            case 5:
                let t = try r.vintInt()
                _ = try r.vint()
                link = String(decoding: try r.bytes(try r.vintInt()), as: UTF8.self)
                switch t {
                case 1, 2, 3: kind = .symbolicLink
                case 4, 5: kind = .hardLink
                default: kind = .other
                }
            default: break
            }
        }
        if try merge(it, splitBefore: flags & 8 != 0, index) { return }
        if kind == .directory || link != nil { it.parts = [] }
        entries.append(ArchiveEntry(
            id: entries.count, path: name, kind: kind, size: it.sizeUnknown ? nil : it.size, compressedSize: part.size,
            modificationDate: date, permissions: host == 1 ? UInt16(attr & 0xFFF) : nil, isEncrypted: it.cipher != nil,
            method: it.stored ? "Store" : it.version == 70 ? "RAR7" : "RAR5", linkTarget: link
        ))
        items.append(it)
    }
}
