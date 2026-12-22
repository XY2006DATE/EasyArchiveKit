import EAKCodecs
import EAKCore
import EAKCrypto
import Foundation

/// 只能顺序解析的格式（TAR、CPIO、AR、LZH）的公共读取器。
/// 打开时遍历一次得到目录，解压时重新打开数据流再遍历一次。
package final class SequentialReader: ArchiveReader {
    /// 对每个条目调用一次访问者；返回 false 时停止。访问者返回后由解析器跳过剩余数据。
    typealias Visitor = (ArchiveEntry, any ByteSource) throws -> Bool
    typealias Walk = @Sendable (any ByteSource, String.Encoding?, Visitor) throws -> Void

    package let format: ArchiveFormat
    package let entries: [ArchiveEntry]
    package let isSolid: Bool
    private let open: @Sendable () throws -> any ByteSource
    private let walk: Walk
    private let encoding: String.Encoding

    init(
        _ format: ArchiveFormat, isSolid: Bool, nameEncoding: String.Encoding?,
        open: @escaping @Sendable () throws -> any ByteSource, walk: @escaping Walk,
        resolve: (inout [ArchiveEntry]) -> Void = { _ in }
    ) throws {
        self.format = format
        self.isSolid = isSolid
        self.open = open
        self.walk = walk
        // 第一遍以 Latin-1 保留原始字节，收集完所有名称后统一判断编码。
        var list: [ArchiveEntry] = []
        try walk(open(), nil) { e, _ in list.append(e); return true }
        resolve(&list)
        let raw = list.compactMap { $0.path.data(using: .isoLatin1).map(Array.init) }
        let d = TextDecoder(detecting: raw, preferred: nameEncoding)
        encoding = d.encoding
        entries = list.map { e in
            var e = e
            e.path = Self.redecode(e.path, d)
            e.linkTarget = e.linkTarget.map { Self.redecode($0, d) }
            return e
        }
    }

    /// 无法用 Latin-1 表示的名称已经是解码后的 Unicode（PAX 记录）。
    private static func redecode(_ s: String, _ d: TextDecoder) -> String {
        s.data(using: .isoLatin1).map { d.decode(Array($0)) } ?? s
    }

    package func forEach(
        _ wanted: Set<Int>, password: String?, _ body: (ArchiveEntry, any ByteSource) throws -> Void
    ) throws {
        guard let last = wanted.max() else { return }
        try walk(open(), encoding) { e, s in
            guard e.id < entries.count else { return false }
            if wanted.contains(e.id) { try body(entries[e.id], s) }
            return e.id < last
        }
    }
}

func latin1(_ b: some Sequence<UInt8>) -> String { String(String.UnicodeScalarView(b.map { Unicode.Scalar($0) })) }

// MARK: - TAR

enum TARFormat {
    static let block = 512

    /// 头部校验和是否正确。
    static func isHeader(_ h: [UInt8]) -> Bool {
        guard h.count >= block, h[0] != 0 else { return false }
        guard let sum = octal(h[148..<156]) else { return false }
        var u = 0, s = 0
        for i in 0..<block {
            let b = (148..<156).contains(i) ? 32 : h[i]
            u += Int(b)
            s += Int(Int8(bitPattern: b))
        }
        return sum == u || sum == s
    }

    static func octal(_ f: ArraySlice<UInt8>) -> Int? {
        guard let first = f.first else { return nil }
        if first & 0x80 != 0 {
            // GNU 的大数扩展：大端二进制。
            var v = first == 0xFF ? -1 : Int(first & 0x7F)
            for b in f.dropFirst() {
                guard v < 1 << 54, v > -(1 << 54) else { return nil }
                v = v << 8 | Int(b)
            }
            return v
        }
        var v = 0, any = false
        for b in f {
            if b == 0x20 || b == 0 { if any { break } else { continue } }
            guard (0x30...0x37).contains(b), v < 1 << 58 else { return nil }
            v = v << 3 | Int(b - 0x30)
            any = true
        }
        return v
    }

    private static func string(_ f: ArraySlice<UInt8>) -> String { latin1(f.prefix { $0 != 0 }) }

    /// PAX 记录统一是 UTF-8；转回 Latin-1 形式以便与普通名称走同一条解码路径。
    private static func pax(_ d: [UInt8]) throws -> [String: String] {
        var out: [String: String] = [:], i = 0
        while i < d.count {
            guard let sp = d[i...].firstIndex(of: 0x20), let n = Int(String(decoding: d[i..<sp], as: UTF8.self)),
                  n > sp - i + 1, i + n <= d.count else { break }
            let rec = d[(sp + 1)..<(i + n - 1)]
            if let eq = rec.firstIndex(of: 0x3D) {
                out[String(decoding: rec[..<eq], as: UTF8.self)] = latin1(rec[(eq + 1)...])
            }
            i += n
        }
        return out
    }

    static func walk(_ src: any ByteSource, _ encoding: String.Encoding?, _ visit: SequentialReader.Visitor) throws {
        var id = 0
        var longName: String?, longLink: String?
        var local: [String: String] = [:], global: [String: String] = [:]
        var h = [UInt8](repeating: 0, count: block)
        while true {
            try Task.checkCancellation()
            let n = try h.withUnsafeMutableBufferPointer { try src.fill($0.baseAddress!, block) }
            // 有些工具不写结尾的全零块。
            if n == 0 || (n == block && h.allSatisfy { $0 == 0 }) { return }
            guard n == block else { throw ArchiveKitError.truncated }
            guard isHeader(h) else { throw corrupted("TAR 头部校验和") }
            let attrs = global.merging(local) { $1 }
            let type = h[156]
            let isMeta = [0x78, 0x67, 0x4C, 0x4B].contains(type)
            var size = octal(h[124..<136]) ?? -1
            if !isMeta, let s = attrs["size"] { size = Int(s) ?? -1 }
            guard size >= 0 else { throw corrupted("TAR 条目长度") }
            let padding = UInt64((block - size % block) % block)

            if isMeta {
                guard size <= 16 << 20 else { throw ArchiveKitError.limitExceeded("TAR 扩展头") }
                let d = try src.exactly(size)
                try src.skip(padding)
                switch type {
                case 0x78: local = try pax(d)
                case 0x67: global.merge(try pax(d)) { $1 }
                case 0x4C: longName = string(d[...])
                default: longLink = string(d[...])
                }
                continue
            }

            var path = string(h[0..<100])
            let isUstar = Array(h[257..<263]) == [0x75, 0x73, 0x74, 0x61, 0x72, 0]
            if isUstar, h[345] != 0 { path = string(h[345..<500]) + "/" + path }
            path = attrs["path"] ?? longName ?? path
            let link = attrs["linkpath"] ?? longLink ?? string(h[157..<257])
            if type == 0x53 || attrs.keys.contains(where: { $0.hasPrefix("GNU.sparse") }) {
                throw ArchiveKitError.unsupported("TAR 稀疏文件：\(path)")
            }
            local = [:]
            longName = nil
            longLink = nil

            var kind: ArchiveEntry.Kind
            switch type {
            case 0x31: kind = .hardLink
            case 0x32: kind = .symbolicLink
            case 0x35: kind = .directory
            case 0x33, 0x34, 0x36: kind = .other
            default: kind = path.hasSuffix("/") ? .directory : .file
            }
            // 部分类型的长度字段没有对应数据。
            let hasData = kind == .file || (type != 0x32 && type != 0x33 && type != 0x34 && type != 0x36 && kind != .hardLink)
            let length = hasData ? UInt64(size) : 0
            if type == 0x56 { kind = .other }
            let time = attrs["mtime"].flatMap(Double.init) ?? octal(h[136..<148]).map(Double.init)
            let data = LimitedSource(src, length)
            let e = ArchiveEntry(
                id: id, path: path, kind: kind, size: length, compressedSize: nil,
                modificationDate: time.map(Date.init(timeIntervalSince1970:)),
                permissions: octal(h[100..<108]).map { UInt16($0 & 0xFFF) },
                linkTarget: kind == .hardLink || kind == .symbolicLink ? link : nil
            )
            id += 1
            guard try visit(e, data) else { return }
            try data.skip(data.left)
            if hasData {
                // 最后一个条目可能缺少补齐。
                let pad = try src.fill(&h, Int(padding))
                if pad < Int(padding) { return }
            }
        }
    }
}

// MARK: - CPIO

enum CPIOFormat {
    /// newc 格式的一组硬链接只有最后一个带数据，其余长度为 0。遍历时先以 inode 标记，
    /// 得到完整目录后再改为指向带数据的条目，否则会解压出空文件。
    static func resolveLinks(_ list: inout [ArchiveEntry]) {
        var data: [String: String] = [:]
        for e in list where e.size != 0 { if let k = e.linkTarget { data[k] = e.path } }
        for i in list.indices {
            guard let k = list[i].linkTarget else { continue }
            list[i].linkTarget = nil
            if list[i].size == 0, let target = data[k] {
                list[i].kind = .hardLink
                list[i].linkTarget = target
            }
        }
    }

    static func isHeader(_ h: [UInt8]) -> Bool {
        guard h.count >= 6 else { return false }
        let m = latin1(h[0..<6])
        return m == "070701" || m == "070702" || m == "070707" || (h[0] == 0xC7 && h[1] == 0x71)
    }

    static func walk(_ src: any ByteSource, _ encoding: String.Encoding?, _ visit: SequentialReader.Visitor) throws {
        var id = 0
        while true {
            try Task.checkCancellation()
            var mode = 0, time = 0, size = 0, nameLen = 0, align = 1, header = 0, inode: String?
            let magic = try src.exactly(2)
            if magic == [0xC7, 0x71] {
                var c = ByteCursor(try src.exactly(24))
                try c.skip(4)
                mode = try c.u16()
                try c.skip(8)
                time = try c.u16() << 16
                time |= try c.u16()
                nameLen = try c.u16()
                size = try c.u16() << 16
                size |= try c.u16()
                (align, header) = (2, 26)
            } else {
                let m = latin1(magic + (try src.exactly(4)))
                func field(_ s: ArraySlice<UInt8>, _ radix: Int) throws -> Int {
                    guard let v = Int(latin1(s), radix: radix), v >= 0 else { throw corrupted("CPIO 头部") }
                    return v
                }
                if m == "070707" {
                    let h = try src.exactly(70)
                    mode = try field(h[12..<18], 8)
                    time = try field(h[42..<53], 8)
                    nameLen = try field(h[53..<59], 8)
                    size = try field(h[59..<70], 8)
                } else if m == "070701" || m == "070702" {
                    let h = try src.exactly(104)
                    mode = try field(h[8..<16], 16)
                    time = try field(h[40..<48], 16)
                    size = try field(h[48..<56], 16)
                    nameLen = try field(h[88..<96], 16)
                    if mode & 0xF000 == 0x8000, try field(h[32..<40], 16) > 1 { inode = latin1(h[0..<8] + h[56..<72]) }
                    (align, header) = (4, 110)
                } else {
                    throw corrupted("CPIO 头部")
                }
            }
            guard (1...65536).contains(nameLen) else { throw corrupted("CPIO 名称长度") }
            let name = latin1(try src.exactly(nameLen).prefix { $0 != 0 })
            try src.skip(UInt64((align - (header + nameLen) % align) % align))
            if name == "TRAILER!!!" { return }
            let data = LimitedSource(src, UInt64(size))
            let e = ArchiveEntry(
                id: id, path: name, kind: entryKind(mode: mode) ?? .file, size: UInt64(size),
                modificationDate: Date(timeIntervalSince1970: Double(time)), permissions: UInt16(mode & 0xFFF),
                linkTarget: inode
            )
            id += 1
            guard try visit(e, data) else { return }
            try data.skip(data.left)
            try src.skip(UInt64((align - size % align) % align))
        }
    }
}

// MARK: - AR

enum ARFormat {
    static let signature = Array("!<arch>\n".utf8)

    static func walk(_ src: any ByteSource, _ encoding: String.Encoding?, _ visit: SequentialReader.Visitor) throws {
        guard try src.exactly(8) == signature else { throw corrupted("AR 文件头") }
        var id = 0, names: [UInt8] = []
        var h = [UInt8](repeating: 0, count: 60)
        while true {
            try Task.checkCancellation()
            let n = try h.withUnsafeMutableBufferPointer { try src.fill($0.baseAddress!, 60) }
            if n <= 1 { return }
            guard n == 60, h[58] == 0x60, h[59] == 0x0A else { throw corrupted("AR 头部") }
            func text(_ r: Range<Int>) -> String { latin1(h[r]).trimmingCharacters(in: .whitespaces) }
            guard var size = Int(text(48..<58)), size >= 0 else { throw corrupted("AR 头部") }
            let pad = UInt64(size & 1)
            var name = text(0..<16)
            if name == "//" {
                guard size <= 16 << 20 else { throw ArchiveKitError.limitExceeded("AR 名称表") }
                names = try src.exactly(size)
                try src.skip(pad)
                continue
            }
            if name.hasPrefix("#1/"), let k = Int(name.dropFirst(3)), k >= 0, k <= min(size, 65536) {
                name = latin1(try src.exactly(k).prefix { $0 != 0 })
                size -= k
            } else if name.hasPrefix("/"), let at = Int(name.dropFirst()), at < names.count {
                name = latin1(names[at...].prefix { $0 != 0x0A })
            }
            let isIndex = name == "/" || name == "/SYM64/" || name.hasPrefix("__.SYMDEF")
            if name.count > 1, name.hasSuffix("/") { name.removeLast() }
            let data = LimitedSource(src, UInt64(size))
            if !isIndex {
                let mode = Int(text(40..<48), radix: 8) ?? 0
                let e = ArchiveEntry(
                    id: id, path: name, kind: .file, size: UInt64(size),
                    modificationDate: Double(text(16..<28)).map(Date.init(timeIntervalSince1970:)),
                    permissions: mode != 0 ? UInt16(mode & 0xFFF) : nil
                )
                id += 1
                guard try visit(e, data) else { return }
            }
            try data.skip(data.left)
            if pad > 0 { _ = try src.fill(&h, 1) }
        }
    }
}

// MARK: - LZH

enum LZHFormat {
    static func isHeader(_ h: [UInt8]) -> Bool {
        h.count >= 21 && h[2] == 0x2D && h[3] == 0x6C && (h[4] == 0x68 || h[4] == 0x7A) && h[6] == 0x2D && h[20] <= 3
    }

    static func walk(_ src: any ByteSource, _ encoding: String.Encoding?, _ visit: SequentialReader.Visitor) throws {
        var id = 0
        while true {
            try Task.checkCancellation()
            var h = [UInt8](repeating: 0, count: 21)
            let got = try h.withUnsafeMutableBufferPointer { try src.fill($0.baseAddress!, 21) }
            if got == 0 || h[0] == 0 { return }
            guard got == 21, isHeader(h) else { throw corrupted("LZH 头部") }
            let method = latin1(h[2..<7]), level = h[20]
            var c = ByteCursor(h, at: 7)
            var packed = Int(try c.u32())
            let size = UInt64(try c.u32()), time = try c.u32()
            var name: [UInt8] = [], dir: [UInt8] = [], crc: UInt16 = 0, os: UInt8 = 0
            var date: Date? = level >= 2 ? Date(timeIntervalSince1970: Double(time)) : Date(dosTime: time)
            var mode = 0

            func extended(_ first: Int, _ sizeBytes: Int) throws -> Int {
                var next = first, total = 0
                while next != 0 {
                    guard next > sizeBytes, next < 1 << 20, total < 1 << 24 else { throw corrupted("LZH 扩展头") }
                    var x = ByteCursor(try src.exactly(next))
                    total += next
                    let type = try x.u8(), body = try x.bytes(next - 1 - sizeBytes)
                    var b = ByteCursor(body)
                    switch type {
                    case 0x01: name = body
                    case 0x02: dir = body.map { $0 == 0xFF ? 0x2F : $0 }
                    case 0x50 where body.count >= 2: mode = try b.u16()
                    case 0x54 where body.count >= 4: date = Date(timeIntervalSince1970: Double(try b.u32()))
                    default: break
                    }
                    next = Int(try x.le(sizeBytes))
                }
                return total
            }

            switch level {
            case 0, 1:
                // 头部总长为 h[0] + 2，已读 21 字节。
                let rest = Int(h[0]) + 2 - 21
                guard rest >= 3 else { throw corrupted("LZH 头部") }
                let r = try src.exactly(rest)
                guard (h[2...] + r).reduce(0, &+) == h[1] else { throw corrupted("LZH 头部校验和") }
                var c = ByteCursor(r)
                name = try c.bytes(Int(try c.u8()))
                crc = UInt16(try c.u16())
                if c.remaining > 0 { os = try c.u8() }
                if level == 1 {
                    try c.skip(max(0, c.remaining - 2))
                    packed -= try extended(try c.u16(), 2)
                } else if os == 0x55, c.remaining >= 7 {
                    try c.skip(1)
                    date = Date(timeIntervalSince1970: Double(try c.u32()))
                    mode = try c.u16()
                }
            case 2:
                var c = ByteCursor(try src.exactly(5))
                crc = UInt16(try c.u16())
                os = try c.u8()
                let used = 26 + (try extended(try c.u16(), 2)), total = Int(h[0]) | Int(h[1]) << 8
                if total > used { try src.skip(UInt64(total - used)) }
            default:
                var c = ByteCursor(try src.exactly(11))
                crc = UInt16(try c.u16())
                os = try c.u8()
                let total = Int(try c.u32()), used = 32 + (try extended(Int(try c.u32()), 4))
                if total > used { try src.skip(UInt64(total - used)) }
            }
            guard packed >= 0 else { throw corrupted("LZH 长度") }

            var path = latin1(dir) + latin1(name.map { $0 == 0x5C && os == 0x4D ? 0x2F : $0 })
            var kind = entryKind(mode: mode) ?? .file, link: String?
            if method == "-lhd-" {
                kind = .directory
                // Unix 符号链接记录为 “名称|目标” 的空目录项。
                if mode & 0xF000 == 0xA000, let bar = path.firstIndex(of: "|") {
                    kind = .symbolicLink
                    link = String(path[path.index(after: bar)...])
                    path = String(path[..<bar])
                }
            }
            let raw = LimitedSource(src, UInt64(packed))
            let e = ArchiveEntry(
                id: id, path: path, kind: kind, size: size, compressedSize: UInt64(packed), modificationDate: date,
                permissions: mode != 0 ? UInt16(mode & 0xFFF) : nil, method: method.trimmingCharacters(in: ["-"]).uppercased(),
                linkTarget: link
            )
            id += 1
            let body = LazySource {
                let bits: Int
                switch method {
                case "-lh0-", "-lz4-", "-lhd-":
                    return verified(raw, path, size, crc)
                case "-lh4-": bits = 12
                case "-lh5-": bits = 13
                case "-lh6-": bits = 15
                case "-lh7-": bits = 16
                default: throw ArchiveKitError.unsupported("LZH 压缩方法 \(method)")
                }
                return verified(try LZHSource(raw, windowBits: bits, outputSize: size), path, size, crc)
            }
            guard try visit(e, body) else { return }
            try raw.skip(raw.left)
        }
    }

    private static func verified(_ s: any ByteSource, _ name: String, _ size: UInt64, _ crc: UInt16) -> any ByteSource {
        let v = VerifyingSource(s, name: name, size: size)
        v.add(CRC16()) { ($0 as! CRC16).value == crc }
        return v
    }
}

/// 第一次读取时才创建解码器，仅列目录时没有开销。
final class LazySource: ByteSource {
    private let make: () throws -> any ByteSource
    private var src: (any ByteSource)?
    init(_ make: @escaping () throws -> any ByteSource) { self.make = make }
    func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        if src == nil { src = try make() }
        return try src!.read(dst, count)
    }
}
