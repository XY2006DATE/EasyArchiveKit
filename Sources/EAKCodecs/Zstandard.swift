import EAKCore
import Foundation

/// Zstandard 解码（RFC 8878），支持多帧与可跳过帧；不支持外部字典。
package final class ZstandardSource: ByteSource {
    private let input: InputBuffer
    private var frame: ZstdFrame?
    private var any = false

    package init(_ input: InputBuffer) { self.input = input }
    package convenience init(_ src: any ByteSource) { self.init(InputBuffer(src)) }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        while true {
            if let frame {
                let n = try frame.read(dst, count)
                if n > 0 { return n }
                self.frame = nil
            }
            if try input.atEnd() {
                if !any { throw ArchiveKitError.truncated }
                return 0
            }
            let magic = try input.le32()
            any = true
            if magic & 0xFFFF_FFF0 == 0x184D_2A50 {
                try input.skip(Int(try input.le32()))
            } else if magic == 0xFD2F_B528 {
                frame = try ZstdFrame.open(input)
            } else {
                throw corrupted("Zstandard 帧头")
            }
        }
    }
}

/// 从末尾向前读取的位流（FSE 与 Huffman 数据）。
private struct ReverseBits {
    let base: UnsafePointer<UInt8>
    /// 尚未读取的位数，可以为负（读过头时视为零位）。
    var left: Int

    init(_ p: UnsafePointer<UInt8>, _ count: Int) throws {
        guard count > 0, p[count - 1] != 0 else { throw corrupted("Zstandard 位流") }
        base = p
        left = count * 8 - 1 - p[count - 1].leadingZeroBitCount
    }

    /// 读取 n（≤ 32）位。
    @inline(__always) mutating func get(_ n: Int) -> Int {
        let v = peek(n)
        left -= n
        return v
    }

    @inline(__always) func peek(_ n: Int) -> Int {
        if n == 0 { return 0 }
        let start = left - n
        if start >= 0 {
            // 缓冲末尾至少补了 8 个字节，可以整字读取。
            let w = UnsafeRawPointer(base + start >> 3).loadUnaligned(as: UInt64.self)
            return Int((w >> UInt64(start & 7)) & ((1 << UInt64(n)) - 1))
        }
        if left <= 0 { return 0 }
        let w = UnsafeRawPointer(base).loadUnaligned(as: UInt64.self) & ((1 << UInt64(left)) - 1)
        return Int(w << UInt64(-start))
    }
}

private struct FSEEntry {
    var symbol: UInt8 = 0
    var bits: UInt8 = 0
    var base: UInt16 = 0
}

private struct FSETable {
    var log = 0
    var entries: [FSEEntry] = []

    static func rle(_ s: UInt8) -> FSETable { FSETable(log: 0, entries: [FSEEntry(symbol: s)]) }

    init(log: Int, entries: [FSEEntry]) { self.log = log; self.entries = entries }

    init(counts: [Int], log: Int) throws {
        self.log = log
        let size = 1 << log
        entries = [FSEEntry](repeating: FSEEntry(), count: size)
        var next = counts
        var high = size - 1
        for (s, c) in counts.enumerated() where c == -1 {
            entries[high].symbol = UInt8(s)
            high -= 1
            next[s] = 1
        }
        let step = size >> 1 + size >> 3 + 3
        var pos = 0
        for (s, c) in counts.enumerated() where c > 0 {
            for _ in 0..<c {
                entries[pos].symbol = UInt8(s)
                repeat { pos = (pos + step) & (size - 1) } while pos > high
            }
        }
        guard pos == 0 else { throw corrupted("Zstandard FSE 表") }
        for i in 0..<size {
            let s = Int(entries[i].symbol)
            let n = next[s]
            next[s] += 1
            let b = log - (Int.bitWidth - 1 - n.leadingZeroBitCount)
            entries[i].bits = UInt8(b)
            entries[i].base = UInt16(n << b - size)
        }
    }

    /// 读取归一化计数，返回表和消费的字节数。
    static func read(_ p: UnsafePointer<UInt8>, _ count: Int, maxLog: Int, maxSymbol: Int) throws -> (FSETable, Int) {
        var bit = 0
        func get(_ n: Int) throws -> Int {
            var v = 0
            for i in 0..<n {
                guard bit >> 3 < count else { throw ArchiveKitError.truncated }
                v |= Int(p[bit >> 3] >> UInt8(bit & 7) & 1) << i
                bit += 1
            }
            return v
        }
        let log = try get(4) + 5
        guard log <= maxLog else { throw corrupted("Zstandard FSE 精度") }
        var remaining = 1 << log + 1
        var counts: [Int] = []
        while remaining > 1 {
            guard counts.count <= maxSymbol else { throw corrupted("Zstandard FSE 符号数") }
            let bits = Int.bitWidth - remaining.leadingZeroBitCount
            // 较小的值少用一位。
            let short = 1 << bits - 1 - remaining
            var v = try get(bits - 1)
            if v >= short {
                v |= try get(1) << (bits - 1)
                if v >= 1 << (bits - 1) { v -= short }
            }
            let c = v - 1
            remaining -= abs(c)
            counts.append(c)
            if c == 0 {
                while true {
                    let r = try get(2)
                    counts += [Int](repeating: 0, count: r)
                    if r != 3 { break }
                }
            }
        }
        guard remaining == 1, counts.count <= maxSymbol + 1 else { throw corrupted("Zstandard FSE 计数") }
        return (try FSETable(counts: counts, log: log), (bit + 7) >> 3)
    }
}

private final class ZstdFrame: WindowDecoder {
    private let input: InputBuffer
    private let contentSize: UInt64?
    private let hasChecksum: Bool
    private let blockMax: Int
    private var hash = XXH64()
    private var total: UInt64 = 0
    private var rep = (1, 4, 8)

    private var huffman: [UInt16] = []   // 高 8 位符号，低 8 位位数
    private var huffmanLog = 0
    private var llTable: FSETable?
    private var ofTable: FSETable?
    private var mlTable: FSETable?
    private let block: UnsafeMutablePointer<UInt8>
    private let literals: UnsafeMutablePointer<UInt8>
    private static let maxBlock = 1 << 17

    static func open(_ input: InputBuffer) throws -> ZstdFrame {
        let d = Int(try input.byte())
        guard d & 8 == 0 else { throw corrupted("Zstandard 帧头") }
        let single = d & 0x20 != 0
        var window: UInt64 = 0
        if !single {
            let w = try input.byte()
            let base: UInt64 = 1 << UInt64(10 + w >> 3)
            window = base + base / 8 * UInt64(w & 7)
        }
        var dict = 0
        for i in 0..<[0, 1, 2, 4][d & 3] { dict |= Int(try input.byte()) << (i * 8) }
        guard dict == 0 else { throw ArchiveKitError.unsupported("需要外部字典的 Zstandard") }
        let size: UInt64?
        switch d >> 6 {
        case 0: size = single ? UInt64(try input.byte()) : nil
        case 1: size = UInt64(try input.le16()) + 256
        case 2: size = UInt64(try input.le32())
        default: size = try input.le64()
        }
        return try ZstdFrame(input, window: single ? size! : window, size: size, checksum: d & 4 != 0)
    }

    private init(_ input: InputBuffer, window: UInt64, size: UInt64?, checksum: Bool) throws {
        self.input = input
        contentSize = size
        hasChecksum = checksum
        blockMax = Int(min(window, UInt64(Self.maxBlock)))
        block = .allocate(capacity: Self.maxBlock + 16)
        literals = .allocate(capacity: Self.maxBlock + 16)
        try super.init(dictionary: max(window, 1024), outputSize: size)
    }

    deinit { block.deallocate(); literals.deallocate() }

    override func produce(limit: Int) throws {
        let h = try input.byte(), h1 = try input.byte(), h2 = try input.byte()
        let v = Int(h) | Int(h1) << 8 | Int(h2) << 16
        let size = v >> 3, from = wpos
        switch v >> 1 & 3 {
        case 0:
            guard size <= Self.maxBlock else { throw corrupted("Zstandard 块大小") }
            try input.readExactly(win + wpos, size)
            wpos += size
        case 1:
            guard size <= Self.maxBlock else { throw corrupted("Zstandard 块大小") }
            memset(win + wpos, Int32(try input.byte()), size)
            wpos += size
        case 2:
            guard size > 0, size <= blockMax else { throw corrupted("Zstandard 块大小") }
            try input.readExactly(block, size)
            memset(block + size, 0, 16)
            try decodeBlock(size, limit: wpos + Self.maxBlock)
        default: throw corrupted("Zstandard 块类型")
        }
        if hasChecksum { hash.update(win + from, wpos - from) }
        total += UInt64(wpos - from)
        if let contentSize, total > contentSize { throw corrupted("Zstandard 长度") }
        if v & 1 == 1 {
            finished = true
            if let contentSize, total != contentSize { throw corrupted("Zstandard 长度") }
            if hasChecksum, try input.le32() != UInt32(truncatingIfNeeded: hash.value) {
                throw ArchiveKitError.checksumMismatch("Zstandard")
            }
        }
    }

    // MARK: 字面量

    private func readHuffmanTable(_ p: UnsafePointer<UInt8>, _ count: Int) throws -> Int {
        guard count > 0 else { throw ArchiveKitError.truncated }
        let h = Int(p[0])
        var weights: [UInt8] = []
        let used: Int
        if h >= 128 {
            let n = h - 127
            used = 1 + (n + 1) / 2
            guard used <= count else { throw ArchiveKitError.truncated }
            for i in 0..<n { weights.append(i & 1 == 0 ? p[1 + i / 2] >> 4 : p[1 + i / 2] & 15) }
        } else {
            used = 1 + h
            guard h > 0, used <= count else { throw ArchiveKitError.truncated }
            let (t, n) = try FSETable.read(p + 1, h, maxLog: 6, maxSymbol: 12)
            guard n < h else { throw corrupted("Zstandard Huffman 表") }
            // 复制到带补零的缓冲，避免整字读取越界。
            let tmp = Array(UnsafeBufferPointer(start: p + 1 + n, count: h - n)) + [UInt8](repeating: 0, count: 8)
            try tmp.withUnsafeBufferPointer { b in
                var r = try ReverseBits(b.baseAddress!, h - n)
                var s1 = r.get(t.log), s2 = r.get(t.log)
                guard r.left >= 0 else { throw ArchiveKitError.truncated }
                while true {
                    guard weights.count < 254 else { throw corrupted("Zstandard Huffman 表") }
                    let e1 = t.entries[s1]
                    weights.append(e1.symbol)
                    if r.left < Int(e1.bits) { weights.append(t.entries[s2].symbol); break }
                    s1 = Int(e1.base) + r.get(Int(e1.bits))
                    let e2 = t.entries[s2]
                    weights.append(e2.symbol)
                    if r.left < Int(e2.bits) { weights.append(t.entries[s1].symbol); break }
                    s2 = Int(e2.base) + r.get(Int(e2.bits))
                }
            }
        }
        let sum = weights.reduce(0) { $0 + ($1 > 0 ? 1 << (Int($1) - 1) : 0) }
        guard sum > 0 else { throw corrupted("Zstandard Huffman 表") }
        let log = Int.bitWidth - sum.leadingZeroBitCount
        let rest = 1 << log - sum
        guard log <= 11, rest & (rest - 1) == 0 else { throw corrupted("Zstandard Huffman 表") }
        weights.append(UInt8(rest.trailingZeroBitCount + 1))
        var table = [UInt16](repeating: 0, count: 1 << log)
        var pos = 0
        for w in 1...log {
            for (s, sw) in weights.enumerated() where Int(sw) == w {
                let n = 1 << (w - 1)
                for i in pos..<(pos + n) { table[i] = UInt16(s) << 8 | UInt16(log + 1 - w) }
                pos += n
            }
        }
        guard pos == 1 << log else { throw corrupted("Zstandard Huffman 表") }
        huffman = table
        huffmanLog = log
        return used
    }

    private func decodeHuffman(_ p: UnsafePointer<UInt8>, _ count: Int, _ out: UnsafeMutablePointer<UInt8>, _ n: Int) throws {
        var r = try ReverseBits(p, count)
        let log = huffmanLog
        try huffman.withUnsafeBufferPointer { t in
            for i in 0..<n {
                let e = t[r.peek(log)]
                r.left -= Int(e & 0xFF)
                out[i] = UInt8(e >> 8)
            }
            guard r.left == 0 else { throw corrupted("Zstandard 字面量") }
        }
    }

    /// 解码字面量段，返回（字面量数量，消费的字节数）。
    private func readLiterals(_ size: Int) throws -> (Int, Int) {
        let p = UnsafePointer(block)
        let type = Int(p[0] & 3), fmt = Int(p[0] >> 2 & 3)
        let word = Int(UnsafeRawPointer(p).loadUnaligned(as: UInt64.self) & 0xFF_FFFF_FFFF)
        if type < 2 {
            let (hs, n) = switch fmt {
            case 1: (2, word >> 4 & 0xFFF)
            case 3: (3, word >> 4 & 0xFFFFF)
            default: (1, word >> 3 & 0x1F)
            }
            guard n <= Self.maxBlock else { throw corrupted("Zstandard 字面量") }
            if type == 0 {
                guard hs + n <= size else { throw ArchiveKitError.truncated }
                memcpy(literals, p + hs, n)
                return (n, hs + n)
            }
            guard hs < size else { throw ArchiveKitError.truncated }
            memset(literals, Int32(p[hs]), n)
            return (n, hs + 1)
        }
        let (hs, n, packed) = switch fmt {
        case 0, 1: (3, word >> 4 & 0x3FF, word >> 14 & 0x3FF)
        case 2: (4, word >> 4 & 0x3FFF, word >> 18 & 0x3FFF)
        default: (5, word >> 4 & 0x3FFFF, word >> 22 & 0x3FFFF)
        }
        guard n <= Self.maxBlock, hs + packed <= size else { throw corrupted("Zstandard 字面量") }
        var at = hs
        let end = hs + packed
        if type == 2 {
            at += try readHuffmanTable(p + at, packed)
        } else if huffman.isEmpty {
            throw corrupted("Zstandard Huffman 表")
        }
        if fmt == 0 {
            try decodeHuffman(p + at, end - at, literals, n)
        } else {
            guard end - at >= 10, n >= 6 else { throw corrupted("Zstandard 字面量") }
            let s1 = Int(p[at]) | Int(p[at + 1]) << 8
            let s2 = Int(p[at + 2]) | Int(p[at + 3]) << 8
            let s3 = Int(p[at + 4]) | Int(p[at + 5]) << 8
            at += 6
            let s4 = end - at - s1 - s2 - s3, seg = (n + 3) / 4
            guard s4 > 0, n - 3 * seg >= 0 else { throw corrupted("Zstandard 字面量") }
            try decodeHuffman(p + at, s1, literals, seg)
            try decodeHuffman(p + at + s1, s2, literals + seg, seg)
            try decodeHuffman(p + at + s1 + s2, s3, literals + 2 * seg, seg)
            try decodeHuffman(p + at + s1 + s2 + s3, s4, literals + 3 * seg, n - 3 * seg)
        }
        return (n, end)
    }

    // MARK: 序列

    private static let llDefault = try! FSETable(counts: [
        4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1,
    ], log: 6)
    private static let mlDefault = try! FSETable(counts: [
        1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
    ], log: 6)
    private static let ofDefault = try! FSETable(counts: [
        1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
    ], log: 5)
    private static let llBase: [Int] = Array(0..<16) + [
        16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
    ]
    private static let llBits: [Int] = [Int](repeating: 0, count: 16) + [
        1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ]
    private static let mlBase: [Int] = Array(3..<35) + [
        35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539,
    ]
    private static let mlBits: [Int] = [Int](repeating: 0, count: 32) + [
        1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ]

    private func table(
        _ mode: Int, _ at: inout Int, _ size: Int, _ previous: FSETable?, _ standard: FSETable, maxLog: Int, maxSymbol: Int
    ) throws -> FSETable {
        switch mode {
        case 0: return standard
        case 1:
            guard at < size, Int(block[at]) <= maxSymbol else { throw corrupted("Zstandard 序列表") }
            at += 1
            return .rle(block[at - 1])
        case 2:
            let (t, n) = try FSETable.read(block + at, size - at, maxLog: maxLog, maxSymbol: maxSymbol)
            at += n
            return t
        default:
            guard let previous else { throw corrupted("Zstandard 序列表") }
            return previous
        }
    }

    private func decodeBlock(_ size: Int, limit: Int) throws {
        var (litCount, at) = try readLiterals(size)
        guard at < size else { throw ArchiveKitError.truncated }
        var n = Int(block[at])
        at += 1
        if n >= 128 {
            if n < 255 {
                n = (n - 128) << 8 + Int(block[at])
                at += 1
            } else {
                n = Int(block[at]) + Int(block[at + 1]) << 8 + 0x7F00
                at += 2
            }
        }
        var lit = UnsafePointer(literals)
        if n > 0 {
            guard at < size else { throw ArchiveKitError.truncated }
            let modes = Int(block[at])
            at += 1
            let ll = try table(modes >> 6, &at, size, llTable, Self.llDefault, maxLog: 9, maxSymbol: 35)
            let of = try table(modes >> 4 & 3, &at, size, ofTable, Self.ofDefault, maxLog: 8, maxSymbol: 31)
            let ml = try table(modes >> 2 & 3, &at, size, mlTable, Self.mlDefault, maxLog: 9, maxSymbol: 52)
            llTable = ll; ofTable = of; mlTable = ml
            guard at < size else { throw ArchiveKitError.truncated }
            var r = try ReverseBits(block + at, size - at)
            var sl = r.get(ll.log), so = r.get(of.log), sm = r.get(ml.log)
            var (r0, r1, r2) = rep
            var w = wpos
            try ll.entries.withUnsafeBufferPointer { lt in
                try of.entries.withUnsafeBufferPointer { ot in
                    try ml.entries.withUnsafeBufferPointer { mt in
                        for i in 0..<n {
                            let el = lt[sl], eo = ot[so], em = mt[sm]
                            let oc = Int(eo.symbol)
                            var offset = 1 << oc + r.get(oc)
                            let matchLen = Self.mlBase[Int(em.symbol)] + r.get(Self.mlBits[Int(em.symbol)])
                            let litLen = Self.llBase[Int(el.symbol)] + r.get(Self.llBits[Int(el.symbol)])
                            if offset > 3 {
                                offset -= 3
                                r2 = r1; r1 = r0; r0 = offset
                            } else {
                                switch offset + (litLen == 0 ? 1 : 0) {
                                case 1: offset = r0
                                case 2: offset = r1; r1 = r0; r0 = offset
                                case 3: offset = r2; r2 = r1; r1 = r0; r0 = offset
                                default: offset = r0 - 1; r2 = r1; r1 = r0; r0 = offset
                                }
                            }
                            if i + 1 < n {
                                sl = Int(el.base) + r.get(Int(el.bits))
                                sm = Int(em.base) + r.get(Int(em.bits))
                                so = Int(eo.base) + r.get(Int(eo.bits))
                            }
                            guard r.left >= 0 else { throw ArchiveKitError.truncated }
                            guard litLen <= litCount, w + litLen + matchLen <= limit else { throw corrupted("Zstandard 序列") }
                            memcpy(win + w, lit, litLen)
                            lit += litLen
                            litCount -= litLen
                            w += litLen
                            try copyMatch(at: w, distance: offset, count: matchLen)
                            w += matchLen
                        }
                    }
                }
            }
            guard r.left == 0 else { throw corrupted("Zstandard 序列") }
            rep = (r0, r1, r2)
            wpos = w
        }
        guard wpos + litCount <= limit else { throw corrupted("Zstandard 块长度") }
        memcpy(win + wpos, lit, litCount)
        wpos += litCount
    }
}

/// Zstandard 内容校验使用的 XXH64。
struct XXH64 {
    private static let p1: UInt64 = 0x9E37_79B1_85EB_CA87, p2: UInt64 = 0xC2B2_AE3D_27D4_EB4F
    private static let p3: UInt64 = 0x1656_67B1_9E37_79F9, p4: UInt64 = 0x85EB_CA77_C2B2_AE63
    private static let p5: UInt64 = 0x27D4_EB2F_1656_67C5

    private var v: (UInt64, UInt64, UInt64, UInt64) = (p1 &+ p2, p2, 0, 0 &- p1)
    private var buf: [UInt8] = []
    private var total: UInt64 = 0

    @inline(__always) private static func rol(_ x: UInt64, _ n: UInt64) -> UInt64 { x << n | x >> (64 - n) }
    @inline(__always) private static func round(_ a: UInt64, _ x: UInt64) -> UInt64 { rol(a &+ x &* p2, 31) &* p1 }

    private mutating func stripes(_ p: UnsafePointer<UInt8>, _ n: Int) {
        let raw = UnsafeRawPointer(p)
        for i in 0..<n {
            v.0 = Self.round(v.0, raw.loadUnaligned(fromByteOffset: i * 32, as: UInt64.self))
            v.1 = Self.round(v.1, raw.loadUnaligned(fromByteOffset: i * 32 + 8, as: UInt64.self))
            v.2 = Self.round(v.2, raw.loadUnaligned(fromByteOffset: i * 32 + 16, as: UInt64.self))
            v.3 = Self.round(v.3, raw.loadUnaligned(fromByteOffset: i * 32 + 24, as: UInt64.self))
        }
    }

    mutating func update(_ p: UnsafePointer<UInt8>, _ count: Int) {
        var p = p, n = count
        total += UInt64(count)
        if !buf.isEmpty {
            let k = min(n, 32 - buf.count)
            buf.append(contentsOf: UnsafeBufferPointer(start: p, count: k))
            p += k
            n -= k
            if buf.count < 32 { return }
            let b = buf
            b.withUnsafeBufferPointer { stripes($0.baseAddress!, 1) }
            buf.removeAll(keepingCapacity: true)
        }
        stripes(p, n / 32)
        buf.append(contentsOf: UnsafeBufferPointer(start: p + n / 32 * 32, count: n % 32))
    }

    var value: UInt64 {
        var h: UInt64
        if total >= 32 {
            h = Self.rol(v.0, 1) &+ Self.rol(v.1, 7) &+ Self.rol(v.2, 12) &+ Self.rol(v.3, 18)
            for x in [v.0, v.1, v.2, v.3] { h = (h ^ Self.round(0, x)) &* Self.p1 &+ Self.p4 }
        } else {
            h = Self.p5
        }
        h = h &+ total
        var i = 0
        func le(_ n: Int) -> UInt64 { (0..<n).reduce(0) { $0 | UInt64(buf[i + $1]) << UInt64($1 * 8) } }
        while i + 8 <= buf.count { h = Self.rol(h ^ Self.round(0, le(8)), 27) &* Self.p1 &+ Self.p4; i += 8 }
        if i + 4 <= buf.count { h = Self.rol(h ^ le(4) &* Self.p1, 23) &* Self.p2 &+ Self.p3; i += 4 }
        while i < buf.count { h = Self.rol(h ^ UInt64(buf[i]) &* Self.p5, 11) &* Self.p1; i += 1 }
        h = (h ^ h >> 33) &* Self.p2
        h = (h ^ h >> 29) &* Self.p3
        return h ^ h >> 32
    }
}

/// XXH32，用于 LZ4 帧校验。
struct XXH32 {
    private static let p1: UInt32 = 0x9E37_79B1, p2: UInt32 = 0x85EB_CA77, p3: UInt32 = 0xC2B2_AE3D
    private static let p4: UInt32 = 0x27D4_EB2F, p5: UInt32 = 0x1656_67B1

    private var v: (UInt32, UInt32, UInt32, UInt32) = (p1 &+ p2, p2, 0, 0 &- p1)
    private var buf: [UInt8] = []
    private var total: UInt64 = 0

    @inline(__always) private static func rol(_ x: UInt32, _ n: UInt32) -> UInt32 { x << n | x >> (32 - n) }
    @inline(__always) private static func round(_ a: UInt32, _ x: UInt32) -> UInt32 { rol(a &+ x &* p2, 13) &* p1 }

    static func of(_ b: [UInt8]) -> UInt32 {
        var h = XXH32()
        b.withUnsafeBufferPointer { if let p = $0.baseAddress { h.update(p, $0.count) } }
        return h.value
    }

    private mutating func stripes(_ p: UnsafePointer<UInt8>, _ n: Int) {
        let raw = UnsafeRawPointer(p)
        for i in 0..<n {
            v.0 = Self.round(v.0, raw.loadUnaligned(fromByteOffset: i * 16, as: UInt32.self))
            v.1 = Self.round(v.1, raw.loadUnaligned(fromByteOffset: i * 16 + 4, as: UInt32.self))
            v.2 = Self.round(v.2, raw.loadUnaligned(fromByteOffset: i * 16 + 8, as: UInt32.self))
            v.3 = Self.round(v.3, raw.loadUnaligned(fromByteOffset: i * 16 + 12, as: UInt32.self))
        }
    }

    mutating func update(_ p: UnsafePointer<UInt8>, _ count: Int) {
        var p = p, n = count
        total += UInt64(count)
        if !buf.isEmpty {
            let k = min(n, 16 - buf.count)
            buf.append(contentsOf: UnsafeBufferPointer(start: p, count: k))
            p += k
            n -= k
            if buf.count < 16 { return }
            let b = buf
            b.withUnsafeBufferPointer { stripes($0.baseAddress!, 1) }
            buf.removeAll(keepingCapacity: true)
        }
        stripes(p, n / 16)
        buf.append(contentsOf: UnsafeBufferPointer(start: p + n / 16 * 16, count: n % 16))
    }

    var value: UInt32 {
        var h = total >= 16 ? Self.rol(v.0, 1) &+ Self.rol(v.1, 7) &+ Self.rol(v.2, 12) &+ Self.rol(v.3, 18) : Self.p5
        h = h &+ UInt32(truncatingIfNeeded: total)
        var i = 0
        while i + 4 <= buf.count {
            let w = (0..<4).reduce(UInt32(0)) { $0 | UInt32(buf[i + $1]) << UInt32($1 * 8) }
            h = Self.rol(h &+ w &* Self.p3, 17) &* Self.p4
            i += 4
        }
        while i < buf.count { h = Self.rol(h &+ UInt32(buf[i]) &* Self.p5, 11) &* Self.p1; i += 1 }
        h = (h ^ h >> 15) &* Self.p2
        h = (h ^ h >> 13) &* Self.p3
        return h ^ h >> 16
    }
}
