import EAKCore
import Foundation
import zlib

/// 基于系统 zlib 的 Deflate 解码。
package final class InflateSource: ByteSource {
    package enum Wrapper { case raw, zlib }

    private let input: InputBuffer
    private var z = z_stream()
    package private(set) var finished = false

    package init(_ input: InputBuffer, wrapper: Wrapper = .raw) throws {
        self.input = input
        guard inflateInit2_(&z, wrapper == .raw ? -15 : 15, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else {
            throw ArchiveKitError.limitExceeded("内存不足")
        }
    }

    package convenience init(_ src: any ByteSource) throws { try self.init(InputBuffer(src)) }

    deinit { inflateEnd(&z) }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        guard !finished else { return 0 }
        z.next_out = dst
        z.avail_out = UInt32(min(count, 1 << 30))
        let want = z.avail_out
        while z.avail_out == want {
            let empty = try input.atEnd()
            z.next_in = input.base + input.pos
            z.avail_in = UInt32(input.end - input.pos)
            let r = inflate(&z, Z_NO_FLUSH)
            input.pos = input.end - Int(z.avail_in)
            if r == Z_STREAM_END {
                finished = true
                break
            }
            if r == Z_BUF_ERROR || r == Z_OK {
                if empty && z.avail_out == want { throw ArchiveKitError.truncated }
                try Task.checkCancellation()
                continue
            }
            throw corrupted("Deflate 数据")
        }
        return Int(want - z.avail_out)
    }
}

/// Deflate64（ZIP 方法 9）：64 KB 窗口、更长的匹配。
package final class Deflate64Source: WindowDecoder {
    private let input: InputBuffer
    private var bits: UInt64 = 0
    private var nbits = 0
    private let lit = HuffmanDecoder(capacity: 288)
    private let dist = HuffmanDecoder(capacity: 32)
    private enum State { case header, stored(Int), codes(Int, Int) }
    private var state = State.header
    private var last = false

    private static let lengthBase: [Int] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 3,
    ]
    private static let lengthExtra: [Int] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16,
    ]
    /// 按字节翻转位序，把低位在前的码字转成 Huffman 表需要的顺序。
    private static let reversed: [UInt8] = (0..<256).map { i in
        (0..<8).reduce(UInt8(0)) { $0 | UInt8((i >> $1) & 1) << UInt8(7 - $1) }
    }

    package init(_ src: any ByteSource, outputSize: UInt64?) throws {
        input = InputBuffer(src)
        try super.init(dictionary: 65536)
    }

    private func fill(_ n: Int) throws {
        while nbits < n {
            bits |= UInt64(try input.byte()) << UInt64(nbits)
            nbits += 8
        }
    }

    private func take(_ n: Int) throws -> Int {
        if n == 0 { return 0 }
        try fill(n)
        let v = Int(bits & ((1 << UInt64(n)) - 1))
        bits >>= UInt64(n)
        nbits -= n
        return v
    }

    private func symbol(_ h: HuffmanDecoder) throws -> Int {
        // 尽量凑够 16 位；流末尾可能不足，由解出的码长判断是否越界。
        while nbits < 16, try !input.atEnd() {
            bits |= UInt64(try input.byte()) << UInt64(nbits)
            nbits += 8
        }
        let v = UInt32(Self.reversed[Int(bits & 0xFF)]) << 24 | UInt32(Self.reversed[Int(bits >> 8 & 0xFF)]) << 16
        let (sym, len) = try h.lookup(v)
        guard len <= nbits else { throw ArchiveKitError.truncated }
        bits >>= UInt64(len)
        nbits -= len
        return sym
    }

    private func readHeader() throws {
        last = try take(1) == 1
        switch try take(2) {
        case 0:
            _ = try take(nbits & 7)
            let n = try take(16), m = try take(16)
            guard n ^ m == 0xFFFF else { throw corrupted("Deflate64 存储块") }
            state = .stored(n)
        case 1:
            var l = [UInt8](repeating: 8, count: 288)
            for i in 144..<256 { l[i] = 9 }
            for i in 256..<280 { l[i] = 7 }
            try lit.build(l)
            try dist.build([UInt8](repeating: 5, count: 32))
            state = .codes(0, 0)
        case 2:
            let nl = try take(5) + 257, nd = try take(5) + 1, nc = try take(4) + 4
            var cl = [UInt8](repeating: 0, count: 19)
            for i in [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15].prefix(nc) {
                cl[i] = UInt8(try take(3))
            }
            let pre = HuffmanDecoder(capacity: 19)
            try pre.build(cl)
            var l: [UInt8] = []
            while l.count < nl + nd {
                let s = try symbol(pre)
                switch s {
                case 0..<16: l.append(UInt8(s))
                case 16:
                    guard let p = l.last else { throw corrupted("Deflate64 码表") }
                    l += [UInt8](repeating: p, count: try take(2) + 3)
                case 17: l += [UInt8](repeating: 0, count: try take(3) + 3)
                default: l += [UInt8](repeating: 0, count: try take(7) + 11)
                }
            }
            guard l.count == nl + nd else { throw corrupted("Deflate64 码表") }
            try lit.build(Array(l[..<nl]))
            try dist.build(Array(l[nl...]))
            state = .codes(0, 0)
        default: throw corrupted("Deflate64 块类型")
        }
    }

    package override func produce(limit: Int) throws {
        while wpos < limit {
            switch state {
            case .header:
                if last { finished = true; return }
                try readHeader()
            case .stored(var n):
                while n > 0, wpos < limit, nbits >= 8 {
                    win[wpos] = UInt8(try take(8))
                    wpos += 1
                    n -= 1
                }
                let k = min(n, limit - wpos)
                if k > 0 { try input.readExactly(win + wpos, k) }
                wpos += k
                n -= k
                state = n == 0 ? .header : .stored(n)
            case .codes(var pending, var distance):
                while wpos < limit {
                    if pending > 0 {
                        let k = min(pending, limit - wpos)
                        try copyMatch(at: wpos, distance: distance, count: k)
                        wpos += k
                        pending -= k
                        continue
                    }
                    let s = try symbol(lit)
                    if s < 256 {
                        win[wpos] = UInt8(s)
                        wpos += 1
                    } else if s == 256 {
                        state = .header
                        break
                    } else {
                        guard s - 257 < 29 else { throw corrupted("Deflate64 长度码") }
                        pending = Self.lengthBase[s - 257] + (try take(Self.lengthExtra[s - 257]))
                        let d = try symbol(dist)
                        let extra = d < 4 ? 0 : d / 2 - 1
                        distance = (d < 4 ? d : (2 + (d & 1)) << extra) + 1 + (try take(extra))
                    }
                }
                if case .codes = state { state = .codes(pending, distance) }
            }
        }
    }
}
