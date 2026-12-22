import EAKCore
import Foundation

/// BZip2 使用的高位在前 CRC32。
private enum CRC32BZ {
    static let table: [UInt32] = (0..<256).map { i in
        var c = UInt32(i) << 24
        for _ in 0..<8 { c = c & 0x8000_0000 != 0 ? 0x04C1_1DB7 ^ (c << 1) : c << 1 }
        return c
    }
}

/// BZip2 解码，支持多个流首尾相接（pbzip2 的输出）。
package final class BZip2Source: ByteSource {
    private let input: InputBuffer
    private var br: BitReaderMSB
    private var tt: UnsafeMutablePointer<UInt32>
    private var blockSize = 0
    private var started = false
    private var finished = false

    private var left = 0
    private var tpos: UInt32 = 0
    private var runLength = 0
    private var lastByte: Int = -1
    private var pendingRepeat = 0
    private var blockCRC: UInt32 = 0
    private var crc: UInt32 = 0
    private var combined: UInt32 = 0

    private let tables = (0..<6).map { _ in HuffmanDecoder(capacity: 258) }

    package init(_ input: InputBuffer) {
        self.input = input
        br = BitReaderMSB(input)
        tt = .allocate(capacity: 900_000)
    }

    package convenience init(_ src: any ByteSource) { self.init(InputBuffer(src)) }

    deinit { tt.deallocate() }

    private func header() throws -> Bool {
        if started {
            br.align()
            try br.fill()
            // 首尾相接的下一个流；其余尾随数据忽略。
            guard !br.overrun, br.bits >> 40 == 0x425A68, (0x31...0x39).contains(br.bits >> 32 & 0xFF) else { return false }
        }
        guard try br.get(24) == 0x425A68 else { throw corrupted("BZip2 文件头") }
        let level = try br.get(8) - 0x30
        guard (1...9).contains(level) else { throw corrupted("BZip2 文件头") }
        blockSize = level * 100_000
        combined = 0
        started = true
        return true
    }

    private func nextBlock() throws -> Bool {
        while true {
            if !started, try !header() { return false }
            let hi = try br.get(24), lo = try br.get(24)
            let stored = UInt32(try br.get(32))
            if hi == 0x314159, lo == 0x265359 {
                blockCRC = stored
                try readBlock()
                return true
            }
            guard hi == 0x177245, lo == 0x385090 else {
                throw br.overrun ? ArchiveKitError.truncated : corrupted("BZip2 块标记")
            }
            guard stored == combined, !br.overrun else { throw ArchiveKitError.checksumMismatch("BZip2") }
            if try !header() { return false }
        }
    }

    private func readBlock() throws {
        guard try br.get(1) == 0 else { throw ArchiveKitError.unsupported("旧版随机化 BZip2 块") }
        let origin = try br.get(24)
        let used = try br.get(16)
        var symbols: [UInt8] = []
        for i in 0..<16 where used & (0x8000 >> i) != 0 {
            let m = try br.get(16)
            for j in 0..<16 where m & (0x8000 >> j) != 0 { symbols.append(UInt8(i * 16 + j)) }
        }
        guard !symbols.isEmpty else { throw corrupted("BZip2 符号表") }
        let alpha = symbols.count + 2
        let groups = try br.get(3), nsel = try br.get(15)
        guard (2...6).contains(groups), nsel > 0 else { throw corrupted("BZip2 码表") }
        var mtf = Array(0..<groups)
        var selectors = [UInt8](repeating: 0, count: nsel)
        for i in 0..<nsel {
            var j = 0
            while try br.get(1) == 1 {
                j += 1
                guard j < groups else { throw corrupted("BZip2 选择器") }
            }
            let v = mtf.remove(at: j)
            mtf.insert(v, at: 0)
            selectors[i] = UInt8(v)
        }
        for t in 0..<groups {
            var len = try br.get(5)
            var lengths = [UInt8](repeating: 0, count: alpha)
            for i in 0..<alpha {
                while true {
                    guard (1...20).contains(len) else { throw corrupted("BZip2 码长") }
                    if try br.get(1) == 0 { break }
                    len += try br.get(1) == 0 ? 1 : -1
                }
                lengths[i] = UInt8(len)
            }
            try tables[t].build(lengths)
        }

        // MTF + 行程解码，字节放在 tt 的低 8 位。
        var counts = [Int](repeating: 0, count: 256)
        var n = 0, run = 0, runBit = 1
        let end = alpha - 1
        var b = br
        defer { br = b }
        try symbols.withUnsafeMutableBufferPointer { sym in
            var group = 0, inGroup = 0
            var table = tables[0]
            while true {
                if inGroup == 0 {
                    guard group < nsel else { throw corrupted("BZip2 选择器不足") }
                    table = tables[Int(selectors[group])]
                    group += 1
                    inGroup = 50
                }
                inGroup -= 1
                try b.fill()
                let s = try table.decode(&b)
                if s <= 1 {
                    run += runBit << s
                    runBit <<= 1
                    guard run <= blockSize else { throw corrupted("BZip2 行程") }
                    continue
                }
                if run > 0 {
                    guard n + run <= blockSize else { throw corrupted("BZip2 块溢出") }
                    let v = sym[0]
                    counts[Int(v)] += run
                    (tt + n).update(repeating: UInt32(v), count: run)
                    n += run
                    run = 0
                    runBit = 1
                }
                if s == end { break }
                let v = sym[s - 1]
                memmove(sym.baseAddress! + 1, sym.baseAddress!, s - 1)
                sym[0] = v
                guard n < blockSize else { throw corrupted("BZip2 块溢出") }
                tt[n] = UInt32(v)
                counts[Int(v)] += 1
                n += 1
            }
        }
        guard !b.overrun else { throw ArchiveKitError.truncated }
        guard origin < n else { throw corrupted("BZip2 起始位置") }
        var sum = 0
        for i in 0..<256 { let c = counts[i]; counts[i] = sum; sum += c }
        for i in 0..<n {
            let v = Int(tt[i] & 0xFF)
            tt[counts[v]] |= UInt32(i) << 8
            counts[v] += 1
        }
        tpos = tt[origin] >> 8
        left = n
        crc = ~0
        runLength = 0
        lastByte = -1
        pendingRepeat = 0
    }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        var out = 0
        while out == 0 {
            if finished { return 0 }
            if left == 0 && pendingRepeat == 0 {
                try Task.checkCancellation()
                if try !nextBlock() { finished = true; return 0 }
            }
            CRC32BZ.table.withUnsafeBufferPointer { t in
                var c = crc
                while out < count {
                    var v = lastByte
                    if pendingRepeat > 0 {
                        pendingRepeat -= 1
                    } else {
                        if left == 0 { break }
                        let e = tt[Int(tpos)]
                        tpos = e >> 8
                        left -= 1
                        v = Int(e & 0xFF)
                        if runLength == 4 {
                            // 连续四个相同字节之后跟一个重复次数。
                            pendingRepeat = v
                            runLength = 0
                            continue
                        }
                        if v == lastByte { runLength += 1 } else { runLength = 1; lastByte = v }
                    }
                    dst[out] = UInt8(v)
                    out += 1
                    c = c << 8 ^ t[Int(c >> 24) ^ v]
                }
                crc = c
            }
            if left == 0 && pendingRepeat == 0 {
                guard ~crc == blockCRC else { throw ArchiveKitError.checksumMismatch("BZip2") }
                combined = (combined << 1 | combined >> 31) ^ blockCRC
            }
        }
        return out
    }
}
