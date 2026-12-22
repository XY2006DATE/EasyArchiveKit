import EAKCore
import Foundation

/// LHA 的 -lh4- 至 -lh7- 方法：LZSS + 分块静态 Huffman。
package final class LZHSource: WindowDecoder {
    private var br: BitReaderMSB
    private var left: UInt64
    private var blockLeft = 0
    private let codes = HuffmanDecoder(capacity: 510)
    private let positions = HuffmanDecoder(capacity: 32)
    private let pBits: Int, pCount: Int
    /// 码表只有一个符号时，流中不占位。
    private var constantCode: Int?
    private var constantPosition: Int?
    private var pending = 0
    private var distance = 0

    /// `windowBits`：lh4 为 12，lh5 为 13，lh6 为 15，lh7 为 16。
    package init(_ src: any ByteSource, windowBits: Int, outputSize: UInt64) throws {
        br = BitReaderMSB(InputBuffer(src))
        left = outputSize
        pBits = windowBits >= 15 ? 5 : 4
        pCount = windowBits >= 15 ? windowBits + 1 : 14
        let dict = 1 << windowBits
        try super.init(dictionary: UInt64(dict))
        // 编码器假定窗口初始为空格。
        memset(win, 0x20, dict)
        prime(dict)
    }

    private func readLength() throws -> Int {
        var n = try br.get(3)
        if n == 7 { while try br.get(1) == 1 { n += 1; if n > 16 { throw corrupted("LZH 码长") } } }
        return n
    }

    /// 读取较小的码表；`gapAt3` 时第三个码长后有一段零长度计数。
    private func readSmall(_ h: HuffmanDecoder, bits: Int, count: Int, gapAt3: Bool) throws -> Int? {
        let n = try br.get(bits)
        if n == 0 { return try br.get(bits) }
        guard n <= count else { throw corrupted("LZH 码表") }
        var l = [UInt8]()
        while l.count < n {
            l.append(UInt8(try readLength()))
            if gapAt3, l.count == 3 { l += [UInt8](repeating: 0, count: try br.get(2)) }
        }
        try h.build(Array(l.prefix(count)))
        return nil
    }

    private func readBlock() throws {
        blockLeft = try br.get(16)
        guard blockLeft > 0 else { throw corrupted("LZH 块") }
        let temp = HuffmanDecoder(capacity: 19)
        let constant = try readSmall(temp, bits: 5, count: 19, gapAt3: true)
        let n = try br.get(9)
        if n == 0 {
            constantCode = try br.get(9)
        } else {
            guard n <= 510 else { throw corrupted("LZH 码表") }
            constantCode = nil
            var l = [UInt8]()
            while l.count < n {
                try br.fill()
                let c = try constant ?? temp.decode(&br)
                switch c {
                case 0: l.append(0)
                case 1: l += [UInt8](repeating: 0, count: try br.get(4) + 3)
                case 2: l += [UInt8](repeating: 0, count: try br.get(9) + 20)
                default: l.append(UInt8(c - 2))
                }
            }
            guard l.count == n else { throw corrupted("LZH 码表") }
            try codes.build(l)
        }
        constantPosition = try readSmall(positions, bits: pBits, count: pCount, gapAt3: false)
    }

    package override func produce(limit: Int) throws {
        while wpos < limit {
            if left == 0 {
                if pending > 0 { throw corrupted("LZH 输出超长") }
                finished = true
                return
            }
            if pending > 0 {
                let n = min(pending, limit - wpos, Int(min(left, 1 << 30)))
                try copyMatch(at: wpos, distance: distance, count: n)
                wpos += n
                pending -= n
                left -= UInt64(n)
                continue
            }
            if blockLeft == 0 { try readBlock() }
            blockLeft -= 1
            try br.fill()
            let c = try constantCode ?? codes.decode(&br)
            if br.overrun { throw ArchiveKitError.truncated }
            if c < 256 {
                win[wpos] = UInt8(c)
                wpos += 1
                left -= 1
            } else {
                pending = c - 253
                try br.fill()
                let p = try constantPosition ?? positions.decode(&br)
                guard p <= 16 else { throw corrupted("LZH 距离") }
                distance = p == 0 ? 1 : (1 << (p - 1)) + (try br.get(p - 1)) + 1
            }
        }
    }
}
