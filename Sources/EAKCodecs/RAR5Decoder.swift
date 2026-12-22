import EAKCore
import Foundation

/// RAR5 与 RAR7 的解压算法。
package final class RAR5Decoder: RARDecoder {
    private var br = BitReaderMSB(InputBuffer(EmptySource()))
    private let main = HuffmanDecoder(capacity: 306)
    private let dist = HuffmanDecoder(capacity: 80)
    private let low = HuffmanDecoder(capacity: 16)
    private let rep = HuffmanDecoder(capacity: 44)
    private let distSlots: Int
    private var haveTables = false
    private var old: (UInt64, UInt64, UInt64, UInt64) = (0, 0, 0, 0)
    private var lastLength = 0
    private var blockEnd: Int64 = 0
    private var lastBlock = false

    /// `wideDistances`：RAR7 算法的 80 个距离槽。
    package init(dictionary: UInt64, wideDistances: Bool) throws {
        distSlots = wideDistances ? 80 : 64
        try super.init(dictionary: dictionary)
    }

    override func reset(_ input: InputBuffer, size: UInt64, solid: Bool) throws {
        br = BitReaderMSB(input)
        blockEnd = 0
        lastBlock = false
        if size == 0 { finished = true }
        if !solid {
            old = (0, 0, 0, 0)
            lastLength = 0
            haveTables = false
        }
    }

    private func nextBlock() throws {
        if lastBlock { finished = true; return }
        br.align()
        let flags = Int(try br.alignedByte()), check = try br.alignedByte()
        let bytes = flags >> 3 & 3
        guard bytes < 3 else { throw corrupted("RAR5 块头") }
        var size = 0
        for i in 0...bytes { size |= Int(try br.alignedByte()) << (8 * i) }
        let sum = 0x5A ^ flags ^ size ^ size >> 8 ^ size >> 16
        guard sum & 0xFF == Int(check) else { throw corrupted("RAR5 块头") }
        lastBlock = flags & 0x40 != 0
        blockEnd = br.bitPosition + Int64(size - 1) * 8 + Int64(flags & 7) + 1
        if flags & 0x80 != 0 {
            var l = [UInt8](repeating: 0, count: 306 + distSlots + 16 + 44)
            try l.withUnsafeMutableBufferPointer { b in
                try readRARLengths(&br, into: b, accumulate: false)
                func part(_ at: Int, _ n: Int) -> UnsafeBufferPointer<UInt8> { .init(rebasing: b[at..<(at + n)]) }
                try main.build(part(0, 306))
                try dist.build(part(306, distSlots))
                try low.build(part(306 + distSlots, 16))
                try rep.build(part(322 + distSlots, 44))
            }
            haveTables = true
        }
        guard haveTables else { throw corrupted("RAR5 码表") }
    }

    @inline(__always) private static func length(_ b: inout BitReaderMSB, _ slot: Int) throws -> Int {
        if slot < 8 { return slot + 2 }
        let n = slot >> 2 - 1
        return 2 + (4 | slot & 3) << n + (try b.get(n))
    }

    private func readFilter(_ b: inout BitReaderMSB) throws {
        func number() throws -> UInt64 {
            let n = try b.get(2)
            return try (0...n).reduce(0) { $0 | UInt64(try b.get(8)) << UInt64($1 * 8) }
        }
        let start = position + (try number()), length = Int(try number())
        let kind: FilterKind
        switch try b.get(3) {
        case 0: kind = .delta(channels: try b.get(5) + 1)
        case 1: kind = .e8(e9: false, modulo: true)
        case 2: kind = .e8(e9: true, modulo: true)
        case 3: kind = .arm
        default: throw corrupted("RAR5 过滤器类型")
        }
        try addFilter(Filter(start: start, length: length, kind: kind))
    }

    override func produce(limit: Int) throws {
        var b = br
        defer { br = b }
        while wpos < limit {
            if b.bitPosition >= blockEnd {
                if b.bitPosition > blockEnd, blockEnd > 0 { throw corrupted("RAR5 块长度") }
                br = b
                try nextBlock()
                b = br
                if finished { return }
                continue
            }
            try b.fill()
            let s = try main.decode(&b)
            if s < 256 {
                win[wpos] = UInt8(s)
                wpos += 1
            } else if s >= 262 {
                var len = try Self.length(&b, s - 262)
                try b.fill()
                let slot = try dist.decode(&b)
                var d: UInt64
                if slot < 4 {
                    d = UInt64(slot) + 1
                } else {
                    let n = slot >> 1 - 1
                    d = UInt64(2 | slot & 1) << UInt64(n) + 1
                    if n >= 4 {
                        if n > 20 {
                            d += UInt64(try b.get(n - 20)) << 20
                            d += UInt64(try b.get(16)) << 4
                        } else {
                            d += UInt64(try b.get(n - 4)) << 4
                        }
                        try b.fill()
                        d += UInt64(try low.decode(&b))
                    } else {
                        d += UInt64(try b.get(n))
                    }
                }
                if d > 0x100 { len += 1; if d > 0x2000 { len += 1; if d > 0x40000 { len += 1 } } }
                old = (d, old.0, old.1, old.2)
                lastLength = len
                try copyMatch(distance: d, count: len)
            } else if s == 256 {
                try readFilter(&b)
            } else if s == 257 {
                if lastLength != 0 { try copyMatch(distance: old.0, count: lastLength) }
            } else {
                switch s {
                case 258: break
                case 259: old = (old.1, old.0, old.2, old.3)
                case 260: old = (old.2, old.0, old.1, old.3)
                default: old = (old.3, old.0, old.1, old.2)
                }
                try b.fill()
                lastLength = try Self.length(&b, try rep.decode(&b))
                try copyMatch(distance: old.0, count: lastLength)
            }
        }
    }
}
