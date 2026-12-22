import EAKCore
import Foundation

/// LZMA 的概率模型与主循环，供 LZMA、LZMA2、LZIP 共用。
package final class LZMACore {
    // 概率数组布局
    private static let isMatch = 0                        // 12 状态 × 16
    private static let isRep = isMatch + 192              // 12
    private static let isRepG0 = isRep + 12
    private static let isRepG1 = isRepG0 + 12
    private static let isRepG2 = isRepG1 + 12
    private static let isRep0Long = isRepG2 + 12          // 192
    private static let posSlot = isRep0Long + 192         // 4 × 64
    private static let special = posSlot + 256            // 128
    private static let align = special + 128              // 16
    private static let lenCoder = align + 16              // 2 + 16×8 + 16×8 + 256
    private static let repLenCoder = lenCoder + 514
    private static let literal = repLenCoder + 514        // 0x300 << (lc + lp)

    private let probs: UnsafeMutablePointer<UInt16>
    private let probCapacity: Int
    private var probCount = 0

    private var lc = 0, lpMask = 0, pbMask = 0
    private var state = 0
    private var rep0 = 0, rep1 = 0, rep2 = 0, rep3 = 0
    /// 尚未写完的匹配长度。
    package private(set) var pending = 0
    private var range: UInt32 = 0
    private var code: UInt32 = 0
    /// 自上次字典重置以来的输出总量，决定 pos_state。
    package var position = 0
    package private(set) var sawEndMarker = false

    package init(maxLcLp: Int) {
        probCapacity = Self.literal + (0x300 << maxLcLp)
        probs = .allocate(capacity: probCapacity)
        probs.initialize(repeating: 1024, count: probCapacity)
    }

    deinit { probs.deallocate() }

    package func setProperties(_ d: UInt8) throws {
        guard d < 225 else { throw corrupted("LZMA 参数") }
        let lc = Int(d) % 9, rest = Int(d) / 9
        let lp = rest % 5, pb = rest / 5
        guard Self.literal + (0x300 << (lc + lp)) <= probCapacity else { throw corrupted("LZMA 参数") }
        self.lc = lc
        lpMask = (1 << lp) - 1
        pbMask = (1 << pb) - 1
        probCount = Self.literal + (0x300 << (lc + lp))
    }

    package func resetState() {
        probs.update(repeating: 1024, count: probCount)
        state = 0
        rep0 = 0; rep1 = 0; rep2 = 0; rep3 = 0
        pending = 0
        sawEndMarker = false
    }

    package func initRange(_ input: InputBuffer) throws {
        guard try input.byte() == 0 else { throw corrupted("LZMA 数据流") }
        range = ~0
        code = 0
        for _ in 0..<4 { code = code << 8 | UInt32(try input.byte()) }
    }

    /// 已知输出结束后，读掉可选的结束标记并完成区间归一化。
    package var isRangeFinished: Bool { code == 0 }

    package func normalize(_ input: InputBuffer) throws {
        if range < 1 << 24 {
            range <<= 8
            code = code << 8 | UInt32(try input.byte())
        }
    }

    private struct RC {
        var range: UInt32
        var code: UInt32
        var ip: UnsafePointer<UInt8>

        @inline(__always) mutating func normalize() {
            if range < 1 << 24 {
                range <<= 8
                code = code << 8 | UInt32(ip.pointee)
                ip += 1
            }
        }
        @inline(__always) mutating func bit(_ p: UnsafeMutablePointer<UInt16>) -> Int {
            normalize()
            let v = UInt32(p.pointee)
            let bound = (range >> 11) &* v
            if code < bound {
                range = bound
                p.pointee = UInt16(truncatingIfNeeded: v &+ (2048 &- v) >> 5)
                return 0
            }
            range &-= bound
            code &-= bound
            p.pointee = UInt16(truncatingIfNeeded: v &- v >> 5)
            return 1
        }
        @inline(__always) mutating func tree(_ p: UnsafeMutablePointer<UInt16>, _ bits: Int) -> Int {
            var m = 1
            for _ in 0..<bits { m = m << 1 | bit(p + m) }
            return m &- (1 << bits)
        }
        @inline(__always) mutating func reverseTree(_ p: UnsafeMutablePointer<UInt16>, _ bits: Int) -> Int {
            var m = 1, v = 0
            for i in 0..<bits {
                let b = bit(p + m)
                m = m << 1 | b
                v |= b << i
            }
            return v
        }
        @inline(__always) mutating func length(_ p: UnsafeMutablePointer<UInt16>, _ posState: Int) -> Int {
            if bit(p) == 0 { return tree(p + 2 + (posState << 3), 3) }
            if bit(p + 1) == 0 { return 8 + tree(p + 130 + (posState << 3), 3) }
            return 16 + tree(p + 258, 8)
        }
    }

    /// 解码直到窗口写到 `limit` 或遇到结束标记。
    package func decode(_ d: WindowDecoder, _ input: InputBuffer, limit: Int) throws {
        let win = d.win
        var wpos = d.wpos
        let startPos = wpos
        var rc = RC(range: range, code: code, ip: UnsafePointer(input.base + input.pos))
        var state = self.state
        var rep0 = self.rep0, rep1 = self.rep1, rep2 = self.rep2, rep3 = self.rep3
        var pending = self.pending
        let base = position &- wpos
        let probs = self.probs, lc = self.lc, lpMask = self.lpMask, pbMask = self.pbMask
        var safe = input.base + input.end - 32
        defer {
            input.pos = rc.ip - UnsafePointer(input.base)
            self.range = rc.range
            self.code = rc.code
            self.state = state
            self.rep0 = rep0; self.rep1 = rep1; self.rep2 = rep2; self.rep3 = rep3
            self.pending = pending
            position = position &+ (wpos - startPos)
            d.wpos = wpos
        }

        while wpos < limit {
            if pending > 0 {
                let n = min(pending, limit - wpos)
                try d.copyMatch(at: wpos, distance: rep0 + 1, count: n)
                wpos += n
                pending -= n
                continue
            }
            // 一个符号最多消费约 20 字节，补零区足够容纳读过头的部分。
            if rc.ip > UnsafePointer(safe) {
                input.pos = rc.ip - UnsafePointer(input.base)
                try input.need(32)
                rc.ip = UnsafePointer(input.base + input.pos)
                safe = input.eof ? input.base + input.pos : input.base + input.end - 32
            }

            let posState = (base &+ wpos) & pbMask
            if rc.bit(probs + Self.isMatch + state << 4 + posState) == 0 {
                // 字典重置后的第一个字节没有前文，即使窗口里还留着重置前的内容。
                let prev = base &+ wpos != 0 ? Int(win[wpos - 1]) : 0
                let ctx = ((base &+ wpos) & lpMask) << lc + prev >> (8 - lc)
                let p = probs + Self.literal + 0x300 * ctx
                var sym = 1
                if state >= 7 {
                    guard rep0 < wpos else { throw corrupted("匹配距离越界") }
                    var match = Int(win[wpos - rep0 - 1])
                    while sym < 0x100 {
                        match <<= 1
                        let mb = match & 0x100
                        let b = rc.bit(p + 0x100 + mb + sym)
                        sym = sym << 1 | b
                        if mb >> 8 != b { break }
                    }
                }
                while sym < 0x100 { sym = sym << 1 | rc.bit(p + sym) }
                win[wpos] = UInt8(truncatingIfNeeded: sym)
                wpos += 1
                state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6
                continue
            }

            if rc.bit(probs + Self.isRep + state) == 0 {
                rep3 = rep2; rep2 = rep1; rep1 = rep0
                let len = rc.length(probs + Self.lenCoder, posState)
                state = state < 7 ? 7 : 10
                let slot = rc.tree(probs + Self.posSlot + min(len, 3) << 6, 6)
                if slot < 4 {
                    rep0 = slot
                } else {
                    let nd = slot >> 1 - 1
                    var dist = (2 | slot & 1) << nd
                    if slot < 14 {
                        dist += rc.reverseTree(probs + Self.special + dist - slot, nd)
                    } else {
                        var r: UInt32 = 0
                        for _ in 0..<(nd - 4) {
                            rc.normalize()
                            rc.range >>= 1
                            // t 全 1 表示该位为 0。
                            rc.code = rc.code &- rc.range
                            let t = 0 &- (rc.code >> 31)
                            rc.code = rc.code &+ (rc.range & t)
                            r = r << 1 | (t &+ 1)
                        }
                        dist += Int(r) << 4
                        dist += rc.reverseTree(probs + Self.align, 4)
                        if dist == 0xFFFF_FFFF {
                            sawEndMarker = true
                            return
                        }
                    }
                    rep0 = dist
                }
                pending = len + 2
            } else {
                if rc.bit(probs + Self.isRepG0 + state) == 0 {
                    if rc.bit(probs + Self.isRep0Long + state << 4 + posState) == 0 {
                        state = state < 7 ? 9 : 11
                        pending = 1
                        continue
                    }
                } else {
                    let dist: Int
                    if rc.bit(probs + Self.isRepG1 + state) == 0 {
                        dist = rep1
                    } else {
                        if rc.bit(probs + Self.isRepG2 + state) == 0 {
                            dist = rep2
                        } else {
                            dist = rep3
                            rep3 = rep2
                        }
                        rep2 = rep1
                    }
                    rep1 = rep0
                    rep0 = dist
                }
                pending = rc.length(probs + Self.repLenCoder, posState) + 2
                state = state < 7 ? 8 : 11
            }
        }
    }
}

/// 原始 LZMA1 流。
package final class LZMASource: WindowDecoder {
    private let input: InputBuffer
    private let core = LZMACore(maxLcLp: 12)
    private var left: UInt64?
    private var started = false
    private let onEnd: ((InputBuffer, UInt64) throws -> Void)?
    private var total: UInt64 = 0

    /// - outputSize: 已知的输出长度；`nil` 表示以结束标记为准。
    /// - onEnd: 流结束后的回调，用于 LZIP 读取尾部。
    package init(
        _ input: InputBuffer, properties: UInt8, dictionary: UInt64, outputSize: UInt64?,
        onEnd: ((InputBuffer, UInt64) throws -> Void)? = nil
    ) throws {
        self.input = input
        left = outputSize
        self.onEnd = onEnd
        try super.init(dictionary: max(dictionary, 4096), outputSize: outputSize)
        try core.setProperties(properties)
        core.resetState()
    }

    package override func produce(limit: Int) throws {
        if !started {
            started = true
            try core.initRange(input)
        }
        var stop = limit
        if let left { stop = Int(min(UInt64(limit), UInt64(wpos) + left)) }
        let from = wpos
        if stop > wpos { try core.decode(self, input, limit: stop) }
        if input.overrun { throw ArchiveKitError.truncated }
        total += UInt64(wpos - from)
        if let l = left {
            left = l - UInt64(wpos - from)
            if core.sawEndMarker, left != 0 { throw ArchiveKitError.truncated }
        }
        if core.sawEndMarker || left == 0 {
            if core.pending > 0 { throw corrupted("LZMA 输出超长") }
            try core.normalize(input)
            finished = true
            try onEnd?(input, total)
        }
    }
}

/// LZMA2 流。
package final class LZMA2Source: WindowDecoder {
    private let input: InputBuffer
    private let core = LZMACore(maxLcLp: 4)
    private var needDictReset = true
    private var needProps = true
    private var chunkLeft = 0
    private var packedEnd: UInt64 = 0
    private var stored = false

    package init(_ input: InputBuffer, dictionaryCode: UInt8, outputSize: UInt64? = nil) throws {
        self.input = input
        guard dictionaryCode <= 40 else { throw corrupted("LZMA2 参数") }
        let c = UInt64(dictionaryCode)
        let dict: UInt64 = c == 40 ? 0xFFFF_FFFF : (2 | (c & 1)) << (c / 2 + 11)
        try super.init(dictionary: dict, outputSize: outputSize)
    }

    private func nextChunk() throws {
        let control = try input.byte()
        if control == 0 { finished = true; return }
        if control >= 0xE0 || control == 1 {
            needDictReset = false
            core.position = 0
            if control == 1 { needProps = true }
        } else if needDictReset {
            throw corrupted("LZMA2 数据流")
        }
        if control >= 0x80 {
            chunkLeft = Int(control & 0x1F) << 16
            chunkLeft += Int(try input.byte()) << 8
            chunkLeft += Int(try input.byte()) + 1
            var packed = Int(try input.byte()) << 8
            packed += Int(try input.byte()) + 1
            if control >= 0xC0 {
                try core.setProperties(try input.byte())
                needProps = false
            } else if needProps {
                throw corrupted("LZMA2 数据流")
            }
            if control >= 0xA0 { core.resetState() }
            packedEnd = input.consumed + UInt64(packed)
            try core.initRange(input)
            stored = false
        } else {
            guard control <= 2 else { throw corrupted("LZMA2 控制字节") }
            chunkLeft = Int(try input.byte()) << 8
            chunkLeft += Int(try input.byte()) + 1
            stored = true
        }
    }

    package override func produce(limit: Int) throws {
        while wpos < limit {
            if chunkLeft == 0 {
                try nextChunk()
                if finished { return }
            }
            let stop = min(limit, wpos + chunkLeft), from = wpos
            if stored {
                try input.readExactly(win + wpos, stop - wpos)
                wpos = stop
                core.position += stop - from
            } else {
                try core.decode(self, input, limit: stop)
                if core.sawEndMarker { throw corrupted("LZMA2 数据流") }
            }
            chunkLeft -= wpos - from
            if chunkLeft == 0, !stored {
                try core.normalize(input)
                guard core.pending == 0, core.isRangeFinished, input.consumed == packedEnd else {
                    throw corrupted("LZMA2 块长度")
                }
            }
        }
    }
}
