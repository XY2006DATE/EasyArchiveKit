import EAKCore
import Foundation

/// RAR 解码器的公共部分：跨文件共享的窗口，以及窗口与输出之间的过滤器。
///
/// 过滤器只改变输出，窗口中保留的是过滤前的数据，因此不能直接用 `WindowDecoder`。
/// 对固实归档，同一个实例依次调用 `begin` 处理每个文件。
package class RARDecoder: ByteSource {
    enum FilterKind {
        case delta(channels: Int)
        case e8(e9: Bool, modulo: Bool)
        case arm
        case itanium
        case rgb(width: Int, offset: Int)
        case audio(channels: Int)
    }

    struct Filter {
        var start: UInt64
        var length: Int
        var kind: FilterKind
    }

    /// 单个匹配的最大长度，`produce` 可以越过 limit 至多这么多。
    static let matchMargin = 8192

    final let win: UnsafeMutablePointer<UInt8>
    private let capacity: Int
    private let keep: Int
    final var wpos = 0
    private var rpos = 0
    /// `win[0]` 对应的绝对位置。
    private var base: UInt64 = 0
    private var fileStart: UInt64 = 0
    final var finished = true
    final var filters: [Filter] = []
    private var filtered: [UInt8] = []
    private var filteredPos = 0

    init(dictionary: UInt64) throws {
        guard dictionary <= DecoderLimits.maxDictionary else {
            throw ArchiveKitError.limitExceeded("字典大小 \(dictionary >> 20) MB")
        }
        keep = Int(dictionary)
        capacity = keep + max(12 << 20, keep / 4)
        guard let p = malloc(capacity) else { throw ArchiveKitError.limitExceeded("内存不足") }
        win = p.assumingMemoryBound(to: UInt8.self)
    }

    deinit { free(win) }

    final var position: UInt64 { base + UInt64(wpos) }
    final var fileOutput: UInt64 { position - fileStart }

    /// 开始解码下一个文件。`solid` 时延续之前的窗口与编码状态。
    package final func begin(_ src: any ByteSource, size: UInt64, solid: Bool) throws {
        if !solid {
            base += UInt64(wpos)
            wpos = 0
        }
        rpos = wpos
        fileStart = position
        filters.removeAll()
        filtered = []
        filteredPos = 0
        finished = false
        try reset(InputBuffer(src), size: size, solid: solid)
    }

    func reset(_ input: InputBuffer, size: UInt64, solid: Bool) throws { fatalError("子类必须实现") }
    /// 写入窗口直到 `limit`（可越过至多 `matchMargin`），或设置 `finished`。
    func produce(limit: Int) throws { fatalError("子类必须实现") }

    final func addFilter(_ f: Filter) throws {
        guard f.length >= 0, f.length <= 0x40_0000, filters.count < 8192,
              f.start >= base + UInt64(rpos), f.start - position <= UInt64(keep) + 0x40_0000
        else { throw corrupted("RAR 过滤器") }
        if f.length > 0 { filters.append(f) }
    }

    @inline(__always) final func copyMatch(distance: UInt64, count n: Int) throws {
        guard distance > 0, distance <= UInt64(wpos) else { throw corrupted("匹配距离越界") }
        let dist = Int(distance), d = win + wpos
        if dist >= n {
            memcpy(d, d - dist, n)
        } else {
            for i in 0..<n { d[i] = d[i - dist] }
        }
        wpos += n
    }

    package final func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        while true {
            if filteredPos < filtered.count {
                let n = min(count, filtered.count - filteredPos)
                filtered.withUnsafeBufferPointer { dst.update(from: $0.baseAddress! + filteredPos, count: n) }
                filteredPos += n
                return n
            }
            var limit = wpos
            if let f = filters.first {
                let start = f.start - base
                if start <= UInt64(rpos) {
                    if rpos + f.length <= wpos {
                        runFilters()
                        continue
                    }
                    limit = rpos
                    if finished { throw corrupted("RAR 过滤器越过文件末尾") }
                } else {
                    limit = Int(min(UInt64(wpos), start))
                }
            }
            if rpos < limit {
                let n = min(count, limit - rpos)
                dst.update(from: win + rpos, count: n)
                rpos += n
                return n
            }
            if finished { return 0 }
            try Task.checkCancellation()
            if capacity - wpos < DecoderLimits.chunk + Self.matchMargin {
                let n = min(wpos, max(keep, wpos - rpos)), shift = wpos - n
                memmove(win, win + shift, n)
                base += UInt64(shift)
                wpos = n
                rpos -= shift
            }
            try produce(limit: wpos + DecoderLimits.chunk)
        }
    }

    /// 执行队首过滤器；起点与长度都相同的后续过滤器作用在前一个的结果上。
    private func runFilters() {
        let first = filters[0]
        var data = Array(UnsafeBufferPointer(start: win + rpos, count: first.length))
        let offset = UInt32(truncatingIfNeeded: base + UInt64(rpos) - fileStart)
        while let f = filters.first, f.start == first.start, f.length == first.length {
            RARFilters.apply(f.kind, &data, fileOffset: offset)
            filters.removeFirst()
        }
        rpos += first.length
        filtered = data
        filteredPos = 0
        // 起点落在已处理区间内的过滤器无效，丢弃以免停滞。
        filters.removeAll { $0.start < base + UInt64(rpos) }
    }
}

enum RARFilters {
    static func apply(_ kind: RARDecoder.FilterKind, _ d: inout [UInt8], fileOffset: UInt32) {
        switch kind {
        case .delta(let ch): d = delta(d, ch)
        case .e8(let e9, let modulo): x86(&d, fileOffset, e9, modulo)
        case .arm: arm(&d, fileOffset)
        case .itanium: itanium(&d, fileOffset)
        case .rgb(let w, let o): d = rgb(d, w, o)
        case .audio(let ch): d = audio(d, ch)
        }
    }

    private static func delta(_ s: [UInt8], _ channels: Int) -> [UInt8] {
        var out = s, i = 0
        for c in 0..<channels {
            var prev: UInt8 = 0
            for p in stride(from: c, to: s.count, by: channels) {
                prev = prev &- s[i]
                out[p] = prev
                i += 1
            }
        }
        return out
    }

    private static func x86(_ d: inout [UInt8], _ offset: UInt32, _ e9: Bool, _ modulo: Bool) {
        let fileSize: UInt32 = 0x100_0000
        d.withUnsafeMutableBytes { p in
            var i = 0
            while i + 4 < p.count {
                let b = p[i]
                i += 1
                guard b == 0xE8 || (e9 && b == 0xE9) else { continue }
                var pos = offset &+ UInt32(i)
                if modulo { pos %= fileSize }
                let a = UInt32(littleEndian: p.loadUnaligned(fromByteOffset: i, as: UInt32.self))
                if a & 0x8000_0000 != 0 {
                    if (a &+ pos) & 0x8000_0000 == 0 {
                        p.storeBytes(of: (a &+ fileSize).littleEndian, toByteOffset: i, as: UInt32.self)
                    }
                } else if a < fileSize {
                    p.storeBytes(of: (a &- pos).littleEndian, toByteOffset: i, as: UInt32.self)
                }
                i += 4
            }
        }
    }

    private static func arm(_ d: inout [UInt8], _ offset: UInt32) {
        var i = 0
        while i + 3 < d.count {
            if d[i + 3] == 0xEB {
                var v = UInt32(d[i]) | UInt32(d[i + 1]) << 8 | UInt32(d[i + 2]) << 16
                v = v &- (offset &+ UInt32(i)) / 4
                d[i] = UInt8(truncatingIfNeeded: v)
                d[i + 1] = UInt8(truncatingIfNeeded: v >> 8)
                d[i + 2] = UInt8(truncatingIfNeeded: v >> 16)
            }
            i += 4
        }
    }

    private static func itanium(_ d: inout [UInt8], _ offset: UInt32) {
        let masks: [UInt8] = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0]
        var bundle = offset >> 4, at = 0
        while at + 21 < d.count {
            let t = Int(d[at] & 0x1F) - 0x10
            if t >= 0 {
                for slot in 0..<3 where masks[t] >> UInt8(slot) & 1 != 0 {
                    let bit = slot * 41 + 5
                    if bits(d, at, bit + 37, 4) == 5 {
                        let v = bits(d, at, bit + 13, 20) &- bundle
                        for k in 0..<20 {
                            let b = bit + 13 + k, m = UInt8(1) << UInt8(b & 7)
                            if v >> UInt32(k) & 1 != 0 { d[at + b >> 3] |= m } else { d[at + b >> 3] &= ~m }
                        }
                    }
                }
            }
            at += 16
            bundle = bundle &+ 1
        }
    }

    private static func bits(_ d: [UInt8], _ at: Int, _ pos: Int, _ n: Int) -> UInt32 {
        (0..<n).reduce(0) { $0 | UInt32(d[at + (pos + $1) >> 3] >> UInt8((pos + $1) & 7) & 1) << UInt32($1) }
    }

    private static func rgb(_ s: [UInt8], _ width: Int, _ posR: Int) -> [UInt8] {
        var out = s, i = 0
        for c in 0..<3 {
            var prev = 0
            for p in stride(from: c, to: s.count, by: 3) {
                if p >= width, width > 3 {
                    let up = Int(out[p - width + 3]), upLeft = Int(out[p - width])
                    let predicted = prev + up - upLeft
                    let pa = abs(predicted - prev), pb = abs(predicted - up), pc = abs(predicted - upLeft)
                    if pa > pb || pa > pc { prev = pb <= pc ? up : upLeft }
                }
                prev = (prev - Int(s[i])) & 0xFF
                out[p] = UInt8(prev)
                i += 1
            }
        }
        for p in stride(from: posR, to: max(posR, s.count - 2), by: 3) {
            out[p] = out[p] &+ out[p + 1]
            out[p + 2] = out[p + 2] &+ out[p + 1]
        }
        return out
    }

    private static func audio(_ s: [UInt8], _ channels: Int) -> [UInt8] {
        var out = s, i = 0
        for c in 0..<channels {
            var last = 0, lastDelta = 0
            var d1 = 0, d2 = 0, d3 = 0, k1 = 0, k2 = 0, k3 = 0
            var diff = [Int](repeating: 0, count: 7)
            var n = 0
            for p in stride(from: c, to: s.count, by: channels) {
                d3 = d2
                d2 = lastDelta - d1
                d1 = lastDelta
                let predicted = (8 * last + k1 * d1 + k2 * d2 + k3 * d3) >> 3 & 0xFF
                let cur = Int(s[i])
                i += 1
                let v = (predicted - cur) & 0xFF
                out[p] = UInt8(v)
                lastDelta = Int(Int8(truncatingIfNeeded: v - last))
                last = v
                let e = Int(Int8(truncatingIfNeeded: cur)) << 3
                diff[0] += abs(e)
                diff[1] += abs(e - d1); diff[2] += abs(e + d1)
                diff[3] += abs(e - d2); diff[4] += abs(e + d2)
                diff[5] += abs(e - d3); diff[6] += abs(e + d3)
                if n & 0x1F == 0 {
                    var best = 0
                    for k in 1..<7 where diff[k] < diff[best] { best = k }
                    for k in 0..<7 { diff[k] = 0 }
                    switch best {
                    case 1: if k1 >= -16 { k1 -= 1 }
                    case 2: if k1 < 16 { k1 += 1 }
                    case 3: if k2 >= -16 { k2 -= 1 }
                    case 4: if k2 < 16 { k2 += 1 }
                    case 5: if k3 >= -16 { k3 -= 1 }
                    case 6: if k3 < 16 { k3 += 1 }
                    default: break
                    }
                }
                n += 1
            }
        }
        return out
    }
}

/// RAR3 与 RAR5 共用的码长表读取。
func readRARLengths(_ br: inout BitReaderMSB, into lengths: UnsafeMutableBufferPointer<UInt8>, accumulate: Bool) throws {
    var pre = [UInt8](repeating: 0, count: 20)
    var i = 0
    while i < 20 {
        let n = try br.get(4)
        if n == 15 {
            let z = try br.get(4)
            if z != 0 { i += z + 2; continue }
        }
        pre[i] = UInt8(n)
        i += 1
    }
    let h = HuffmanDecoder(capacity: 20)
    try h.build(pre)
    i = 0
    while i < lengths.count {
        try br.fill()
        let s = try h.decode(&br)
        if s < 16 {
            lengths[i] = accumulate ? (lengths[i] &+ UInt8(s)) & 15 : UInt8(s)
            i += 1
            continue
        }
        let n = s & 1 == 0 ? br.take(3) + 3 : br.take(7) + 11
        var v: UInt8 = 0
        if s < 18 {
            guard i > 0 else { throw corrupted("RAR 码表") }
            v = lengths[i - 1]
        }
        for _ in 0..<n where i < lengths.count { lengths[i] = v; i += 1 }
    }
    if br.overrun { throw ArchiveKitError.truncated }
}
