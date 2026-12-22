import EAKCore
import Foundation

/// RAR 2.9–4.x 的解压算法：LZ + Huffman 与 PPMd 变体 H 交替，附带虚拟机过滤器。
/// 过滤器只支持 WinRAR 实际使用的六个标准程序，按指纹识别。
package final class RAR3Decoder: RARDecoder {
    private static let lengthBase: [Int] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224,
    ]
    private static let lengthBits: [Int] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
    ]
    private static let distBits: [Int] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15,
    ] + [Int](repeating: 16, count: 14) + [Int](repeating: 18, count: 12)
    private static let distBase: [Int] = distBits.reduce(into: ([Int](), 0)) { r, b in
        r.0.append(r.1)
        r.1 += 1 << b
    }.0
    private static let shortBase: [Int] = [0, 4, 8, 16, 32, 64, 128, 192]
    private static let shortBits: [Int] = [2, 2, 3, 4, 5, 6, 6, 6]

    private struct Program {
        var kind: Standard
        var lastLength = 0
    }
    private enum Standard { case e8, e8e9, itanium, rgb, audio, delta }

    private var input = InputBuffer(EmptySource())
    private var br = BitReaderMSB(InputBuffer(EmptySource()))
    private var size: UInt64 = 0
    private let main = HuffmanDecoder(capacity: 299)
    private let dist = HuffmanDecoder(capacity: 60)
    private let low = HuffmanDecoder(capacity: 17)
    private let len = HuffmanDecoder(capacity: 28)
    private var lengths = [UInt8](repeating: 0, count: 404)
    private var tablesRead = false
    private var old: (Int, Int, Int, Int) = (0, 0, 0, 0)
    private var lastDist = 0
    private var lastLength = 0
    private var lowDist = 0
    private var lowRepeat = 0

    private var model: PPMd7Model?
    private var modelSize = 0
    private var rc: PPMdRangeDecoder?
    private var ppmReady = false
    private var escape = 2

    private var programs: [Program] = []
    private var lastProgram = 0

    package init() throws { try super.init(dictionary: 4 << 20) }

    override func reset(_ input: InputBuffer, size: UInt64, solid: Bool) throws {
        self.input = input
        self.size = size
        br = BitReaderMSB(input)
        rc = nil
        if !solid {
            tablesRead = false
            for i in 0..<404 { lengths[i] = 0 }
            old = (0, 0, 0, 0)
            lastDist = 0
            lastLength = 0
            escape = 2
            ppmReady = false
            programs = []
            lastProgram = 0
        }
        if size == 0 { finished = true; return }
        if !tablesRead { try readTables() }
    }

    private func readTables() throws {
        if let r = rc {
            // 从 PPMd 块返回位流，先交还尚未消费的字节。
            br = BitReaderMSB(input, leading: r.remainder)
            rc = nil
        }
        br.align()
        try br.fill()
        if br.take(1) == 1 {
            tablesRead = false
            try startPPM()
            return
        }
        lowDist = 0
        lowRepeat = 0
        if br.take(1) == 0 { for i in 0..<404 { lengths[i] = 0 } }
        try lengths.withUnsafeMutableBufferPointer { b in
            try readRARLengths(&br, into: b, accumulate: true)
            try main.build(.init(rebasing: b[0..<299]))
            try dist.build(.init(rebasing: b[299..<359]))
            try low.build(.init(rebasing: b[359..<376]))
            try len.build(.init(rebasing: b[376..<404]))
        }
        tablesRead = true
    }

    private func startPPM() throws {
        let flags = br.take(7)
        if flags & 0x20 != 0 { modelSize = (Int(try br.alignedByte()) + 1) << 20 }
        if flags & 0x40 != 0 { escape = Int(try br.alignedByte()) }
        rc = try PPMdRangeDecoder(input, carryless: true, leading: br.unreadBytes())
        if flags & 0x20 != 0 {
            var order = flags & 0x1F + 1
            if order > 16 { order = 16 + (order - 16) * 3 }
            guard order > 1 else { throw corrupted("RAR PPMd 参数") }
            if model == nil || Int(model!.size) != modelSize { model = try PPMd7Model(size: modelSize) }
            model!.start(order: order)
            ppmReady = true
        } else if !ppmReady {
            throw corrupted("RAR PPMd 参数")
        }
    }

    // MARK: 过滤器

    private func readFilter(_ next: () throws -> UInt8) throws {
        let flags = Int(try next())
        var n = flags & 7 + 1
        if n == 7 { n = Int(try next()) + 7 } else if n == 8 { n = Int(try next()) << 8; n += Int(try next()) }
        guard n > 0 else { throw corrupted("RAR 过滤器") }
        var code: [UInt8] = []
        code.reserveCapacity(n)
        for _ in 0..<n { code.append(try next()) }
        var r = VMReader(code)

        var index = lastProgram
        if flags & 0x80 != 0 {
            index = Int(try r.number())
            if index == 0 { programs = []; filters = [] } else { index -= 1 }
            guard index <= programs.count else { throw corrupted("RAR 过滤器") }
            lastProgram = index
        }
        var start = position + UInt64(try r.number())
        if flags & 0x40 != 0 { start += 258 }
        let isNew = index == programs.count
        var length = isNew ? 0 : programs[index].lastLength
        if flags & 0x20 != 0 { length = Int(try r.number()) }
        var regs = [UInt32](repeating: 0, count: 7)
        if flags & 0x10 != 0 {
            let mask = try r.bits(7)
            for i in 0..<7 where mask >> UInt32(i) & 1 != 0 { regs[i] = try r.number() }
        }
        if isNew {
            let size = Int(try r.number())
            guard size > 0, size < 0x10000, programs.count < 1024 else { throw corrupted("RAR 过滤器") }
            var code: [UInt8] = []
            for _ in 0..<size { code.append(UInt8(try r.bits(8))) }
            programs.append(Program(kind: try Self.identify(code)))
        }
        programs[index].lastLength = length
        guard length <= 0x40000 else { throw corrupted("RAR 过滤器") }

        let channels = Int(regs[0])
        let kind: FilterKind
        switch programs[index].kind {
        case .e8: kind = .e8(e9: false, modulo: false)
        case .e8e9: kind = .e8(e9: true, modulo: false)
        case .itanium: kind = .itanium
        case .rgb:
            guard channels >= 0, channels <= length, regs[1] <= 2 else { throw corrupted("RAR 过滤器") }
            kind = .rgb(width: channels, offset: Int(regs[1]))
        case .audio, .delta:
            guard (1...1024).contains(channels) else { throw corrupted("RAR 过滤器") }
            kind = programs[index].kind == .audio ? .audio(channels: channels) : .delta(channels: channels)
        }
        try addFilter(Filter(start: start, length: length, kind: kind))
    }

    private static func identify(_ code: [UInt8]) throws -> Standard {
        guard code.dropFirst().reduce(0, ^) == code[0] else { throw corrupted("RAR 过滤器") }
        switch (code.count, Checksum.crc32(code)) {
        case (53, 0xAD57_6887): return .e8
        case (57, 0x3CD7_E57E): return .e8e9
        case (120, 0x3769_893F): return .itanium
        case (149, 0x1C2C_5DC8): return .rgb
        case (216, 0xBC85_E701): return .audio
        case (29, 0x0E06_077D): return .delta
        default: throw ArchiveKitError.unsupported("自定义 RAR 虚拟机过滤器")
        }
    }

    private struct VMReader {
        let data: [UInt8]
        var pos = 0
        init(_ d: [UInt8]) { data = d }
        mutating func bits(_ n: Int) throws -> UInt32 {
            guard pos + n <= data.count * 8 else { throw corrupted("RAR 过滤器") }
            var v: UInt32 = 0
            for _ in 0..<n {
                v = v << 1 | UInt32(data[pos >> 3] >> UInt8(7 - (pos & 7)) & 1)
                pos += 1
            }
            return v
        }
        mutating func number() throws -> UInt32 {
            switch try bits(2) {
            case 0: return try bits(4)
            case 1:
                let v = try bits(8)
                return v >= 16 ? v : 0xFFFF_FF00 | v << 4 | (try bits(4))
            case 2: return try bits(16)
            default: return try bits(32)
            }
        }
    }

    // MARK: 主循环

    override func produce(limit: Int) throws {
        while wpos < limit, !finished {
            if rc != nil { try producePPM(limit: limit) } else { try produceLZ(limit: limit) }
        }
    }

    private func producePPM(limit: Int) throws {
        guard let model, var r = rc else { throw corrupted("RAR PPMd") }
        func char() throws -> Int {
            let c = try model.decode(&r)
            guard c >= 0 else { throw corrupted("RAR PPMd 数据") }
            return c
        }
        while wpos < limit {
            let c = try char()
            if c == escape {
                switch try char() {
                case 0:
                    rc = r
                    try readTables()
                    return
                case 2:
                    finished = true
                    rc = r
                    return
                case 3:
                    try readFilter { UInt8(try char()) }
                    continue
                case 4:
                    var d = 0
                    for _ in 0..<3 { d = d << 8 | (try char()) }
                    let n = try char()
                    try copyMatch(distance: UInt64(d + 2), count: n + 32)
                    continue
                case 5:
                    try copyMatch(distance: 1, count: try char() + 4)
                    continue
                default: break
                }
            }
            win[wpos] = UInt8(c)
            wpos += 1
        }
        rc = r
    }

    private func produceLZ(limit: Int) throws {
        var b = br
        defer { if rc == nil { br = b } }
        while wpos < limit {
            try b.fill()
            let s = try main.decode(&b)
            if b.overrun {
                // 没有结束标记的数据以输入耗尽为结束。
                if fileOutput >= size { finished = true; return }
                throw ArchiveKitError.truncated
            }
            if s < 256 {
                win[wpos] = UInt8(s)
                wpos += 1
                continue
            }
            if s >= 271 {
                var n = Self.lengthBase[s - 271] + 3
                n += try b.get(Self.lengthBits[s - 271])
                try b.fill()
                let slot = try dist.decode(&b), bits = Self.distBits[slot]
                var d = Self.distBase[slot] + 1
                if slot > 9 {
                    if bits > 4 { d += try b.get(bits - 4) << 4 }
                    if lowRepeat > 0 {
                        lowRepeat -= 1
                        d += lowDist
                    } else {
                        try b.fill()
                        let l = try low.decode(&b)
                        if l == 16 {
                            lowRepeat = 15
                            d += lowDist
                        } else {
                            d += l
                            lowDist = l
                        }
                    }
                } else {
                    d += try b.get(bits)
                }
                if d >= 0x2000 { n += 1; if d >= 0x40000 { n += 1 } }
                old = (d, old.0, old.1, old.2)
                lastDist = d
                lastLength = n
                try copyMatch(distance: UInt64(d), count: n)
                continue
            }
            switch s {
            case 256:
                // 1：同一文件换新码表；01：文件结束且下个文件换新码表；00：文件结束并沿用码表。
                if b.take(1) == 1 {
                    br = b
                    try readTables()
                    if rc != nil { return }
                    b = br
                } else {
                    tablesRead = b.take(1) == 0
                    finished = true
                    return
                }
            case 257:
                try readFilter { UInt8(try b.get(8)) }
            case 258:
                if lastLength != 0 { try copyMatch(distance: UInt64(lastDist), count: lastLength) }
            case 259...262:
                let d: Int
                switch s {
                case 259: d = old.0
                case 260: d = old.1; old = (d, old.0, old.2, old.3)
                case 261: d = old.2; old = (d, old.0, old.1, old.3)
                default: d = old.3; old = (d, old.0, old.1, old.2)
                }
                try b.fill()
                let l = try len.decode(&b)
                lastLength = Self.lengthBase[l] + 2 + (try b.get(Self.lengthBits[l]))
                lastDist = d
                try copyMatch(distance: UInt64(d), count: lastLength)
            default:
                let d = Self.shortBase[s - 263] + 1 + (try b.get(Self.shortBits[s - 263]))
                old = (d, old.0, old.1, old.2)
                lastDist = d
                lastLength = 2
                try copyMatch(distance: UInt64(d), count: 2)
            }
        }
    }
}
