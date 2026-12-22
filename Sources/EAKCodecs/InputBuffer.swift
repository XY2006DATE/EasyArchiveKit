import EAKCore
import Foundation

/// 解码器的输入缓冲。流结束后末尾补 `pad` 个零字节，
/// 热循环可以每个符号只检查一次边界，再用 `overrun` 判断是否读过头。
package final class InputBuffer {
    package static let capacity = 1 << 16
    package static let pad = 64

    package let src: any ByteSource
    package let base: UnsafeMutablePointer<UInt8>
    package var pos = 0
    package private(set) var end = 0
    package private(set) var eof = false
    /// 已从缓冲区移出的字节数。
    private var discarded: UInt64 = 0

    package init(_ src: any ByteSource) {
        self.src = src
        base = .allocate(capacity: Self.capacity + Self.pad)
        base.initialize(repeating: 0, count: Self.capacity + Self.pad)
    }

    deinit { base.deallocate() }

    /// 已消费的输入字节数。
    package var consumed: UInt64 { discarded + UInt64(pos) }
    package var overrun: Bool { pos > end }

    package func refill() throws {
        guard !eof else { return }
        let rest = max(0, end - pos)
        if pos > 0 {
            if rest > 0 { memmove(base, base + pos, rest) }
            discarded += UInt64(end - rest)
            pos = 0
            end = rest
        }
        while end < Self.capacity {
            let n = try src.read(base + end, Self.capacity - end)
            if n == 0 {
                eof = true
                memset(base + end, 0, Self.pad)
                return
            }
            end += n
            if end >= 4096 { return }
        }
    }

    /// 保证从 `pos` 起有 `n`（≤ pad）字节可以安全访问；真实数据可能更少。
    @inline(__always) package func need(_ n: Int) throws {
        if end - pos < n {
            while !eof && end - pos < n { try refill() }
            if pos > end { throw ArchiveKitError.truncated }
        }
    }

    @inline(__always) package func byte() throws -> UInt8 {
        if pos >= end {
            try refill()
            if pos >= end { throw ArchiveKitError.truncated }
        }
        let b = base[pos]
        pos += 1
        return b
    }

    /// 是否还有数据。
    package func atEnd() throws -> Bool {
        if pos < end { return false }
        try refill()
        return pos >= end
    }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        if pos >= end {
            try refill()
            if pos >= end { return 0 }
        }
        let n = min(count, end - pos)
        dst.update(from: base + pos, count: n)
        pos += n
        return n
    }

    package func readExactly(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws {
        var done = 0
        while done < count {
            let n = try read(dst + done, count - done)
            if n == 0 { throw ArchiveKitError.truncated }
            done += n
        }
    }

    package func bytes(_ count: Int) throws -> [UInt8] {
        guard count > 0 else { return [] }
        var out = [UInt8](repeating: 0, count: count)
        try out.withUnsafeMutableBufferPointer { try readExactly($0.baseAddress!, count) }
        return out
    }

    package func skip(_ count: Int) throws {
        var left = count
        while left > 0 {
            if pos >= end {
                try refill()
                if pos >= end { throw ArchiveKitError.truncated }
            }
            let n = min(left, end - pos)
            pos += n
            left -= n
        }
    }

    package func le16() throws -> UInt32 { UInt32(try byte()) | UInt32(try byte()) << 8 }
    package func le32() throws -> UInt32 { try le16() | le16() << 16 }
    package func le64() throws -> UInt64 { UInt64(try le32()) | UInt64(try le32()) << 32 }
}

/// 把 `InputBuffer` 的剩余内容重新当作字节流。
package final class BufferedSource: ByteSource {
    package let input: InputBuffer
    package init(_ input: InputBuffer) { self.input = input }
    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        try input.read(dst, count)
    }
}

/// 高位在前的位读取器（BZip2、RAR、LZH）。`bits` 左对齐。
package struct BitReaderMSB {
    package let input: InputBuffer
    package private(set) var bits: UInt64 = 0
    package private(set) var count = 0
    private var padding = 0

    package init(_ input: InputBuffer) { self.input = input }

    /// 接续字节流：`leading` 是左对齐的前置字节及其数量。
    package init(_ input: InputBuffer, leading: (UInt64, Int)) {
        self.input = input
        bits = leading.0
        count = leading.1 * 8
    }

    /// 取走对齐后已缓冲的全部字节，用于切换到字节流。补齐的零字节不计入。
    package mutating func unreadBytes() -> (UInt64, Int) {
        align()
        let n = max(0, count / 8 - padding)
        let r = (n == 0 ? 0 : bits & ~0 << UInt64(64 - n * 8), n)
        bits = 0
        count = 0
        return r
    }

    /// 保证至少 48 位可用；输入结束后以零补齐，补得过多则视为截断。
    @inline(__always) package mutating func fill() throws {
        if count >= 48 { return }
        let p = input.pos
        if input.end - p >= 8 {
            let v = UInt64(bigEndian: UnsafeRawPointer(input.base + p).loadUnaligned(as: UInt64.self))
            bits |= v >> UInt64(count)
            let take = (63 - count) >> 3
            input.pos = p + take
            count += take << 3
            // 未计入 count 的低位必须清零，否则下次填充会重复叠加。
            bits &= ~0 << UInt64(64 - count)
        } else {
            try slowFill()
        }
    }

    @inline(never) private mutating func slowFill() throws {
        while count <= 56 {
            var b: UInt8 = 0
            if try input.atEnd() {
                padding += 1
                if padding > 16 { throw ArchiveKitError.truncated }
            } else {
                b = input.base[input.pos]
                input.pos += 1
            }
            bits |= UInt64(b) << UInt64(56 - count)
            count += 8
        }
    }

    @inline(__always) package mutating func consume(_ n: Int) {
        bits <<= UInt64(n)
        count -= n
    }

    /// 取 n 位（1...32），调用方需已 `fill`。
    @inline(__always) package mutating func take(_ n: Int) -> Int {
        let v = Int(truncatingIfNeeded: bits >> UInt64(64 - n))
        consume(n)
        return v
    }

    /// 取 n 位（0...32），自动填充。
    @inline(__always) package mutating func get(_ n: Int) throws -> Int {
        if n == 0 { return 0 }
        try fill()
        return take(n)
    }

    package mutating func align() { consume(count & 7) }

    /// 已消费的位数是否超过真实输入。
    package var overrun: Bool { padding * 8 > count }

    /// 已消费的位数（相对输入起点）。
    package var bitPosition: Int64 { (Int64(input.consumed) + Int64(padding)) * 8 - Int64(count) }

    /// 对齐后取一个字节，用于从位流切换到字节流。
    package mutating func alignedByte() throws -> UInt8 {
        if count < 8 { try fill() }
        let v = UInt8(truncatingIfNeeded: bits >> 56)
        consume(8)
        if overrun { throw ArchiveKitError.truncated }
        return v
    }
}
