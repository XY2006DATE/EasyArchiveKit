import EAKCore

/// 高位在前的规范 Huffman 解码表：短码查表，长码逐长度比较。
package final class HuffmanDecoder {
    private static let fastBits = 10
    package static let maxBits = 20

    private let fast: UnsafeMutablePointer<UInt32>
    private let symbols: UnsafeMutablePointer<UInt16>
    /// limit[len]：长度 ≤ len 的码字上界，左对齐到 32 位。
    private let limit: UnsafeMutablePointer<UInt64>
    private let first: UnsafeMutablePointer<Int>
    private let capacity: Int
    private var maxLength = 0

    package init(capacity: Int) {
        self.capacity = capacity
        fast = .allocate(capacity: 1 << Self.fastBits)
        fast.initialize(repeating: 0, count: 1 << Self.fastBits)
        symbols = .allocate(capacity: capacity)
        symbols.initialize(repeating: 0, count: capacity)
        limit = .allocate(capacity: Self.maxBits + 1)
        limit.initialize(repeating: 0, count: Self.maxBits + 1)
        first = .allocate(capacity: Self.maxBits + 1)
        first.initialize(repeating: 0, count: Self.maxBits + 1)
    }

    deinit {
        fast.deallocate(); symbols.deallocate(); limit.deallocate(); first.deallocate()
    }

    /// 由码长构建。允许不完整的码表（遇到未定义码字时报错），拒绝超额码表。
    package func build(_ lengths: UnsafeBufferPointer<UInt8>) throws {
        precondition(lengths.count <= capacity)
        var counts = [Int](repeating: 0, count: Self.maxBits + 1)
        for l in lengths {
            guard l <= Self.maxBits else { throw corrupted("Huffman 码长") }
            counts[Int(l)] += 1
        }
        counts[0] = 0
        maxLength = counts.lastIndex { $0 > 0 } ?? 0
        var offsets = [Int](repeating: 0, count: Self.maxBits + 2)
        var code = 0, index = 0
        for len in 1...Self.maxBits {
            code <<= 1
            offsets[len] = index
            first[len] = index - code
            code += counts[len]
            index += counts[len]
            guard code <= 1 << len else { throw corrupted("Huffman 码表") }
            limit[len] = UInt64(code) << UInt64(32 - len)
        }
        fast.update(repeating: 0, count: 1 << Self.fastBits)
        for (sym, l) in lengths.enumerated() where l > 0 {
            let len = Int(l), at = offsets[len]
            offsets[len] += 1
            symbols[at] = UInt16(sym)
            if len <= Self.fastBits {
                let c = at - first[len], shift = Self.fastBits - len
                (fast + (c << shift)).update(repeating: UInt32(sym) << 8 | UInt32(len), count: 1 << shift)
            }
        }
    }

    package func build(_ lengths: [UInt8]) throws {
        try lengths.withUnsafeBufferPointer { try build($0) }
    }

    package var isEmpty: Bool { maxLength == 0 }

    /// 解出一个符号；`br` 需至少有 `maxBits` 位可用。
    @inline(__always) package func decode(_ br: inout BitReaderMSB) throws -> Int {
        let (sym, len) = try lookup(UInt32(truncatingIfNeeded: br.bits >> 32))
        br.consume(len)
        return sym
    }

    /// `v` 为左对齐的 32 位预览，返回符号与码长。
    @inline(__always) package func lookup(_ v: UInt32) throws -> (Int, Int) {
        let e = fast[Int(v >> UInt32(32 - Self.fastBits))]
        if e != 0 { return (Int(e >> 8), Int(e & 0xFF)) }
        return try slow(v)
    }

    @inline(never) private func slow(_ v: UInt32) throws -> (Int, Int) {
        var len = Self.fastBits + 1
        while len <= maxLength {
            if UInt64(v) < limit[len] { return (Int(symbols[first[len] + Int(v >> UInt32(32 - len))]), len) }
            len += 1
        }
        throw corrupted("无效的 Huffman 码字")
    }
}
