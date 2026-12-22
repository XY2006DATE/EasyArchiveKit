import EAKCore
import Foundation

/// 7Z / XZ 的可执行文件与差分过滤器。
package enum BranchFilter: Sendable {
    case x86, powerPC, ia64, arm, armThumb, arm64, sparc, riscv
    case delta(Int)
}

/// 流式还原过滤器。每次处理一段缓冲，尾部不足一条指令的字节留到下一轮。
package final class BranchFilterSource: ByteSource {
    private let src: any ByteSource
    private let filter: BranchFilter
    private static let capacity = 1 << 16
    private let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 1 << 16)
    private var pos = 0, ready = 0, end = 0
    private var eof = false
    private var ip: UInt32
    private var x86State: UInt32 = 0
    private var deltaHistory = [UInt8](repeating: 0, count: 256)
    private var deltaPos = 0

    package init(_ src: any ByteSource, _ filter: BranchFilter, start: UInt32 = 0) throws {
        if case .delta(let d) = filter, !(1...256).contains(d) { throw corrupted("Delta 参数") }
        if case .riscv = filter { throw ArchiveKitError.unsupported("RISC-V 过滤器") }
        self.src = src
        self.filter = filter
        ip = start
    }

    deinit { buf.deallocate() }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        while pos == ready {
            if eof { return 0 }
            memmove(buf, buf + ready, end - ready)
            end -= ready
            pos = 0
            let n = try src.read(buf + end, Self.capacity - end)
            if n == 0 { eof = true } else { end += n }
            ready = convert(end)
            // 流结束后剩余字节原样输出。
            if eof { ready = end }
        }
        let n = min(count, ready - pos)
        dst.update(from: buf + pos, count: n)
        pos += n
        return n
    }

    @inline(__always) private func be32(_ i: Int) -> UInt32 {
        UInt32(bigEndian: UnsafeRawPointer(buf + i).loadUnaligned(as: UInt32.self))
    }
    @inline(__always) private func setBE32(_ i: Int, _ v: UInt32) {
        UnsafeMutableRawPointer(buf + i).storeBytes(of: v.bigEndian, as: UInt32.self)
    }
    @inline(__always) private func le32(_ i: Int) -> UInt32 {
        UInt32(littleEndian: UnsafeRawPointer(buf + i).loadUnaligned(as: UInt32.self))
    }
    @inline(__always) private func setLE32(_ i: Int, _ v: UInt32) {
        UnsafeMutableRawPointer(buf + i).storeBytes(of: v.littleEndian, as: UInt32.self)
    }

    /// 就地转换 `buf[0..<n]`，返回已完成的字节数。
    private func convert(_ n: Int) -> Int {
        var i = 0
        switch filter {
        case .delta(let d):
            for k in 0..<n {
                let v = buf[k] &+ deltaHistory[(deltaPos + 256 - d) & 255]
                buf[k] = v
                deltaHistory[deltaPos] = v
                deltaPos = (deltaPos + 1) & 255
            }
            return n
        case .x86:
            return convertX86(n)
        case .powerPC:
            while i + 4 <= n {
                let v = be32(i)
                if v & 0xFC00_0003 == 0x4800_0001 {
                    setBE32(i, 0x4800_0001 | ((v & 0x03FF_FFFC) &- (ip &+ UInt32(i))) & 0x03FF_FFFC)
                }
                i += 4
            }
        case .arm:
            while i + 4 <= n {
                if buf[i + 3] == 0xEB {
                    let v = (le32(i) & 0xFF_FFFF) << 2 &- (ip &+ UInt32(i) &+ 8)
                    setLE32(i, 0xEB00_0000 | v >> 2 & 0xFF_FFFF)
                }
                i += 4
            }
        case .armThumb:
            while i + 4 <= n {
                if buf[i + 1] & 0xF8 == 0xF0, buf[i + 3] & 0xF8 == 0xF8 {
                    var v = UInt32(buf[i + 1] & 7) << 19 | UInt32(buf[i]) << 11
                    v |= UInt32(buf[i + 3] & 7) << 8 | UInt32(buf[i + 2])
                    v = (v << 1 &- (ip &+ UInt32(i) &+ 4)) >> 1
                    buf[i + 1] = 0xF0 | UInt8(v >> 19 & 7)
                    buf[i] = UInt8(truncatingIfNeeded: v >> 11)
                    buf[i + 3] = 0xF8 | UInt8(v >> 8 & 7)
                    buf[i + 2] = UInt8(truncatingIfNeeded: v)
                    i += 2
                }
                i += 2
            }
        case .arm64:
            while i + 4 <= n {
                let v = le32(i), pc = ip &+ UInt32(i)
                if v >> 26 == 0x25 {
                    setLE32(i, 0x9400_0000 | (v &- pc >> 2) & 0x03FF_FFFF)
                } else if v & 0x9F00_0000 == 0x9000_0000 {
                    // ADRP：只有处于 ±512 MB 内的地址被转换过。
                    let imm = v >> 29 & 3 | v >> 3 & 0x1F_FFFC
                    if (imm &+ 0x2_0000) & 0x1C_0000 == 0 {
                        let a = imm &- pc >> 12
                        setLE32(i, v & 0x9000_001F | (a & 3) << 29 | (a & 0x3_FFFC) << 3
                            | (0 &- (a & 0x2_0000)) & 0xE0_0000)
                    }
                }
                i += 4
            }
        case .sparc:
            while i + 4 <= n {
                let v = be32(i)
                if v >> 22 == 0x100 || v >> 22 == 0x1FF {
                    var t = v << 2 &- (ip &+ UInt32(i))
                    t >>= 2
                    t = ((0 &- (t >> 22 & 1)) << 22 & 0x3FFF_FFFF) | t & 0x3F_FFFF | 0x4000_0000
                    setBE32(i, t)
                }
                i += 4
            }
        case .ia64:
            let table: [UInt32] = [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0,
            ]
            while i + 16 <= n {
                let mask = table[Int(buf[i] & 0x1F)]
                var bitPos = 5
                for slot in 0..<3 {
                    if mask >> UInt32(slot) & 1 != 0 {
                        let at = i + bitPos >> 3, sh = UInt64(bitPos & 7)
                        var ins: UInt64 = 0
                        for j in 0..<6 { ins |= UInt64(buf[at + j]) << UInt64(8 * j) }
                        var norm = ins >> sh
                        if norm >> 37 & 0xF == 5, norm >> 9 & 7 == 0 {
                            var s = UInt32(norm >> 13 & 0xF_FFFF)
                            s |= UInt32(norm >> 36 & 1) << 20
                            let d = (s << 4 &- (ip &+ UInt32(i))) >> 4
                            norm &= ~(UInt64(0x8F_FFFF) << 13)
                            norm |= UInt64(d & 0xF_FFFF) << 13
                            norm |= UInt64(d & 0x10_0000) << (36 - 20)
                            ins &= 1 << sh - 1
                            ins |= norm << sh
                            for j in 0..<6 { buf[at + j] = UInt8(truncatingIfNeeded: ins >> UInt64(8 * j)) }
                        }
                    }
                    bitPos += 41
                }
                i += 16
            }
        case .riscv:
            return n
        }
        ip = ip &+ UInt32(i)
        return i
    }

    /// x86 的 E8/E9 相对地址还原，状态规则与 LZMA SDK 的 x86_Convert 一致。
    private func convertX86(_ size: Int) -> Int {
        guard size >= 5 else { return 0 }
        var mask = x86State & 7
        let end = size - 4
        let base = ip &+ 5
        var p = 0
        while true {
            let from = p
            while p < end, buf[p] & 0xFE != 0xE8 { p += 1 }
            let d = p - from
            if p >= end {
                x86State = d > 2 ? 0 : mask >> UInt32(d)
                ip = ip &+ UInt32(p)
                return p
            }
            if d > 2 {
                mask = 0
            } else {
                mask >>= UInt32(d)
                if mask != 0, mask > 4 || mask == 3 || Self.edge(buf[p + Int(mask >> 1) + 1]) {
                    mask = mask >> 1 | 4
                    p += 1
                    continue
                }
            }
            if Self.edge(buf[p + 4]) {
                var v = le32(p + 1)
                let cur = base &+ UInt32(p)
                p += 5
                v = v &- cur
                if mask != 0 {
                    let sh = (mask & 6) << 2
                    if Self.edge(UInt8(truncatingIfNeeded: v >> sh)) {
                        v ^= 0x100 << sh - 1
                        v = v &- cur
                    }
                    mask = 0
                }
                setLE32(p - 4, v & 0x1FF_FFFF | (0 &- (v & 0x100_0000)))
            } else {
                mask = mask >> 1 | 4
                p += 1
            }
        }
    }

    @inline(__always) private static func edge(_ b: UInt8) -> Bool { b == 0 || b == 0xFF }
}

/// BCJ2：把 x86 跳转拆成四个流的过滤器。
package final class BCJ2Source: ByteSource {
    private let main: InputBuffer, call: InputBuffer, jump: InputBuffer, rc: InputBuffer
    private var probs = [UInt16](repeating: 1024, count: 258)
    private var range: UInt32 = 0
    private var code: UInt32 = 0
    private var ip: UInt32 = 0
    private var prev: UInt8 = 0
    private var tail: UInt32 = 0
    private var tailCount = 0
    private var left: UInt64

    package init(
        main: any ByteSource, call: any ByteSource, jump: any ByteSource, rc: any ByteSource, outputSize: UInt64
    ) throws {
        self.main = InputBuffer(main)
        self.call = InputBuffer(call)
        self.jump = InputBuffer(jump)
        self.rc = InputBuffer(rc)
        left = outputSize
        if outputSize > 0 {
            guard try self.rc.byte() == 0 else { throw corrupted("BCJ2 数据") }
            for _ in 0..<4 { code = code << 8 | UInt32(try self.rc.byte()) }
            range = ~0
        }
    }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        let n = Int(min(UInt64(count), left))
        var out = 0
        while out < n {
            if tailCount > 0 {
                dst[out] = UInt8(truncatingIfNeeded: tail)
                prev = dst[out]
                tail >>= 8
                tailCount -= 1
                out += 1
                continue
            }
            let b = try main.byte()
            dst[out] = b
            out += 1
            ip = ip &+ 1
            let isJcc = prev == 0x0F && b & 0xF0 == 0x80
            guard b & 0xFE == 0xE8 || isJcc else { prev = b; continue }
            // 最后一个字节之后没有判决数据。
            if UInt64(out) == left { break }
            let i = b == 0xE8 ? 2 + Int(prev) : b == 0xE9 ? 1 : 0
            prev = b
            if range < 1 << 24 { range <<= 8; code = code << 8 | UInt32(try rc.byte()) }
            let p = UInt32(probs[i]), bound = (range >> 11) * p
            if code < bound {
                range = bound
                probs[i] = UInt16(p + (2048 - p) >> 5)
            } else {
                range -= bound
                code -= bound
                probs[i] = UInt16(p - p >> 5)
                let s = b == 0xE8 ? call : jump
                var v: UInt32 = 0
                for _ in 0..<4 { v = v << 8 | UInt32(try s.byte()) }
                ip = ip &+ 4
                tail = v &- ip
                tailCount = 4
            }
        }
        left -= UInt64(n)
        return n
    }
}
