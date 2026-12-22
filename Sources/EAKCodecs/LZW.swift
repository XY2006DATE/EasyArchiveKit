import EAKCore
import Foundation

/// Unix `compress`（.Z）的 LZW 解码。
package final class LZWSource: ByteSource {
    private let input: InputBuffer
    private var started = false
    private var finished = false
    private var maxBits = 0
    private var blockMode = false
    private var width = 9
    private var free = 256
    private var old = -1
    private var firstByte: UInt8 = 0

    // 码字按 width 字节（8 个码字）一组存放，换宽时丢弃组内剩余部分。
    private var group = [UInt8](repeating: 0, count: 24)
    private var groupBits = 0
    private var groupPos = 0

    private let prefix = UnsafeMutablePointer<UInt16>.allocate(capacity: 1 << 16)
    private let suffix = UnsafeMutablePointer<UInt8>.allocate(capacity: 1 << 16)
    private let stack = UnsafeMutablePointer<UInt8>.allocate(capacity: 1 << 16 + 1)
    private var sp = 0

    package init(_ src: any ByteSource) { input = InputBuffer(src) }

    deinit { prefix.deallocate(); suffix.deallocate(); stack.deallocate() }

    private func start() throws {
        started = true
        guard try input.byte() == 0x1F, try input.byte() == 0x9D else { throw corrupted("compress 文件头") }
        let f = try input.byte()
        maxBits = Int(f & 0x1F)
        blockMode = f & 0x80 != 0
        guard (9...16).contains(maxBits) else { throw corrupted("compress 参数") }
        for i in 0..<256 { suffix[i] = UInt8(i); prefix[i] = 0 }
        free = blockMode ? 257 : 256
    }

    /// 返回 nil 表示数据结束。
    private func nextCode() throws -> Int? {
        if groupPos + width > groupBits {
            var n = 0
            while n < width, try !input.atEnd() { group[n] = try input.byte(); n += 1 }
            groupBits = n * 8
            groupPos = 0
            if groupBits < width { return nil }
        }
        let i = groupPos >> 3
        let v = Int(group[i]) | Int(group[i + 1]) << 8 | (i + 2 < 24 ? Int(group[i + 2]) << 16 : 0)
        let code = v >> (groupPos & 7) & (1 << width - 1)
        groupPos += width
        return code
    }

    private func setWidth(_ w: Int) {
        width = w
        groupBits = 0
        groupPos = 0
    }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        if !started { try start() }
        var out = 0
        while out < count {
            if sp > 0 {
                sp -= 1
                dst[out] = stack[sp]
                out += 1
                continue
            }
            if finished { break }
            if free > (1 << width) - 1, width < maxBits { setWidth(width + 1) }
            guard var code = try nextCode() else { finished = true; break }
            if blockMode, code == 256 {
                free = 257
                setWidth(9)
                old = -1
                continue
            }
            if old < 0 {
                guard code < 256 else { throw corrupted("compress 数据") }
                old = code
                firstByte = UInt8(code)
                dst[out] = firstByte
                out += 1
                continue
            }
            let incoming = code
            if code >= free {
                guard code == free else { throw corrupted("compress 数据") }
                stack[0] = firstByte
                sp = 1
                code = old
            }
            while code >= 256 {
                stack[sp] = suffix[code]
                sp += 1
                code = Int(prefix[code])
            }
            firstByte = UInt8(code)
            stack[sp] = firstByte
            sp += 1
            if free < 1 << maxBits {
                prefix[free] = UInt16(old)
                suffix[free] = firstByte
                free += 1
            }
            old = incoming
        }
        return out
    }
}
