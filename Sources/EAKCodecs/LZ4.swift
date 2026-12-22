import EAKCore
import Foundation

/// LZ4 帧格式解码，支持多帧、可跳过帧与旧版帧。
package final class LZ4Source: WindowDecoder {
    private let input: InputBuffer
    private enum State { case idle, frame, legacy }
    private var state = State.idle
    private var any = false
    private var blockMax = 0
    private var independent = false
    private var blockChecksum = false
    private var contentChecksum = false
    private var contentSize: UInt64?
    private var total: UInt64 = 0
    private var hash = XXH32()
    private var block: [UInt8] = []

    package init(_ input: InputBuffer) throws {
        self.input = input
        try super.init(dictionary: 65536, slack: 16 << 20)
    }
    package convenience init(_ src: any ByteSource) throws { try self.init(InputBuffer(src)) }

    private func header() throws {
        if try input.atEnd() {
            if !any { throw ArchiveKitError.truncated }
            finished = true
            return
        }
        let magic = try input.le32()
        any = true
        switch magic {
        case 0x184D_2204:
            let flg = try input.byte(), bd = try input.byte()
            guard flg >> 6 == 1, flg & 2 == 0 else { throw corrupted("LZ4 帧头") }
            var h = [flg, bd]
            contentSize = nil
            if flg & 8 != 0 {
                let b = try input.bytes(8)
                h += b
                contentSize = (0..<8).reduce(UInt64(0)) { $0 | UInt64(b[$1]) << UInt64($1 * 8) }
            }
            if flg & 1 != 0 { throw ArchiveKitError.unsupported("需要外部字典的 LZ4") }
            guard try input.byte() == UInt8(truncatingIfNeeded: XXH32.of(h) >> 8) else { throw corrupted("LZ4 帧头") }
            let size = Int(bd >> 4 & 7)
            guard size >= 4 else { throw corrupted("LZ4 块大小") }
            blockMax = 1 << (8 + 2 * size)
            independent = flg & 0x20 != 0
            blockChecksum = flg & 0x10 != 0
            contentChecksum = flg & 4 != 0
            total = 0
            hash = XXH32()
            state = .frame
        case 0x184C_2102:
            blockMax = 8 << 20
            independent = true
            state = .legacy
        case let m where m & 0xFFFF_FFF0 == 0x184D_2A50:
            try input.skip(Int(try input.le32()))
        default:
            throw corrupted("LZ4 帧头")
        }
    }

    package override func produce(limit: Int) throws {
        switch state {
        case .idle: try header()
        case .frame:
            let v = try input.le32()
            if v == 0 {
                if contentChecksum, try input.le32() != hash.value { throw ArchiveKitError.checksumMismatch("LZ4") }
                if let contentSize, contentSize != total { throw corrupted("LZ4 长度") }
                state = .idle
                return
            }
            let n = Int(v & 0x7FFF_FFFF)
            guard n <= blockMax else { throw corrupted("LZ4 块大小") }
            block = try input.bytes(n)
            if blockChecksum, try input.le32() != XXH32.of(block) { throw ArchiveKitError.checksumMismatch("LZ4") }
            reserve(blockMax)
            let from = wpos
            if v >> 31 == 1 {
                block.withUnsafeBufferPointer { (win + wpos).update(from: $0.baseAddress!, count: n) }
                wpos += n
            } else {
                try decodeBlock()
            }
            if contentChecksum { hash.update(win + from, wpos - from) }
            total += UInt64(wpos - from)
        case .legacy:
            if try input.atEnd() { finished = true; return }
            let v = try input.le32()
            // 旧版帧没有结束标记，遇到下一个帧的魔数即结束。
            if v == 0x184D_2204 || v == 0x184C_2102 || v & 0xFFFF_FFF0 == 0x184D_2A50 {
                throw ArchiveKitError.unsupported("旧版 LZ4 后接其他帧")
            }
            guard v <= 8 << 20 + (8 << 20) / 255 + 16 else { throw corrupted("LZ4 块大小") }
            block = try input.bytes(Int(v))
            reserve(blockMax)
            try decodeBlock()
        }
    }

    private func decodeBlock() throws {
        let limit = wpos + blockMax
        let floor = independent ? wpos : 0
        var w = wpos
        try block.withUnsafeBufferPointer { b in
            guard let p = b.baseAddress else { throw ArchiveKitError.truncated }
            let end = b.count
            var i = 0
            while true {
                guard i < end else { throw ArchiveKitError.truncated }
                let token = Int(p[i])
                i += 1
                var lit = token >> 4
                if lit == 15 {
                    var c = 255
                    while c == 255 {
                        guard i < end else { throw ArchiveKitError.truncated }
                        c = Int(p[i]); i += 1; lit += c
                    }
                }
                guard lit <= end - i, lit <= limit - w else { throw corrupted("LZ4 数据") }
                memcpy(win + w, p + i, lit)
                i += lit
                w += lit
                if i == end { break }
                guard i + 2 <= end else { throw ArchiveKitError.truncated }
                let dist = Int(p[i]) | Int(p[i + 1]) << 8
                i += 2
                var len = token & 15
                if len == 15 {
                    var c = 255
                    while c == 255 {
                        guard i < end else { throw ArchiveKitError.truncated }
                        c = Int(p[i]); i += 1; len += c
                    }
                }
                len += 4
                guard len <= limit - w, dist <= w - floor else { throw corrupted("LZ4 数据") }
                try copyMatch(at: w, distance: dist, count: len)
                w += len
            }
        }
        wpos = w
    }
}
