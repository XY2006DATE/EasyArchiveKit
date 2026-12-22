import EAKCodecs
import EAKCore
import EAKCrypto
import Foundation

/// GZip，支持多个成员首尾相接。
package final class GzipSource: ByteSource {
    private let input: InputBuffer
    private var inflater: InflateSource?
    private var crc = CRC32()
    private var size: UInt32 = 0
    private var any = false
    private var finished = false

    package init(_ src: any ByteSource) { input = InputBuffer(src) }

    private func header() throws -> Bool {
        if try input.atEnd() {
            if !any { throw ArchiveKitError.truncated }
            return false
        }
        try input.need(2)
        if input.base[input.pos] != 0x1F || input.base[input.pos + 1] != 0x8B {
            // 磁带补零等尾随数据忽略。
            if any { return false }
            throw corrupted("GZip 文件头")
        }
        try input.skip(2)
        guard try input.byte() == 8 else { throw corrupted("GZip 文件头") }
        let flags = try input.byte()
        try input.skip(6)
        if flags & 4 != 0 { try input.skip(Int(try input.le16())) }
        if flags & 8 != 0 { while try input.byte() != 0 {} }
        if flags & 16 != 0 { while try input.byte() != 0 {} }
        if flags & 2 != 0 { try input.skip(2) }
        any = true
        return true
    }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        while !finished {
            if inflater == nil {
                guard try header() else { finished = true; break }
                inflater = try InflateSource(input)
                crc = CRC32()
                size = 0
            }
            let n = try inflater!.read(dst, count)
            if n > 0 {
                crc.update(dst, n)
                size &+= UInt32(truncatingIfNeeded: n)
                return n
            }
            guard try input.le32() == crc.value, try input.le32() == size else {
                throw ArchiveKitError.checksumMismatch("GZip")
            }
            inflater = nil
        }
        return 0
    }
}

/// XZ 容器，支持多个流与全部标准过滤器。
package final class XZSource: ByteSource {
    private let input: InputBuffer
    private var check = 0
    private var inStream = false
    private var any = false
    private var finished = false
    private var block: (any ByteSource)?
    private var digest: (any StreamDigest)?
    private var blockStart: UInt64 = 0
    private var blockHeader: UInt64 = 0
    private var declaredPacked: UInt64?
    private var declaredSize: UInt64?
    private var produced: UInt64 = 0
    private var records: [(UInt64, UInt64)] = []

    package init(_ src: any ByteSource) { input = InputBuffer(src) }

    private func vli(_ next: () throws -> UInt8) throws -> UInt64 {
        var v: UInt64 = 0
        for i in 0..<9 {
            let b = try next()
            v |= UInt64(b & 0x7F) << UInt64(i * 7)
            if b & 0x80 == 0 { return v }
        }
        throw corrupted("XZ 数值")
    }

    private func streamHeader() throws -> Bool {
        while true {
            if try input.atEnd() {
                if !any { throw ArchiveKitError.truncated }
                return false
            }
            try input.need(4)
            // 流之间允许以 4 字节为单位补零。
            if any, input.end - input.pos >= 4, (0..<4).allSatisfy({ input.base[input.pos + $0] == 0 }) {
                try input.skip(4)
                continue
            }
            break
        }
        let h = try input.bytes(12)
        guard Array(h[0..<6]) == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0], h[6] == 0, h[7] < 16 else { throw corrupted("XZ 文件头") }
        var c = ByteCursor(h, at: 8)
        guard try c.u32() == CRC32.of(h[6..<8]) else { throw corrupted("XZ 文件头") }
        check = Int(h[7])
        records = []
        any = true
        inStream = true
        return true
    }

    private func nextBlock() throws {
        let start = input.consumed
        let sizeByte = try input.byte()
        if sizeByte == 0 { try readIndex(start); return }
        let total = (Int(sizeByte) + 1) * 4
        let h = [sizeByte] + (try input.bytes(total - 1))
        var tail = ByteCursor(h, at: total - 4)
        guard try tail.u32() == CRC32.of(h[..<(total - 4)]) else { throw corrupted("XZ 块头") }
        var c = ByteCursor(h, at: 1, count: total - 5)
        let flags = try c.u8()
        guard flags & 0x3C == 0 else { throw ArchiveKitError.unsupported("XZ 块选项") }
        declaredPacked = flags & 0x40 != 0 ? try vli { try c.u8() } : nil
        declaredSize = flags & 0x80 != 0 ? try vli { try c.u8() } : nil
        var filters: [(UInt64, [UInt8])] = []
        for _ in 0...(flags & 3) {
            let id = try vli { try c.u8() }, n = try vli { try c.u8() }
            guard n <= 1024 else { throw corrupted("XZ 过滤器") }
            filters.append((id, try c.bytes(Int(n))))
        }
        blockHeader = UInt64(total)
        blockStart = input.consumed
        guard let last = filters.popLast(), last.0 == 0x21, last.1.count == 1 else {
            throw ArchiveKitError.unsupported("XZ 过滤器")
        }
        var s: any ByteSource = try LZMA2Source(input, dictionaryCode: last.1[0], outputSize: declaredSize)
        for (id, p) in filters.reversed() {
            if id == 3 {
                guard p.count == 1 else { throw corrupted("XZ 过滤器") }
                s = try BranchFilterSource(s, .delta(Int(p[0]) + 1))
                continue
            }
            var offset: UInt32 = 0
            if p.count == 4 { var o = ByteCursor(p); offset = try o.u32() }
            guard let f = BranchFilter(shortID: id) else { throw ArchiveKitError.unsupported("XZ 过滤器 \(id)") }
            s = try BranchFilterSource(s, f, start: offset)
        }
        block = s
        produced = 0
        switch check {
        case 1: digest = CRC32()
        case 4: digest = CRC64()
        case 10: digest = SHA256Digest()
        default: digest = nil
        }
    }

    private func finishBlock() throws {
        let packed = input.consumed - blockStart
        if let p = declaredPacked, p != packed { throw corrupted("XZ 块长度") }
        if let s = declaredSize, s != produced { throw corrupted("XZ 块长度") }
        try input.skip(Int((4 - packed % 4) % 4))
        let size = [0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64][check]
        let stored = try input.bytes(size)
        var c = ByteCursor(stored)
        let ok: Bool
        switch digest {
        case let d as CRC32: ok = try c.u32() == d.value
        case let d as CRC64: ok = try c.u64() == d.value
        case let d as SHA256Digest: ok = stored == d.value
        default: ok = true
        }
        guard ok else { throw ArchiveKitError.checksumMismatch("XZ") }
        records.append((blockHeader + packed + UInt64(size), produced))
        block = nil
    }

    private func readIndex(_ start: UInt64) throws {
        let crc = CRC32()
        var zero: UInt8 = 0
        crc.update(&zero, 1)
        func next() throws -> UInt8 {
            var b = try input.byte()
            crc.update(&b, 1)
            return b
        }
        guard try vli(next) == UInt64(records.count) else { throw corrupted("XZ 索引") }
        for r in records {
            guard try vli(next) == r.0, try vli(next) == r.1 else { throw corrupted("XZ 索引") }
        }
        while (input.consumed - start) % 4 != 0 { guard try next() == 0 else { throw corrupted("XZ 索引") } }
        guard try input.le32() == crc.value else { throw corrupted("XZ 索引") }
        let f = try input.bytes(12)
        var c = ByteCursor(f)
        guard try c.u32() == CRC32.of(f[4..<10]), Int(f[9]) == check, f[10] == 0x59, f[11] == 0x5A else {
            throw corrupted("XZ 文件尾")
        }
        inStream = false
    }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        while !finished {
            if let block {
                let n = try block.read(dst, count)
                if n == 0 { try finishBlock(); continue }
                digest?.update(dst, n)
                produced += UInt64(n)
                return n
            }
            if inStream { try nextBlock(); continue }
            if try !streamHeader() { finished = true }
        }
        return 0
    }
}

extension BranchFilter {
    /// XZ 与新版 7Z 使用的短编号。
    init?(shortID: UInt64) {
        switch shortID {
        case 4: self = .x86
        case 5: self = .powerPC
        case 6: self = .ia64
        case 7: self = .arm
        case 8: self = .armThumb
        case 9: self = .sparc
        case 10: self = .arm64
        case 11: self = .riscv
        default: return nil
        }
    }
}

/// LZIP，支持多个成员。
package final class LzipSource: ByteSource {
    private let input: InputBuffer
    private var member: LZMASource?
    private var crc = CRC32()
    private var size: UInt64 = 0
    private var any = false
    private var finished = false

    package init(_ src: any ByteSource) { input = InputBuffer(src) }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        while !finished {
            if member == nil {
                try input.need(6)
                let p = input.base + input.pos
                guard input.end - input.pos >= 6, p[0] == 0x4C, p[1] == 0x5A, p[2] == 0x49, p[3] == 0x50 else {
                    if any { finished = true; break }
                    throw corrupted("LZIP 文件头")
                }
                guard p[4] == 1 else { throw ArchiveKitError.unsupported("LZIP 版本") }
                let e = UInt64(p[5] & 0x1F)
                guard (12...29).contains(e) else { throw corrupted("LZIP 字典") }
                let dict: UInt64 = 1 << e - (1 << e) / 16 * UInt64(p[5] >> 5)
                try input.skip(6)
                member = try LZMASource(input, properties: 93, dictionary: dict, outputSize: nil)
                crc = CRC32()
                size = 0
                any = true
            }
            let n = try member!.read(dst, count)
            if n > 0 {
                crc.update(dst, n)
                size += UInt64(n)
                return n
            }
            guard try input.le32() == crc.value, try input.le64() == size else {
                throw ArchiveKitError.checksumMismatch("LZIP")
            }
            _ = try input.le64()
            member = nil
        }
        return 0
    }
}

/// 传统 .lzma 文件。
func openLZMAAlone(_ src: any ByteSource) throws -> any ByteSource {
    let input = InputBuffer(src)
    let props = try input.byte(), dict = try input.le32(), size = try input.le64()
    return try LZMASource(input, properties: props, dictionary: UInt64(dict), outputSize: size == .max ? nil : size)
}
