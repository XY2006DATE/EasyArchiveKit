import EAKCore
import Foundation

/// 容器格式的读取器。打开后不可变，可以在多个线程上同时使用。
package protocol ArchiveReader: Sendable {
    var format: ArchiveFormat { get }
    var entries: [ArchiveEntry] { get }
    /// 条目之间共享压缩上下文，单独读取靠后的条目需要先解码前面的内容。
    var isSolid: Bool { get }

    /// 按归档顺序把选中的条目依次交给 `body`。
    ///
    /// 数据流读到结束时会核对长度与校验值；`body` 可以提前返回，剩余数据由读取器处理。
    /// - Parameter wanted: 需要的条目序号；目录等没有数据的条目得到空流。
    func forEach(
        _ wanted: Set<Int>, password: String?,
        _ body: (ArchiveEntry, any ByteSource) throws -> Void
    ) throws
}

/// 小端字段读取游标，用于解析头部。
struct ByteCursor {
    let data: [UInt8]
    var pos: Int
    let end: Int

    init(_ data: [UInt8], at pos: Int = 0, count: Int? = nil) {
        self.data = data
        self.pos = pos
        end = count.map { min(data.count, pos + $0) } ?? data.count
    }

    var remaining: Int { end - pos }

    mutating func u8() throws -> UInt8 {
        guard pos < end else { throw ArchiveKitError.truncated }
        defer { pos += 1 }
        return data[pos]
    }
    mutating func bytes(_ n: Int) throws -> [UInt8] {
        guard n >= 0, n <= remaining else { throw ArchiveKitError.truncated }
        defer { pos += n }
        return Array(data[pos..<(pos + n)])
    }
    mutating func skip(_ n: Int) throws {
        guard n >= 0, n <= remaining else { throw ArchiveKitError.truncated }
        pos += n
    }
    mutating func le(_ n: Int) throws -> UInt64 {
        guard n <= remaining else { throw ArchiveKitError.truncated }
        var v: UInt64 = 0
        for i in 0..<n { v |= UInt64(data[pos + i]) << UInt64(i * 8) }
        pos += n
        return v
    }
    mutating func u16() throws -> Int { Int(try le(2)) }
    mutating func u32() throws -> UInt32 { UInt32(try le(4)) }
    mutating func u64() throws -> UInt64 { try le(8) }

    /// RAR5 的变长整数。
    mutating func vint() throws -> UInt64 {
        var v: UInt64 = 0
        for i in 0..<10 {
            let b = try u8()
            v |= UInt64(b & 0x7F) << UInt64(i * 7)
            if b & 0x80 == 0 { return v }
        }
        throw corrupted("变长整数")
    }
    /// 限制在 Int 安全范围内的变长整数。
    mutating func vintInt() throws -> Int {
        let v = try vint()
        guard v <= UInt64(Int32.max) else { throw corrupted("数值过大") }
        return Int(v)
    }
}

/// 缓存密钥派生结果。派生很慢，同一压缩包内通常反复使用同一组参数。
final class KeyCache<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [[UInt8]: Value] = [:]

    func value(password: String, salt: [UInt8], power: Int, _ make: () throws -> Value) rethrows -> Value {
        let key = Array(password.utf8) + [0, UInt8(truncatingIfNeeded: power)] + salt
        if let v = lock.withLock({ items[key] }) { return v }
        let v = try make()
        lock.withLock {
            if items.count >= 64 { items.removeAll() }
            items[key] = v
        }
        return v
    }
}

extension Date {
    /// DOS 日期时间，按本地时区解释。
    init?(dosTime t: UInt32) {
        guard t != 0 else { return nil }
        var c = DateComponents()
        c.year = Int(t >> 25) + 1980
        c.month = Int(t >> 21 & 15)
        c.day = Int(t >> 16 & 31)
        c.hour = Int(t >> 11 & 31)
        c.minute = Int(t >> 5 & 63)
        c.second = Int(t & 31) * 2
        guard let d = Calendar(identifier: .gregorian).date(from: c) else { return nil }
        self = d
    }
    /// Windows FILETIME：1601 年起的 100 纳秒数。
    init(fileTime t: UInt64) { self.init(timeIntervalSince1970: Double(t) / 1e7 - 11_644_473_600) }
}

/// 从 POSIX 模式得到条目类型。
func entryKind(mode: Int) -> ArchiveEntry.Kind? {
    switch mode & 0xF000 {
    case 0x8000: return .file
    case 0x4000: return .directory
    case 0xA000: return .symbolicLink
    case 0: return nil
    default: return .other
    }
}
