import Foundation

/// 拉取式字节流。所有解密、解压、过滤步骤都遵循此协议，可以任意串联。
package protocol ByteSource: AnyObject {
    /// 读取至多 `count`（> 0）字节，返回 0 表示流结束。
    func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int

    /// 丢弃 `count` 字节；流提前结束时抛出 `truncated`。
    func skip(_ count: UInt64) throws
}

extension ByteSource {
    package func skip(_ count: UInt64) throws {
        guard count > 0 else { return }
        let cap = 65536
        let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: cap)
        defer { buf.deallocate() }
        var left = count
        while left > 0 {
            try Task.checkCancellation()
            let n = try read(buf, Int(min(UInt64(cap), left)))
            if n == 0 { throw ArchiveKitError.truncated }
            left -= UInt64(n)
        }
    }

    /// 尽量读满 `count` 字节，返回实际数量。
    package func fill(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        var done = 0
        while done < count {
            let n = try read(dst + done, count - done)
            if n == 0 { break }
            done += n
        }
        return done
    }

    package func exactly(_ count: Int) throws -> [UInt8] {
        guard count > 0 else { return [] }
        var out = [UInt8](repeating: 0, count: count)
        let n = try out.withUnsafeMutableBufferPointer { try fill($0.baseAddress!, count) }
        if n != count { throw ArchiveKitError.truncated }
        return out
    }

    /// 读到结束，超过 `limit` 时抛出错误。
    package func readAll(limit: Int) throws -> [UInt8] {
        var out: [UInt8] = []
        let cap = 65536
        let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: cap)
        defer { buf.deallocate() }
        while true {
            try Task.checkCancellation()
            let n = try read(buf, cap)
            if n == 0 { return out }
            if out.count + n > limit { throw ArchiveKitError.limitExceeded("数据超过 \(limit) 字节") }
            out.append(contentsOf: UnsafeBufferPointer(start: buf, count: n))
        }
    }

    package func drain() throws {
        let cap = 65536
        let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: cap)
        defer { buf.deallocate() }
        repeat { try Task.checkCancellation() } while try read(buf, cap) > 0
    }
}

package final class EmptySource: ByteSource {
    package init() {}
    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int { 0 }
}

/// 随机访问数据中的一段。
package final class SliceSource: ByteSource {
    private let access: any RandomAccess
    private var offset: UInt64
    private var left: UInt64

    package init(_ access: any RandomAccess, offset: UInt64, length: UInt64) throws {
        guard offset <= access.size, length <= access.size - offset else { throw ArchiveKitError.truncated }
        self.access = access
        self.offset = offset
        left = length
    }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        guard left > 0 else { return 0 }
        let n = try access.read(at: offset, into: dst, count: Int(min(UInt64(count), left)))
        if n == 0 { throw ArchiveKitError.truncated }
        offset += UInt64(n)
        left -= UInt64(n)
        return n
    }

    package func skip(_ count: UInt64) throws {
        guard count <= left else { throw ArchiveKitError.truncated }
        offset += count
        left -= count
    }
}

/// 依次读取多个流（跨卷条目）。
package final class ChainSource: ByteSource {
    private var sources: ArraySlice<ByteSource>
    package init(_ sources: [any ByteSource]) { self.sources = sources[...] }
    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        while let s = sources.first {
            let n = try s.read(dst, count)
            if n > 0 { return n }
            sources.removeFirst()
        }
        return 0
    }
}

/// 从共享的上游读取固定长度。用于固实数据中的单个文件；上游不足时抛出错误。
package final class LimitedSource: ByteSource {
    private let src: any ByteSource
    package private(set) var left: UInt64
    package init(_ src: any ByteSource, _ length: UInt64) { self.src = src; left = length }
    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        guard left > 0 else { return 0 }
        let n = try src.read(dst, Int(min(UInt64(count), left)))
        if n == 0 { throw ArchiveKitError.truncated }
        left -= UInt64(n)
        return n
    }
    package func skip(_ count: UInt64) throws {
        guard count <= left else { throw ArchiveKitError.truncated }
        try src.skip(count)
        left -= count
    }
}

/// 把加密条目解码时出现的数据错误换成密码错误。
/// 用于没有独立密码校验值的格式。
package final class PasswordErrorSource: ByteSource {
    private let src: any ByteSource
    package init(_ src: any ByteSource) { self.src = src }
    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        do { return try src.read(dst, count) } catch { throw Self.map(error) }
    }
    package static func map(_ error: Error) -> Error {
        switch error as? ArchiveKitError {
        case .corrupted, .checksumMismatch, .truncated: return ArchiveKitError.wrongPassword
        default: return error
        }
    }
}
