import Foundation

/// 可随机读取的只读数据。实现必须能被多个线程同时使用。
package protocol RandomAccess: AnyObject, Sendable {
    var size: UInt64 { get }
    /// 读取至多 `count` 字节，返回实际数量；0 表示已到末尾。
    func read(at offset: UInt64, into dst: UnsafeMutableRawPointer, count: Int) throws -> Int
}

extension RandomAccess {
    /// 读取恰好 `count` 字节，不足时抛出 `truncated`。
    package func bytes(at offset: UInt64, count: Int) throws -> [UInt8] {
        guard count >= 0, offset <= size, UInt64(count) <= size - offset else { throw ArchiveKitError.truncated }
        guard count > 0 else { return [] }
        var out = [UInt8](repeating: 0, count: count)
        try out.withUnsafeMutableBytes { buf in
            var done = 0
            while done < count {
                let n = try read(at: offset + UInt64(done), into: buf.baseAddress! + done, count: count - done)
                if n == 0 { throw ArchiveKitError.truncated }
                done += n
            }
        }
        return out
    }

    /// 读取至多 `count` 字节，允许不足。
    package func prefix(at offset: UInt64, count: Int) throws -> [UInt8] {
        guard offset < size else { return [] }
        return try bytes(at: offset, count: Int(min(UInt64(count), size - offset)))
    }
}

package final class FileAccess: RandomAccess {
    package let size: UInt64
    private let fd: Int32

    package init(url: URL) throws {
        let fd = open(url.path, O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else {
            throw ArchiveKitError.io("\(url.lastPathComponent)：\(String(cString: strerror(errno)))")
        }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG else {
            close(fd)
            throw ArchiveKitError.io("\(url.lastPathComponent) 不是普通文件")
        }
        self.fd = fd
        self.size = UInt64(st.st_size)
    }

    deinit { close(fd) }

    package func read(at offset: UInt64, into dst: UnsafeMutableRawPointer, count: Int) throws -> Int {
        guard offset < size, count > 0 else { return 0 }
        while true {
            let n = pread(fd, dst, count, off_t(offset))
            if n >= 0 { return n }
            if errno != EINTR { throw ArchiveKitError.io(String(cString: strerror(errno))) }
        }
    }
}

package final class MemoryAccess: RandomAccess {
    package let data: [UInt8]
    package var size: UInt64 { UInt64(data.count) }
    package init(_ data: [UInt8]) { self.data = data }

    package func read(at offset: UInt64, into dst: UnsafeMutableRawPointer, count: Int) throws -> Int {
        guard offset < size, count > 0 else { return 0 }
        let n = min(count, data.count - Int(offset))
        data.withUnsafeBytes { dst.copyMemory(from: $0.baseAddress! + Int(offset), byteCount: n) }
        return n
    }
}

/// 把若干分卷首尾相接当作一个文件读取（.7z.001、.zip.001、.z01 等）。
package final class ConcatenatedAccess: RandomAccess {
    package let parts: [any RandomAccess]
    /// 每个分卷在整体中的起始偏移。
    package let starts: [UInt64]
    package let size: UInt64

    package init(_ parts: [any RandomAccess]) {
        self.parts = parts
        var starts: [UInt64] = [], total: UInt64 = 0
        for p in parts { starts.append(total); total += p.size }
        self.starts = starts
        size = total
    }

    package func read(at offset: UInt64, into dst: UnsafeMutableRawPointer, count: Int) throws -> Int {
        guard offset < size, count > 0 else { return 0 }
        var lo = 0, hi = parts.count - 1
        while lo < hi {
            let mid = (lo + hi + 1) / 2
            if starts[mid] <= offset { lo = mid } else { hi = mid - 1 }
        }
        let inner = offset - starts[lo]
        let n = Int(min(UInt64(count), parts[lo].size - inner))
        return try parts[lo].read(at: inner, into: dst, count: n)
    }
}

/// 另一个数据源的一段，用于跳过自解压文件头部。
package final class OffsetAccess: RandomAccess {
    package let base: any RandomAccess
    package let start: UInt64
    package let size: UInt64
    package init(_ base: any RandomAccess, start: UInt64) {
        self.base = base
        self.start = min(start, base.size)
        size = base.size - self.start
    }
    package func read(at offset: UInt64, into dst: UnsafeMutableRawPointer, count: Int) throws -> Int {
        guard offset < size else { return 0 }
        return try base.read(at: start + offset, into: dst, count: count)
    }
}

/// 记录最近一次读取的结束位置，用于估算没有总大小的数据流的进度。
package final class TrackingAccess: RandomAccess, @unchecked Sendable {
    private let base: any RandomAccess
    private let lock = NSLock()
    private var position: UInt64 = 0

    package init(_ base: any RandomAccess) { self.base = base }
    package var size: UInt64 { base.size }
    package var fraction: Double { size == 0 ? 0 : min(1, Double(lock.withLock { position }) / Double(size)) }

    package func read(at offset: UInt64, into dst: UnsafeMutableRawPointer, count: Int) throws -> Int {
        let n = try base.read(at: offset, into: dst, count: count)
        lock.withLock { position = offset + UInt64(n) }
        return n
    }
}
