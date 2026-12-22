import EAKCore
import Foundation

package enum DecoderLimits {
    /// 单个解码器允许的最大字典。
    #if os(macOS)
    package static let maxDictionary: UInt64 = 4 << 30
    #else
    package static let maxDictionary: UInt64 = 1 << 30
    #endif
    /// 每次产出的上限，决定取消与进度的粒度。
    package static let chunk = 1 << 18
}

/// LZ 类解码器的公共部分。窗口是线性缓冲：写满后把最近的历史移到开头，
/// 因此匹配复制永远不需要处理回绕。内存由系统按需提交，大字典小文件不会真的占满。
package class WindowDecoder: ByteSource {
    package let win: UnsafeMutablePointer<UInt8>
    private let capacity: Int
    private let keep: Int
    /// 子类的写入位置；`win[0..<wpos]` 都是有效历史。
    package final var wpos = 0
    private var rpos = 0
    package final var finished = false

    /// `dictionary` 是需要保留的历史长度；`outputSize` 已知时用来缩小窗口，
    /// `slack` 是单次 `produce` 可能需要的额外空间。
    package init(dictionary: UInt64, outputSize: UInt64? = nil, slack: Int = 0) throws {
        var dict = dictionary
        if let outputSize { dict = min(dict, outputSize) }
        guard dict <= DecoderLimits.maxDictionary else {
            throw ArchiveKitError.limitExceeded("字典大小 \(dict >> 20) MB")
        }
        keep = Int(dict)
        capacity = keep + max(1 << 20, keep / 4, slack)
        guard let p = malloc(capacity) else { throw ArchiveKitError.limitExceeded("内存不足") }
        win = p.assumingMemoryBound(to: UInt8.self)
    }

    deinit { free(win) }

    /// 向 `win[wpos..<limit]` 写入，更新 `wpos`；结束时设置 `finished`。
    /// 返回时若既没有产出也没有结束，会被再次调用。
    package func produce(limit: Int) throws { fatalError("子类必须实现") }

    package final func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        while rpos == wpos {
            if finished { return 0 }
            reserve(DecoderLimits.chunk)
            try Task.checkCancellation()
            try produce(limit: wpos + DecoderLimits.chunk)
        }
        let n = min(count, wpos - rpos)
        dst.update(from: win + rpos, count: n)
        rpos += n
        return n
    }

    /// 声明窗口开头的 `count` 字节是预置历史，不作为输出。
    final func prime(_ count: Int) {
        wpos = count
        rpos = count
    }

    /// 保证 `wpos` 之后有 `count` 字节可写。只能在没有待取出的数据时调用。
    final func reserve(_ count: Int) {
        guard capacity - wpos < count else { return }
        precondition(rpos == wpos && capacity - keep >= count)
        let n = min(keep, wpos)
        memmove(win, win + wpos - n, n)
        wpos = n
        rpos = n
    }

    /// 复制匹配。调用方保证 `n` 不越过 limit；这里检查距离。
    @inline(__always) package final func copyMatch(at pos: Int, distance: Int, count n: Int) throws {
        guard distance > 0, distance <= pos else { throw corrupted("匹配距离越界") }
        let d = win + pos
        if distance >= n {
            memcpy(d, d - distance, n)
        } else if distance == 1 {
            memset(d, Int32(d[-1]), n)
        } else {
            for i in 0..<n { d[i] = d[i - distance] }
        }
    }
}
