import Compression
import EAKCore
import Foundation

/// Brotli 解码，使用系统 Compression 框架（其中包含标准要求的内置字典）。
package final class BrotliSource: ByteSource {
    private let input: InputBuffer
    private var stream: compression_stream
    private var finished = false

    package init(_ src: any ByteSource) throws {
        input = InputBuffer(src)
        stream = compression_stream(dst_ptr: input.base, dst_size: 0, src_ptr: UnsafePointer(input.base), src_size: 0, state: nil)
        guard compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_BROTLI) == COMPRESSION_STATUS_OK else {
            throw ArchiveKitError.unsupported("Brotli")
        }
    }

    deinit { compression_stream_destroy(&stream) }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        guard !finished else { return 0 }
        stream.dst_ptr = dst
        stream.dst_size = count
        while stream.dst_size == count {
            let end = try input.atEnd()
            stream.src_ptr = UnsafePointer(input.base + input.pos)
            stream.src_size = input.end - input.pos
            let before = stream.src_size
            let status = compression_stream_process(&stream, end ? Int32(COMPRESSION_STREAM_FINALIZE.rawValue) : 0)
            input.pos += before - stream.src_size
            if status == COMPRESSION_STATUS_END { finished = true; break }
            guard status == COMPRESSION_STATUS_OK else { throw corrupted("Brotli 数据") }
            if end && stream.dst_size == count { throw ArchiveKitError.truncated }
            try Task.checkCancellation()
        }
        return count - stream.dst_size
    }
}
