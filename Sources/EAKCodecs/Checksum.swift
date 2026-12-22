import zlib

/// 直接对内存计算的校验值。
enum Checksum {
    static func crc32(_ b: [UInt8]) -> UInt32 { UInt32(truncatingIfNeeded: crc32_z(0, b, b.count)) }
}
