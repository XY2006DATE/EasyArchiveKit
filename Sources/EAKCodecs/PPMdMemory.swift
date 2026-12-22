import EAKCore
import Foundation

// PPMd 变体 H（7Z、RAR）与变体 I（ZIP）共用的内存管理与区间解码。
// 算法来自 Dmitry Shkarin 的 PPMd 与 Igor Pavlov 的实现，二者均为公有领域。
// 分配器的行为会影响解码结果，必须与参考实现逐步一致。

/// PPMd 的区间解码器。
struct PPMdRangeDecoder {
    private let input: InputBuffer
    /// 从位读取器接手时尚未消费的字节。
    private var pre: UInt64
    private var preCount: Int
    private let carryless: Bool
    private var low: UInt32 = 0
    private var code: UInt32 = 0
    private var range: UInt32 = ~0
    private var overrun = 0

    /// `carryless`：RAR 与 ZIP 使用 Subbotin 无进位编码器，7Z 使用 LZMA 式编码器。
    init(_ input: InputBuffer, carryless: Bool, leading: (UInt64, Int) = (0, 0)) throws {
        self.input = input
        self.carryless = carryless
        (pre, preCount) = leading
        if !carryless, try next() != 0 { throw corrupted("PPMd 数据流") }
        for _ in 0..<4 { code = code << 8 | UInt32(try next()) }
        guard code < ~0 else { throw corrupted("PPMd 数据流") }
    }

    /// 尚未消费的前置字节，交还给位读取器。
    var remainder: (UInt64, Int) { (pre, preCount) }

    @inline(__always) mutating func next() throws -> UInt8 {
        if preCount > 0 {
            let b = UInt8(truncatingIfNeeded: pre >> 56)
            pre <<= 8
            preCount -= 1
            return b
        }
        if try input.pos >= input.end && input.atEnd() {
            overrun += 1
            if overrun > 8 { throw ArchiveKitError.truncated }
            return 0
        }
        let b = input.base[input.pos]
        input.pos += 1
        return b
    }

    @inline(__always) mutating func threshold(_ total: UInt32) -> UInt32 {
        range /= max(total, 1)
        return range == 0 ? ~0 : code / range
    }

    @inline(__always) mutating func decode(_ start: UInt32, _ size: UInt32) throws {
        let s = start &* range
        code = code &- s
        range = range &* size
        if carryless {
            low = low &+ s
            while true {
                if low ^ (low &+ range) >= 1 << 24 {
                    if range >= 1 << 15 { break }
                    range = (0 &- low) & 0x7FFF
                }
                code = code << 8 | UInt32(try next())
                range <<= 8
                low <<= 8
            }
        } else {
            while range < 1 << 24 {
                code = code << 8 | UInt32(try next())
                range <<= 8
                if range == 0 { throw corrupted("PPMd 数据") }
            }
        }
    }

    /// 二元判决，概率以 1/2^14 为单位。返回是否落在前半段。
    @inline(__always) mutating func bit(_ size0: UInt32) throws -> Bool {
        if carryless {
            if threshold(1 << 14) < size0 {
                try decode(0, size0)
                return true
            }
            try decode(size0, (1 << 14) - size0)
            return false
        }
        let bound = (range >> 14) &* size0
        let hit = code < bound
        if hit { range = bound } else { code -= bound; range -= bound }
        while range < 1 << 24 {
            code = code << 8 | UInt32(try next())
            range <<= 8
        }
        return hit
    }
}

typealias Ref = UInt32

let ppmdUnit: UInt32 = 12
let ppmdIndexes = 38
let ppmdMaxFreq = 124
let ppmdExpEscape: [UInt8] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2]
let ppmdInitBinEsc: [Int] = [0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051]

/// 自适应逃逸估计（SEE）上下文。
struct PPMdSee {
    var summ: UInt16 = 0
    var shift: UInt8 = 0
    var count: UInt8 = 0

    @inline(__always) mutating func update() {
        if shift < 7 {
            count &-= 1
            if count == 0 {
                summ = summ << 1
                count = UInt8(truncatingIfNeeded: 3 << Int(shift))
                shift += 1
            }
        }
    }
}

/// 子分配器：在一块连续内存中以 12 字节为单位管理上下文和统计表。
class PPMdMemory {
    final let mem: UnsafeMutableRawPointer
    final let size: UInt32
    final let alignOffset: UInt32

    final let indx2Units: [UInt8]
    final let units2Indx: [UInt8]
    final let freeList: UnsafeMutablePointer<Ref>
    final let stamps: UnsafeMutablePointer<UInt32>
    final var glueCount: UInt32 = 0
    final var text: Ref = 0
    final var loUnit: Ref = 0
    final var hiUnit: Ref = 0
    final var unitsStart: Ref = 0

    /// 逃逸时标记已排除的符号：0 表示已排除，0xFF 表示可用。
    final let mask = UnsafeMutablePointer<UInt8>.allocate(capacity: 256)

    init(size: Int) throws {
        guard size >= 1 << 11, size <= Int(UInt32.max) - 12 * 3 else { throw corrupted("PPMd 内存大小") }
        self.size = UInt32(size)
        alignOffset = 4 - UInt32(size & 3)
        guard let m = malloc(Int(alignOffset) + size + 16) else { throw ArchiveKitError.limitExceeded("内存不足") }
        mem = m
        freeList = .allocate(capacity: ppmdIndexes)
        stamps = .allocate(capacity: ppmdIndexes)
        var i2u: [UInt8] = [], u2i: [UInt8] = []
        for i in 0..<ppmdIndexes {
            for _ in 0..<(i >= 12 ? 4 : (i >> 2) + 1) { u2i.append(UInt8(i)) }
            i2u.append(UInt8(u2i.count))
        }
        indx2Units = i2u
        units2Indx = u2i
    }

    deinit {
        free(mem)
        freeList.deallocate()
        stamps.deallocate()
        mask.deallocate()
    }

    // MARK: 内存访问

    @inline(__always) final func u8(_ o: Ref) -> UInt8 { mem.load(fromByteOffset: Int(o), as: UInt8.self) }
    @inline(__always) final func u16(_ o: Ref) -> UInt16 { mem.loadUnaligned(fromByteOffset: Int(o), as: UInt16.self) }
    @inline(__always) final func u32(_ o: Ref) -> UInt32 { mem.loadUnaligned(fromByteOffset: Int(o), as: UInt32.self) }
    @inline(__always) final func set8(_ o: Ref, _ v: UInt8) { mem.storeBytes(of: v, toByteOffset: Int(o), as: UInt8.self) }
    @inline(__always) final func set16(_ o: Ref, _ v: Int) {
        mem.storeBytes(of: UInt16(truncatingIfNeeded: v), toByteOffset: Int(o), as: UInt16.self)
    }
    @inline(__always) final func set32(_ o: Ref, _ v: UInt32) { mem.storeBytes(of: v, toByteOffset: Int(o), as: UInt32.self) }

    // 状态（6 字节）：符号、频次、后继
    @inline(__always) final func symbol(_ s: Ref) -> UInt8 { u8(s) }
    @inline(__always) final func freq(_ s: Ref) -> Int { Int(u8(s + 1)) }
    @inline(__always) final func setFreq(_ s: Ref, _ v: Int) { set8(s + 1, UInt8(truncatingIfNeeded: v)) }
    @inline(__always) final func successor(_ s: Ref) -> Ref { u32(s + 2) }
    @inline(__always) final func setSuccessor(_ s: Ref, _ v: Ref) { set32(s + 2, v) }
    @inline(__always) final func loadState(_ s: Ref) -> (UInt16, UInt32) { (u16(s), u32(s + 2)) }
    @inline(__always) final func storeState(_ s: Ref, _ v: (UInt16, UInt32)) { set16(s, Int(v.0)); set32(s + 2, v.1) }
    @inline(__always) final func copyState(_ to: Ref, _ from: Ref) { storeState(to, loadState(from)) }
    @inline(__always) final func swapStates(_ a: Ref, _ b: Ref) {
        let t = loadState(a)
        copyState(a, b)
        storeState(b, t)
    }

    // 上下文（12 字节）：前 2 字节因变体而异，随后是总频次、统计表、后缀
    @inline(__always) final func summFreq(_ c: Ref) -> Int { Int(u16(c + 2)) }
    @inline(__always) final func setSummFreq(_ c: Ref, _ v: Int) { set16(c + 2, v) }
    @inline(__always) final func stats(_ c: Ref) -> Ref { u32(c + 4) }
    @inline(__always) final func setStats(_ c: Ref, _ v: Ref) { set32(c + 4, v) }
    @inline(__always) final func suffix(_ c: Ref) -> Ref { u32(c + 8) }
    @inline(__always) final func setSuffix(_ c: Ref, _ v: Ref) { set32(c + 8, v) }
    @inline(__always) final func oneState(_ c: Ref) -> Ref { c + 2 }

    // MARK: 分配

    @inline(__always) final func units(_ i: Int) -> Int { Int(indx2Units[i]) }
    @inline(__always) final func index(_ nu: Int) -> Int { Int(units2Indx[nu - 1]) }

    /// 变体 I 覆盖为带标记的节点格式。
    func insertNode(_ node: Ref, _ indx: Int) {
        set32(node, freeList[indx])
        freeList[indx] = node
    }
    func removeNode(_ indx: Int) -> Ref {
        let node = freeList[indx]
        freeList[indx] = u32(node)
        return node
    }
    func glueFreeBlocks() { fatalError("子类必须实现") }

    final func splitBlock(_ ptr: Ref, _ oldIndx: Int, _ newIndx: Int) {
        insertRange(ptr + UInt32(units(newIndx)) * ppmdUnit, units(oldIndx) - units(newIndx))
    }

    /// 把 `nu`（≤ 128）个连续单元挂回空闲链表，必要时拆成两块。
    final func insertRange(_ p: Ref, _ nu: Int) {
        var i = index(nu)
        if units(i) != nu {
            i -= 1
            let k = units(i)
            insertNode(p + UInt32(k) * ppmdUnit, nu - k - 1)
        }
        insertNode(p, i)
    }

    /// 返回 0 表示内存耗尽。
    final func allocUnitsRare(_ indx: Int) -> Ref {
        if glueCount == 0 {
            glueFreeBlocks()
            if freeList[indx] != 0 { return removeNode(indx) }
        }
        var i = indx
        repeat {
            i += 1
            if i == ppmdIndexes {
                let n = UInt32(units(indx)) * ppmdUnit
                glueCount &-= 1
                guard unitsStart - text > n else { return 0 }
                unitsStart -= n
                return unitsStart
            }
        } while freeList[i] == 0
        let r = removeNode(i)
        splitBlock(r, i, indx)
        return r
    }

    final func allocUnits(_ indx: Int) -> Ref {
        if freeList[indx] != 0 { return removeNode(indx) }
        let n = UInt32(units(indx)) * ppmdUnit
        if n <= hiUnit - loUnit {
            loUnit += n
            return loUnit - n
        }
        return allocUnitsRare(indx)
    }

    final func allocContext() -> Ref {
        if hiUnit != loUnit {
            hiUnit -= ppmdUnit
            return hiUnit
        }
        if freeList[0] != 0 { return removeNode(0) }
        return allocUnitsRare(0)
    }

    final func copyUnits(_ to: Ref, _ from: Ref, _ nu: Int) {
        memmove(mem + Int(to), mem + Int(from), nu * Int(ppmdUnit))
    }

    final func shrinkUnits(_ old: Ref, _ oldNU: Int, _ newNU: Int) -> Ref {
        let i0 = index(oldNU), i1 = index(newNU)
        if i0 == i1 { return old }
        if freeList[i1] != 0 {
            let p = removeNode(i1)
            copyUnits(p, old, newNU)
            insertNode(old, i0)
            return p
        }
        splitBlock(old, i0, i1)
        return old
    }

    final func resetMemory() {
        freeList.update(repeating: 0, count: ppmdIndexes)
        stamps.update(repeating: 0, count: ppmdIndexes)
        text = alignOffset
        hiUnit = text + size
        unitsStart = hiUnit - size / 8 / ppmdUnit * 7 * ppmdUnit
        loUnit = unitsStart
        glueCount = 0
    }
}
