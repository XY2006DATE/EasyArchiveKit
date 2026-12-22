import EAKCore
import Foundation

/// PPMd 变体 H 模型（7Z、RAR3）。
final class PPMd7Model: PPMdMemory {
    private var minContext: Ref = 0
    private var maxContext: Ref = 0
    private var foundState: Ref = 0
    private var orderFall = 0
    var initEsc = 0
    private var prevSuccess = 0
    private var hiBitsFlag = 0
    private var maxOrder = 0
    private var runLength: Int32 = 0
    private var initRL: Int32 = 0

    private let ns2Indx: [UInt8]
    private let ns2BSIndx: [UInt8]
    private let binSumm = UnsafeMutablePointer<UInt16>.allocate(capacity: 128 * 64)
    private let see = UnsafeMutablePointer<PPMdSee>.allocate(capacity: 25 * 16 + 1)
    private static let dummySee = 25 * 16

    /// 逃逸符号的特殊返回值。
    static let end = -1
    static let error = -2

    override init(size: Int) throws {
        var ns: [UInt8] = [0, 1, 2]
        var m = 3, k = 1
        while ns.count < 256 {
            ns.append(UInt8(m))
            k -= 1
            if k == 0 { m += 1; k = m - 2 }
        }
        ns2Indx = ns
        ns2BSIndx = [0, 2] + [UInt8](repeating: 4, count: 9) + [UInt8](repeating: 6, count: 245)
        try super.init(size: size)
    }

    deinit { binSumm.deallocate(); see.deallocate() }

    @inline(__always) private func numStats(_ c: Ref) -> Int { Int(u16(c)) }
    @inline(__always) private func setNumStats(_ c: Ref, _ v: Int) { set16(c, v) }
    @inline(__always) private func hb2(_ s: UInt8) -> Int { s >= 0x40 ? 8 : 0 }

    func start(order: Int) {
        maxOrder = order
        restart()
        see[Self.dummySee] = PPMdSee(summ: 0, shift: 7, count: 64)
    }

    private func restart() {
        resetMemory()
        orderFall = maxOrder
        initRL = -Int32(min(maxOrder, 12)) - 1
        runLength = initRL
        prevSuccess = 0
        hiUnit -= ppmdUnit
        minContext = hiUnit
        maxContext = hiUnit
        setSuffix(minContext, 0)
        setNumStats(minContext, 256)
        setSummFreq(minContext, 257)
        foundState = loUnit
        setStats(minContext, loUnit)
        loUnit += 128 * ppmdUnit
        for i in 0..<256 {
            let s = foundState + UInt32(i) * 6
            set8(s, UInt8(i))
            setFreq(s, 1)
            setSuccessor(s, 0)
        }
        for i in 0..<128 {
            for k in 0..<8 {
                let v = UInt16((1 << 14) - ppmdInitBinEsc[k] / (i + 2))
                for m in stride(from: 0, to: 64, by: 8) { binSumm[i * 64 + k + m] = v }
            }
        }
        for i in 0..<25 {
            for k in 0..<16 { see[i * 16 + k] = PPMdSee(summ: UInt16((5 * i + 10) << 3), shift: 3, count: 4) }
        }
    }

    // 节点：stamp@0(16) nu@2(16) next@4 prev@8
    override func glueFreeBlocks() {
        let head = alignOffset + size
        var n = head
        glueCount = 255
        for i in 0..<ppmdIndexes {
            var next = freeList[i]
            freeList[i] = 0
            while next != 0 {
                let node = next
                next = u32(node)
                set32(node + 4, n)
                set32(n + 8, node)
                n = node
                set16(node, 0)
                set16(node + 2, units(i))
            }
        }
        set16(head, 1)
        set16(head + 2, 0)
        set32(head + 4, n)
        set32(n + 8, head)
        if loUnit != hiUnit { set16(loUnit, 1) }
        while n != head {
            var nu = Int(u16(n + 2))
            while true {
                let n2 = n + UInt32(nu) * ppmdUnit
                nu += Int(u16(n2 + 2))
                if u16(n2) != 0 || nu >= 0x10000 { break }
                set32(u32(n2 + 8) + 4, u32(n2 + 4))
                set32(u32(n2 + 4) + 8, u32(n2 + 8))
                set16(n + 2, nu)
            }
            n = u32(n + 4)
        }
        n = u32(head + 4)
        while n != head {
            var node = n
            let next = u32(n + 4)
            var nu = Int(u16(n + 2))
            while nu > 128 {
                insertNode(node, ppmdIndexes - 1)
                nu -= 128
                node += 128 * ppmdUnit
            }
            insertRange(node, nu)
            n = next
        }
    }

    private func findSymbol(_ c: Ref, _ sym: UInt8) -> Ref {
        var s = stats(c)
        while symbol(s) != sym { s += 6 }
        return s
    }

    private func createSuccessors(skip: Bool) -> Ref {
        var c = minContext
        let upBranch = successor(foundState)
        let fsym = symbol(foundState)
        return withUnsafeTemporaryAllocation(of: Ref.self, capacity: 65) { ps in
            var n = 0
            if !skip { ps[n] = foundState; n += 1 }
            while suffix(c) != 0 {
                c = suffix(c)
                let s = numStats(c) != 1 ? findSymbol(c, fsym) : oneState(c)
                if successor(s) != upBranch {
                    c = successor(s)
                    if n == 0 { return c }
                    break
                }
                ps[n] = s
                n += 1
            }
            let upSym = u8(upBranch)
            var upFreq: Int
            if numStats(c) == 1 {
                upFreq = freq(oneState(c))
            } else {
                let cf = freq(findSymbol(c, upSym)) - 1
                let s0 = summFreq(c) - numStats(c) - cf
                upFreq = 1 + (2 * cf <= s0 ? (5 * cf > s0 ? 1 : 0) : (2 * cf + 3 * s0 - 1) / max(2 * s0, 1))
            }
            while n > 0 {
                let c1 = allocContext()
                if c1 == 0 { return 0 }
                setNumStats(c1, 1)
                let s = oneState(c1)
                set8(s, upSym)
                setFreq(s, upFreq)
                setSuccessor(s, upBranch + 1)
                setSuffix(c1, c)
                n -= 1
                setSuccessor(ps[n], c1)
                c = c1
            }
            return c
        }
    }

    private func updateModel() {
        let fFreq = freq(foundState), fSym = symbol(foundState)
        var fSuccessor = successor(foundState)
        if fFreq < ppmdMaxFreq / 4, suffix(minContext) != 0 {
            let c = suffix(minContext)
            if numStats(c) == 1 {
                let s = oneState(c)
                if freq(s) < 32 { setFreq(s, freq(s) + 1) }
            } else {
                var s = stats(c)
                if symbol(s) != fSym {
                    repeat { s += 6 } while symbol(s) != fSym
                    if freq(s) >= freq(s - 6) {
                        swapStates(s, s - 6)
                        s -= 6
                    }
                }
                if freq(s) < ppmdMaxFreq - 9 {
                    setFreq(s, freq(s) + 2)
                    setSummFreq(c, summFreq(c) + 2)
                }
            }
        }
        if orderFall == 0 {
            minContext = createSuccessors(skip: true)
            maxContext = minContext
            if minContext == 0 { restart(); return }
            setSuccessor(foundState, minContext)
            return
        }
        set8(text, fSym)
        text += 1
        var succ = text
        if text >= unitsStart { restart(); return }
        if fSuccessor != 0 {
            if fSuccessor <= succ {
                fSuccessor = createSuccessors(skip: false)
                if fSuccessor == 0 { restart(); return }
            }
            orderFall -= 1
            if orderFall == 0 {
                succ = fSuccessor
                if maxContext != minContext { text -= 1 }
            }
        } else {
            setSuccessor(foundState, succ)
            fSuccessor = minContext
        }

        let ns = numStats(minContext)
        let s0 = summFreq(minContext) - ns - (freq(foundState) - 1)
        var c = maxContext
        while c != minContext {
            let ns1 = numStats(c)
            if ns1 != 1 {
                if ns1 & 1 == 0 {
                    let oldNU = ns1 >> 1, i = index(oldNU)
                    if i != index(oldNU + 1) {
                        let p = allocUnits(i + 1)
                        if p == 0 { restart(); return }
                        let old = stats(c)
                        copyUnits(p, old, oldNU)
                        insertNode(old, i)
                        setStats(c, p)
                    }
                }
                let sf = summFreq(c)
                setSummFreq(c, sf + (2 * ns1 < ns ? 1 : 0) + (4 * ns1 <= ns && sf <= 8 * ns1 ? 2 : 0))
            } else {
                let s = allocUnits(0)
                if s == 0 { restart(); return }
                copyState(s, oneState(c))
                setStats(c, s)
                let f = freq(s) < ppmdMaxFreq / 4 - 1 ? freq(s) << 1 : ppmdMaxFreq - 4
                setFreq(s, f)
                setSummFreq(c, f + initEsc + (ns > 3 ? 1 : 0))
            }
            var cf = 2 * freq(foundState) * (summFreq(c) + 6)
            let sf = s0 + summFreq(c)
            if cf < 6 * sf {
                cf = 1 + (cf > sf ? 1 : 0) + (cf >= 4 * sf ? 1 : 0)
                setSummFreq(c, summFreq(c) + 3)
            } else {
                cf = 4 + (cf >= 9 * sf ? 1 : 0) + (cf >= 12 * sf ? 1 : 0) + (cf >= 15 * sf ? 1 : 0)
                setSummFreq(c, summFreq(c) + cf)
            }
            let s = stats(c) + UInt32(ns1) * 6
            setSuccessor(s, succ)
            set8(s, fSym)
            setFreq(s, cf)
            setNumStats(c, ns1 + 1)
            c = suffix(c)
        }
        minContext = fSuccessor
        maxContext = fSuccessor
    }

    private func rescale() {
        let mc = minContext, st = stats(mc)
        var s = foundState
        let tmp = loadState(s)
        while s != st { copyState(s, s - 6); s -= 6 }
        storeState(s, tmp)
        var escFreq = summFreq(mc) - freq(s)
        let adder = orderFall != 0 ? 1 : 0
        setFreq(s, (freq(s) + 4 + adder) >> 1)
        var sum = freq(s)
        let n = numStats(mc)
        for _ in 1..<n {
            s += 6
            escFreq -= freq(s)
            setFreq(s, (freq(s) + adder) >> 1)
            sum += freq(s)
            if freq(s) > freq(s - 6) {
                var s1 = s
                let t = loadState(s), f = freq(s)
                repeat { copyState(s1, s1 - 6); s1 -= 6 } while s1 != st && f > freq(s1 - 6)
                storeState(s1, t)
            }
        }
        if freq(s) == 0 {
            var i = 0
            repeat { i += 1; s -= 6 } while freq(s) == 0
            escFreq += i
            setNumStats(mc, n - i)
            let n0 = (n + 1) >> 1
            if n - i == 1 {
                let t = loadState(st)
                var f = freq(st)
                repeat { f -= f >> 1; escFreq >>= 1 } while escFreq > 1
                insertNode(st, index(n0))
                foundState = oneState(mc)
                storeState(foundState, t)
                setFreq(foundState, f)
                return
            }
            let n1 = (n - i + 1) >> 1
            if n0 != n1 { setStats(mc, shrinkUnits(st, n0, n1)) }
        }
        setSummFreq(mc, sum + escFreq - (escFreq >> 1))
        foundState = stats(mc)
    }

    private func nextContext() {
        let c = successor(foundState)
        if orderFall == 0, c > text {
            minContext = c
            maxContext = c
        } else {
            updateModel()
        }
    }

    /// 解出一个字节，或返回 `end` / `error`。
    func decode(_ rc: inout PPMdRangeDecoder) throws -> Int {
        var mc = minContext
        if numStats(mc) != 1 {
            var s = stats(mc)
            let total = summFreq(mc)
            let count = Int(rc.threshold(UInt32(total)))
            var hi = freq(s)
            if count < hi {
                try rc.decode(0, UInt32(hi))
                foundState = s
                let sym = symbol(s)
                prevSuccess = 2 * hi > total ? 1 : 0
                runLength &+= Int32(prevSuccess)
                setSummFreq(mc, total + 4)
                setFreq(s, hi + 4)
                if hi + 4 > ppmdMaxFreq { rescale() }
                nextContext()
                return Int(sym)
            }
            prevSuccess = 0
            let n = numStats(mc)
            for _ in 1..<n {
                s += 6
                let f = freq(s)
                hi += f
                if hi > count {
                    try rc.decode(UInt32(hi - f), UInt32(f))
                    let sym = symbol(s)
                    setFreq(s, f + 4)
                    setSummFreq(mc, total + 4)
                    foundState = s
                    if f + 4 > freq(s - 6) {
                        swapStates(s, s - 6)
                        foundState = s - 6
                        if f + 4 > ppmdMaxFreq { rescale() }
                    }
                    nextContext()
                    return Int(sym)
                }
            }
            if count >= total { return Self.error }
            hiBitsFlag = hb2(symbol(foundState))
            try rc.decode(UInt32(hi), UInt32(total - hi))
            memset(mask, 0xFF, 256)
            var q = stats(mc)
            for _ in 0..<n { mask[Int(symbol(q))] = 0; q += 6 }
        } else {
            let one = oneState(mc)
            hiBitsFlag = hb2(symbol(foundState))
            let slot = (freq(one) - 1) * 64 + prevSuccess + Int(ns2BSIndx[numStats(suffix(mc)) - 1]) + hiBitsFlag
                + 2 * hb2(symbol(one)) + Int((runLength >> 26) & 0x20)
            let p = UInt32(binSumm[slot]), mean = (p + 32) >> 7
            if try rc.bit(p) {
                binSumm[slot] = UInt16(p + 128 - mean)
                foundState = one
                let sym = symbol(one)
                if freq(one) < 128 { setFreq(one, freq(one) + 1) }
                prevSuccess = 1
                runLength &+= 1
                nextContext()
                return Int(sym)
            }
            binSumm[slot] = UInt16(p - mean)
            initEsc = Int(ppmdExpEscape[Int((p - mean) >> 10)])
            memset(mask, 0xFF, 256)
            mask[Int(symbol(one))] = 0
            prevSuccess = 0
        }

        while true {
            let numMasked = numStats(minContext)
            mc = minContext
            repeat {
                orderFall += 1
                mc = suffix(mc)
                if mc == 0 { return Self.end }
            } while numStats(mc) == numMasked
            minContext = mc
            let n = numStats(mc)
            var hi = 0
            var s = stats(mc)
            for _ in 0..<n { hi += freq(s) & Int(mask[Int(symbol(s))]); s += 6 }

            // 逃逸频次估计
            let seeIndex: Int
            var esc = 1
            if n != 256 {
                let nonMasked = n - numMasked
                seeIndex = Int(ns2Indx[nonMasked - 1]) * 16
                    + (nonMasked < numStats(suffix(mc)) - n ? 1 : 0)
                    + (summFreq(mc) < 11 * n ? 2 : 0)
                    + (numMasked > nonMasked ? 4 : 0)
                    + hiBitsFlag
                let r = see[seeIndex].summ >> UInt16(see[seeIndex].shift)
                see[seeIndex].summ &-= r
                esc = max(Int(r), 1)
            } else {
                seeIndex = Self.dummySee
            }
            let total = hi + esc
            let count = Int(rc.threshold(UInt32(total)))
            if count < hi {
                s = stats(mc)
                var acc = 0
                while true {
                    acc += freq(s) & Int(mask[Int(symbol(s))])
                    if acc > count { break }
                    s += 6
                }
                let f = freq(s)
                try rc.decode(UInt32(acc - f), UInt32(f))
                see[seeIndex].update()
                foundState = s
                let sym = symbol(s)
                setSummFreq(mc, summFreq(mc) + 4)
                setFreq(s, f + 4)
                if f + 4 > ppmdMaxFreq { rescale() }
                runLength = initRL
                updateModel()
                return Int(sym)
            }
            if count >= total { return Self.error }
            try rc.decode(UInt32(hi), UInt32(total - hi))
            see[seeIndex].summ &+= UInt16(truncatingIfNeeded: total)
            s = stats(mc)
            for _ in 0..<n { mask[Int(symbol(s))] = 0; s += 6 }
        }
    }
}

/// 7Z 的 PPMd 流。
package final class PPMd7Source: ByteSource {
    private let model: PPMd7Model
    private var rc: PPMdRangeDecoder
    private var left: UInt64

    package init(_ src: any ByteSource, order: Int, memory: Int, outputSize: UInt64) throws {
        guard (2...64).contains(order), UInt64(memory) <= DecoderLimits.maxDictionary else {
            throw corrupted("PPMd 参数")
        }
        model = try PPMd7Model(size: memory)
        model.start(order: order)
        rc = try PPMdRangeDecoder(InputBuffer(src), carryless: false)
        left = outputSize
    }

    package func read(_ dst: UnsafeMutablePointer<UInt8>, _ count: Int) throws -> Int {
        let n = Int(min(UInt64(count), left))
        for i in 0..<n {
            let s = try model.decode(&rc)
            guard s >= 0 else { throw corrupted("PPMd 数据") }
            dst[i] = UInt8(s)
        }
        left -= UInt64(n)
        return n
    }
}
