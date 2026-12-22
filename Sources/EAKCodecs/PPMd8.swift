import EAKCore
import Foundation

/// PPMd 变体 I 修订 1 模型（ZIP 方法 98）。
/// 与变体 H 不同，`NumStats` 存的是符号数减一，且内存耗尽时可以裁剪模型。
final class PPMd8Model: PPMdMemory {
    private static let empty: UInt32 = 0xFFFF_FFFF
    private static let dummySee = 24 * 32

    private var minContext: Ref = 0
    private var maxContext: Ref = 0
    private var foundState: Ref = 0
    private var orderFall = 0
    private var initEsc = 0
    private var prevSuccess = 0
    private var maxOrder = 0
    private var runLength: Int32 = 0
    private var initRL: Int32 = 0
    private var cutOff = false

    private let ns2Indx: [UInt8]
    private let ns2BSIndx: [UInt8]
    private let binSumm = UnsafeMutablePointer<UInt16>.allocate(capacity: 25 * 64)
    private let see = UnsafeMutablePointer<PPMdSee>.allocate(capacity: 24 * 32 + 1)

    override init(size: Int) throws {
        var ns: [UInt8] = [0, 1, 2, 3, 4]
        var m = 5, k = 1
        while ns.count < 260 {
            ns.append(UInt8(m))
            k -= 1
            if k == 0 { m += 1; k = m - 4 }
        }
        ns2Indx = ns
        ns2BSIndx = [0, 2] + [UInt8](repeating: 4, count: 9) + [UInt8](repeating: 6, count: 245)
        try super.init(size: size)
    }

    deinit { binSumm.deallocate(); see.deallocate() }

    // 上下文开头：numStats@0(8) flags@1(8)
    @inline(__always) private func numStats(_ c: Ref) -> Int { Int(u8(c)) }
    @inline(__always) private func setNumStats(_ c: Ref, _ v: Int) { set8(c, UInt8(truncatingIfNeeded: v)) }
    @inline(__always) private func flags(_ c: Ref) -> Int { Int(u8(c + 1)) }
    @inline(__always) private func setFlags(_ c: Ref, _ v: Int) { set8(c + 1, UInt8(truncatingIfNeeded: v)) }
    @inline(__always) private func hi8(_ s: UInt8) -> Int { s >= 0x40 ? 8 : 0 }

    func start(order: Int, cutOff: Bool) {
        maxOrder = order
        self.cutOff = cutOff
        restart()
        see[Self.dummySee] = PPMdSee(summ: 0, shift: 7, count: 64)
    }

    // 节点：stamp@0 next@4 nu@8，均为 32 位
    override func insertNode(_ node: Ref, _ indx: Int) {
        set32(node, Self.empty)
        set32(node + 4, freeList[indx])
        set32(node + 8, UInt32(units(indx)))
        freeList[indx] = node
        stamps[indx] &+= 1
    }
    override func removeNode(_ indx: Int) -> Ref {
        let node = freeList[indx]
        freeList[indx] = u32(node + 4)
        stamps[indx] &-= 1
        return node
    }

    override func glueFreeBlocks() {
        var head: Ref = 0
        var prev: Ref = 0 // 0 表示链表头
        glueCount = 1 << 13
        stamps.update(repeating: 0, count: ppmdIndexes)
        if loUnit != hiUnit { set32(loUnit, 0) }
        for i in 0..<ppmdIndexes {
            var next = freeList[i]
            freeList[i] = 0
            while next != 0 {
                let node = next
                if u32(node + 8) != 0 {
                    if prev == 0 { head = node } else { set32(prev, node) }
                    prev = node + 4
                    while true {
                        let n2 = node + u32(node + 8) * ppmdUnit
                        if u32(n2) != Self.empty { break }
                        set32(node + 8, u32(node + 8) + u32(n2 + 8))
                        set32(n2 + 8, 0)
                    }
                }
                next = u32(node + 4)
            }
        }
        if prev == 0 { head = 0 } else { set32(prev, 0) }
        while head != 0 {
            var node = head
            head = u32(node + 4)
            var nu = Int(u32(node + 8))
            if nu == 0 { continue }
            while nu > 128 {
                insertNode(node, ppmdIndexes - 1)
                nu -= 128
                node += 128 * ppmdUnit
            }
            insertRange(node, nu)
        }
    }

    private func specialFreeUnit(_ p: Ref) {
        if p != unitsStart { insertNode(p, 0) } else { unitsStart += ppmdUnit }
    }

    private func moveUnitsUp(_ old: Ref, _ nu: Int) -> Ref {
        let i = index(nu)
        if old > unitsStart + 16 * 1024 || old > freeList[i] { return old }
        let p = removeNode(i)
        copyUnits(p, old, nu)
        if old != unitsStart { insertNode(old, i) } else { unitsStart += UInt32(units(i)) * ppmdUnit }
        return p
    }

    private func expandTextArea() {
        var count = [Int](repeating: 0, count: ppmdIndexes)
        if loUnit != hiUnit { set32(loUnit, 0) }
        var node = unitsStart
        while u32(node) == Self.empty {
            set32(node, 0)
            let nu = Int(u32(node + 8))
            count[index(nu)] += 1
            node += UInt32(nu) * ppmdUnit
        }
        unitsStart = node
        for i in 0..<ppmdIndexes where count[i] != 0 {
            var link: Ref = 0
            while count[i] != 0 {
                var node = link == 0 ? freeList[i] : u32(link)
                while u32(node) == 0 {
                    let next = u32(node + 4)
                    if link == 0 { freeList[i] = next } else { set32(link, next) }
                    node = next
                    stamps[i] &-= 1
                    count[i] -= 1
                    if count[i] == 0 { break }
                }
                link = node + 4
            }
        }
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
        setNumStats(minContext, 255)
        setFlags(minContext, 0)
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
        var i = 0
        for m in 0..<25 {
            while Int(ns2Indx[i]) == m { i += 1 }
            for k in 0..<8 {
                let v = UInt16((1 << 14) - ppmdInitBinEsc[k] / (i + 1))
                for r in stride(from: 0, to: 64, by: 8) { binSumm[m * 64 + k + r] = v }
            }
        }
        i = 0
        for m in 0..<24 {
            while Int(ns2Indx[i + 3]) == m + 3 { i += 1 }
            for k in 0..<32 { see[m * 32 + k] = PPMdSee(summ: UInt16((2 * i + 5) << 3), shift: 3, count: 7) }
        }
    }

    private func refresh(_ c: Ref, _ oldNU: Int, _ scale: Int) {
        let n = numStats(c)
        var s = shrinkUnits(stats(c), oldNU, (n + 2) >> 1)
        setStats(c, s)
        var fl = (flags(c) & (0x10 + 0x04 * scale)) + hi8(symbol(s))
        var esc = summFreq(c) - freq(s)
        setFreq(s, (freq(s) + scale) >> scale)
        var sum = freq(s)
        for _ in 0..<n {
            s += 6
            esc -= freq(s)
            setFreq(s, (freq(s) + scale) >> scale)
            sum += freq(s)
            fl |= hi8(symbol(s))
        }
        setSummFreq(c, sum + ((esc + scale) >> scale))
        setFlags(c, fl)
    }

    /// 递归裁剪高阶上下文；深度不超过 maxOrder（≤ 16）。
    private func cut(_ c: Ref, _ order: Int) -> Ref {
        if numStats(c) == 0 {
            let s = oneState(c)
            if successor(s) >= unitsStart {
                setSuccessor(s, order < maxOrder ? cut(successor(s), order + 1) : 0)
                if successor(s) != 0 || order <= 9 { return c }
            }
            specialFreeUnit(c)
            return 0
        }
        let n = numStats(c), nu = (n + 2) >> 1
        setStats(c, moveUnitsUp(stats(c), nu))
        var i = n
        for j in stride(from: n, through: 0, by: -1) {
            let s = stats(c) + UInt32(j) * 6
            if successor(s) < unitsStart {
                let s2 = stats(c) + UInt32(i) * 6
                i -= 1
                setSuccessor(s, 0)
                swapStates(s, s2)
            } else {
                setSuccessor(s, order < maxOrder ? cut(successor(s), order + 1) : 0)
            }
        }
        if i != n, order != 0 {
            setNumStats(c, i)
            let s = stats(c)
            if i < 0 {
                insertNode(s, index(nu))
                specialFreeUnit(c)
                return 0
            }
            if i == 0 {
                setFlags(c, (flags(c) & 0x10) + hi8(symbol(s)))
                copyState(oneState(c), s)
                insertNode(s, index(nu))
                setFreq(oneState(c), (freq(oneState(c)) + 11) >> 3)
            } else {
                refresh(c, nu, summFreq(c) > 16 * i ? 1 : 0)
            }
        }
        return c
    }

    private var usedMemory: UInt32 {
        var v: UInt32 = 0
        for i in 0..<ppmdIndexes { v &+= stamps[i] &* UInt32(units(i)) }
        return size &- (hiUnit - loUnit) &- (unitsStart - text) &- v &* ppmdUnit
    }

    private func restore(_ c1: Ref) {
        text = alignOffset
        var c = maxContext
        while c != c1 {
            setNumStats(c, numStats(c) - 1)
            if numStats(c) == 0 {
                let s = stats(c)
                setFlags(c, (flags(c) & 0x10) + hi8(symbol(s)))
                copyState(oneState(c), s)
                specialFreeUnit(s)
                setFreq(oneState(c), (freq(oneState(c)) + 11) >> 3)
            } else {
                refresh(c, (numStats(c) + 3) >> 1, 0)
            }
            c = suffix(c)
        }
        while c != minContext {
            if numStats(c) == 0 {
                let s = oneState(c)
                setFreq(s, freq(s) - (freq(s) >> 1))
            } else {
                setSummFreq(c, summFreq(c) + 4)
                if summFreq(c) > 128 + 4 * numStats(c) { refresh(c, (numStats(c) + 2) >> 1, 1) }
            }
            c = suffix(c)
        }
        if !cutOff || usedMemory < size >> 1 {
            restart()
        } else {
            while suffix(maxContext) != 0 { maxContext = suffix(maxContext) }
            repeat {
                _ = cut(maxContext, 0)
                expandTextArea()
            } while usedMemory > 3 * (size >> 2)
            glueCount = 0
            orderFall = maxOrder
        }
    }

    private func findSymbol(_ c: Ref, _ sym: UInt8) -> Ref {
        var s = stats(c)
        while symbol(s) != sym { s += 6 }
        return s
    }

    private func createSuccessors(skip: Bool, _ first: Ref, _ from: Ref) -> Ref {
        var c = from, s1 = first
        let upBranch = successor(foundState), fsym = symbol(foundState)
        return withUnsafeTemporaryAllocation(of: Ref.self, capacity: 18) { ps in
            var n = 0
            if !skip { ps[n] = foundState; n += 1 }
            while suffix(c) != 0 {
                c = suffix(c)
                let s: Ref
                if s1 != 0 {
                    s = s1
                    s1 = 0
                } else if numStats(c) != 0 {
                    s = findSymbol(c, fsym)
                    if freq(s) < ppmdMaxFreq - 9 {
                        setFreq(s, freq(s) + 1)
                        setSummFreq(c, summFreq(c) + 1)
                    }
                } else {
                    s = oneState(c)
                    if numStats(suffix(c)) == 0, freq(s) < 24 { setFreq(s, freq(s) + 1) }
                }
                if successor(s) != upBranch {
                    c = successor(s)
                    if n == 0 { return c }
                    break
                }
                ps[n] = s
                n += 1
            }
            let upSym = u8(upBranch)
            let fl = (fsym >= 0x40 ? 0x10 : 0) + hi8(upSym)
            var upFreq: Int
            if numStats(c) == 0 {
                upFreq = freq(oneState(c))
            } else {
                let cf = freq(findSymbol(c, upSym)) - 1
                let s0 = summFreq(c) - numStats(c) - cf
                upFreq = 1 + (2 * cf <= s0 ? (5 * cf > s0 ? 1 : 0) : (cf + 2 * s0 - 3) / max(s0, 1))
            }
            while n > 0 {
                let c1 = allocContext()
                if c1 == 0 { return 0 }
                setNumStats(c1, 0)
                setFlags(c1, fl)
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

    private func reduceOrder(_ first: Ref, _ from: Ref) -> Ref {
        var c = from, s1 = first
        let c1 = c, upBranch = text, fsym = symbol(foundState)
        var s: Ref
        setSuccessor(foundState, upBranch)
        orderFall += 1
        while true {
            if s1 != 0 {
                c = suffix(c)
                s = s1
                s1 = 0
            } else {
                if suffix(c) == 0 { return c }
                c = suffix(c)
                if numStats(c) != 0 {
                    s = findSymbol(c, fsym)
                    if freq(s) < ppmdMaxFreq - 9 {
                        setFreq(s, freq(s) + 2)
                        setSummFreq(c, summFreq(c) + 2)
                    }
                } else {
                    s = oneState(c)
                    if freq(s) < 32 { setFreq(s, freq(s) + 1) }
                }
            }
            if successor(s) != 0 { break }
            setSuccessor(s, upBranch)
            orderFall += 1
        }
        if successor(s) <= upBranch {
            let saved = foundState
            foundState = s
            setSuccessor(s, createSuccessors(skip: false, 0, c))
            foundState = saved
        }
        if orderFall == 1, c1 == maxContext {
            setSuccessor(foundState, successor(s))
            text -= 1
        }
        return successor(s)
    }

    private func updateModel() {
        let fFreq = freq(foundState), fSym = symbol(foundState)
        var fSuccessor = successor(foundState)
        var s: Ref = 0
        if fFreq < ppmdMaxFreq / 4, suffix(minContext) != 0 {
            let c = suffix(minContext)
            if numStats(c) == 0 {
                s = oneState(c)
                if freq(s) < 32 { setFreq(s, freq(s) + 1) }
            } else {
                s = stats(c)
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
        var c = maxContext
        if orderFall == 0, fSuccessor != 0 {
            let cs = createSuccessors(skip: true, s, minContext)
            setSuccessor(foundState, cs)
            if cs == 0 { restore(c) } else { maxContext = cs }
            return
        }
        set8(text, fSym)
        text += 1
        var succ = text
        if text >= unitsStart { restore(c); return }
        if fSuccessor == 0 {
            fSuccessor = reduceOrder(s, minContext)
            if fSuccessor == 0 { restore(c); return }
        } else if fSuccessor < unitsStart {
            fSuccessor = createSuccessors(skip: false, s, minContext)
            if fSuccessor == 0 { restore(c); return }
        }
        orderFall -= 1
        if orderFall == 0 {
            succ = fSuccessor
            if maxContext != minContext { text -= 1 }
        }
        let ns = numStats(minContext)
        let s0 = summFreq(minContext) - ns - fFreq
        let flag = hi8(fSym)
        while c != minContext {
            let ns1 = numStats(c)
            if ns1 != 0 {
                if ns1 & 1 != 0 {
                    let oldNU = (ns1 + 1) >> 1, i = index(oldNU)
                    if i != index(oldNU + 1) {
                        let p = allocUnits(i + 1)
                        if p == 0 { restore(c); return }
                        let old = stats(c)
                        copyUnits(p, old, oldNU)
                        insertNode(old, i)
                        setStats(c, p)
                    }
                }
                setSummFreq(c, summFreq(c) + (3 * ns1 + 1 < ns ? 1 : 0))
            } else {
                let s2 = allocUnits(0)
                if s2 == 0 { restore(c); return }
                copyState(s2, oneState(c))
                setStats(c, s2)
                let f = freq(s2) < ppmdMaxFreq / 4 - 1 ? freq(s2) << 1 : ppmdMaxFreq - 4
                setFreq(s2, f)
                setSummFreq(c, f + initEsc + (ns > 2 ? 1 : 0))
            }
            var cf = 2 * fFreq * (summFreq(c) + 6)
            let sf = s0 + summFreq(c)
            if cf < 6 * sf {
                cf = 1 + (cf > sf ? 1 : 0) + (cf >= 4 * sf ? 1 : 0)
                setSummFreq(c, summFreq(c) + 4)
            } else {
                cf = 4 + (cf > 9 * sf ? 1 : 0) + (cf > 12 * sf ? 1 : 0) + (cf > 15 * sf ? 1 : 0)
                setSummFreq(c, summFreq(c) + cf)
            }
            let s2 = stats(c) + UInt32(ns1 + 1) * 6
            setSuccessor(s2, succ)
            set8(s2, fSym)
            setFreq(s2, cf)
            setFlags(c, flags(c) | flag)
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
        for _ in 0..<n {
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
            let n0 = (n + 2) >> 1
            if n - i == 0 {
                let t = loadState(st)
                let f = min((2 * freq(st) + escFreq - 1) / max(escFreq, 1), ppmdMaxFreq / 3)
                insertNode(st, index(n0))
                foundState = oneState(mc)
                storeState(foundState, t)
                setFreq(foundState, f)
                setFlags(mc, (flags(mc) & 0x10) + hi8(symbol(foundState)))
                return
            }
            let n1 = (n - i + 2) >> 1
            if n0 != n1 { setStats(mc, shrinkUnits(st, n0, n1)) }
            var fl = flags(mc) & ~0x08
            s = stats(mc)
            for _ in 0...(n - i) { fl |= hi8(symbol(s)); s += 6 }
            setFlags(mc, fl)
        }
        setSummFreq(mc, sum + escFreq - (escFreq >> 1))
        setFlags(mc, flags(mc) | 0x4)
        foundState = stats(mc)
    }

    private func nextContext() {
        let c = successor(foundState)
        if orderFall == 0, c >= unitsStart {
            maxContext = c
        } else {
            updateModel()
        }
        minContext = maxContext
    }

    func decode(_ rc: inout PPMdRangeDecoder) throws -> Int {
        var mc = minContext
        if numStats(mc) != 0 {
            var s = stats(mc)
            let total = summFreq(mc)
            let count = Int(rc.threshold(UInt32(total)))
            var hi = freq(s)
            if count < hi {
                try rc.decode(0, UInt32(hi))
                foundState = s
                let sym = symbol(s)
                prevSuccess = 2 * hi >= total ? 1 : 0
                runLength &+= Int32(prevSuccess)
                setSummFreq(mc, total + 4)
                setFreq(s, hi + 4)
                if hi + 4 > ppmdMaxFreq { rescale() }
                nextContext()
                return Int(sym)
            }
            prevSuccess = 0
            let n = numStats(mc)
            for _ in 0..<n {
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
            if count >= total { return PPMd7Model.error }
            try rc.decode(UInt32(hi), UInt32(total - hi))
            memset(mask, 0xFF, 256)
            var q = stats(mc)
            for _ in 0...n { mask[Int(symbol(q))] = 0; q += 6 }
        } else {
            let one = oneState(mc)
            let slot = Int(ns2Indx[freq(one) - 1]) * 64 + Int(ns2BSIndx[numStats(suffix(mc))])
                + prevSuccess + flags(mc) + Int((runLength >> 26) & 0x20)
            let p = UInt32(binSumm[slot]), mean = (p + 32) >> 7
            if try rc.bit(p) {
                binSumm[slot] = UInt16(p + 128 - mean)
                foundState = one
                let sym = symbol(one)
                if freq(one) < 196 { setFreq(one, freq(one) + 1) }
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
                if mc == 0 { return PPMd7Model.end }
            } while numStats(mc) == numMasked
            minContext = mc
            let n = numStats(mc)
            var hi = 0
            var s = stats(mc)
            for _ in 0...n { hi += freq(s) & Int(mask[Int(symbol(s))]); s += 6 }

            let seeIndex: Int
            var esc = 1
            if n != 0xFF {
                seeIndex = (Int(ns2Indx[n + 2]) - 3) * 32
                    + (summFreq(mc) > 11 * (n + 1) ? 1 : 0)
                    + (2 * n < numStats(suffix(mc)) + numMasked ? 2 : 0)
                    + flags(mc)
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
                minContext = maxContext
                return Int(sym)
            }
            if count >= total { return PPMd7Model.error }
            try rc.decode(UInt32(hi), UInt32(total - hi))
            see[seeIndex].summ &+= UInt16(truncatingIfNeeded: total)
            s = stats(mc)
            for _ in 0...n { mask[Int(symbol(s))] = 0; s += 6 }
        }
    }
}

/// ZIP 的 PPMd 流，开头两字节是参数。
package final class PPMd8Source: ByteSource {
    private let model: PPMd8Model
    private var rc: PPMdRangeDecoder
    private var left: UInt64

    package init(_ src: any ByteSource, outputSize: UInt64) throws {
        let input = InputBuffer(src)
        let v = Int(try input.le16())
        let order = (v & 0xF) + 1, memory = ((v >> 4 & 0xFF) + 1) << 20, method = v >> 12
        guard order >= 2, method <= 1 else { throw ArchiveKitError.unsupported("PPMd 参数") }
        model = try PPMd8Model(size: memory)
        model.start(order: order, cutOff: method == 1)
        rc = try PPMdRangeDecoder(input, carryless: true)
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
