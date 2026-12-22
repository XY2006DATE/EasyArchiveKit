import Foundation

/// 没有声明编码的文件名的解码。一个压缩包内的名称一起判断，避免逐个猜测结果不一致。
struct TextDecoder {
    let encoding: String.Encoding

    static let gb18030 = make(.GB_18030_2000)
    static let shiftJIS = make(.dosJapanese)
    static let big5 = make(.dosChineseTrad)
    static let korean = make(.dosKorean)
    static let cp437 = make(.dosLatinUS)

    private static func make(_ e: CFStringEncodings) -> String.Encoding {
        String.Encoding(rawValue: CFStringConvertEncodingToNSStringEncoding(CFStringEncoding(e.rawValue)))
    }

    init(_ encoding: String.Encoding) { self.encoding = encoding }

    init(detecting names: [[UInt8]], preferred: String.Encoding?) {
        if let preferred { encoding = preferred; return }
        let raw = names.filter { $0.contains { $0 >= 0x80 } }
        if raw.allSatisfy({ String(validating: $0, as: UTF8.self) != nil }) { encoding = .utf8; return }
        var best = (score: 0.5, encoding: Self.cp437)
        for c in Self.candidates {
            var hits = 0, total = 0, ok = true
            for n in raw {
                guard let s = String(bytes: n, encoding: c), !s.unicodeScalars.contains(where: { $0.value == 0xFFFD || (0xE000...0xF8FF).contains($0.value) }) else { ok = false; break }
                let r = Self.score(n, s, c)
                hits += r.0
                total += r.1
            }
            guard ok, total > 0 else { continue }
            let score = Double(hits) / Double(total)
            if score > best.score { best = (score, c) }
        }
        encoding = best.encoding
    }

    /// 候选编码，系统首选语言对应的排在最前，得分相同时优先。
    private static var candidates: [String.Encoding] {
        var all = [gb18030, shiftJIS, big5, korean]
        let lang = Locale.preferredLanguages.first ?? ""
        let first: String.Encoding? = lang.hasPrefix("ja") ? shiftJIS : lang.hasPrefix("ko") ? korean
            : lang.hasPrefix("zh-Hant") ? big5 : nil
        if let first { all.removeAll { $0 == first }; all.insert(first, at: 0) }
        return all
    }

    /// 返回（常用字数，非 ASCII 字数）。
    private static func score(_ n: [UInt8], _ s: String, _ e: String.Encoding) -> (Int, Int) {
        if e == shiftJIS || e == korean {
            let wide = s.unicodeScalars.filter { $0.value >= 0x80 }
            let good = wide.filter {
                let v = $0.value
                return e == korean ? (0xAC00...0xD7A3).contains(v)
                    : (0x3000...0x30FF).contains(v) || (0x4E00...0x9FFF).contains(v) || (0xFF01...0xFF5E).contains(v)
            }
            // 假名是日文的有力证据；只有汉字时略低于中文编码。
            let kana = e == korean || wide.contains { (0x3040...0x30FF).contains($0.value) }
            return (good.count * 100 - (kana ? 0 : good.count * 15), wide.count * 100)
        }
        var i = 0, hits = 0, total = 0
        while i < n.count {
            if n[i] < 0x80 { i += 1; continue }
            total += 1
            if i + 1 < n.count {
                let a = n[i], b = n[i + 1]
                let common = e == gb18030
                    ? ((0xB0...0xD7).contains(a) || (0xA1...0xA3).contains(a)) && b >= 0xA1
                    : (0xA1...0xC6).contains(a) && ((0x40...0x7E).contains(b) || b >= 0xA1)
                if common { hits += e == gb18030 ? 95 : 90 }
            }
            i += 2
        }
        return (hits, total * 100)
    }

    func decode(_ b: [UInt8]) -> String {
        if let s = String(bytes: b, encoding: encoding) { return s }
        return String(decoding: b, as: UTF8.self)
    }
}

extension String {
    fileprivate init?(validating b: [UInt8], as: UTF8.Type) {
        guard let s = String(bytes: b, encoding: .utf8) else { return nil }
        self = s
    }
}
