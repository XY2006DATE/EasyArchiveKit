import Foundation

/// 根据命名规则找出同一压缩包的全部分卷，按数据顺序返回。
enum VolumeSet {
    static func locate(_ url: URL) -> [URL] {
        let dir = url.deletingLastPathComponent(), name = url.lastPathComponent
        func existing(_ n: String) -> URL? {
            let u = dir.appendingPathComponent(n)
            return FileManager.default.fileExists(atPath: u.path) ? u : nil
        }
        func series(from first: Int, _ make: (Int) -> String) -> [URL] {
            var out: [URL] = []
            while let u = existing(make(first + out.count)) { out.append(u) }
            return out
        }
        /// 传入的文件必须属于找到的序列，否则说明中间缺卷。
        func check(_ s: [URL]) -> [URL]? { s.contains { $0.lastPathComponent == name } ? s : nil }

        // name.part01.rar
        if let m = match(name, #"^(.*\.part)(\d+)(\.(?:rar|exe))$"#) {
            let s = series(from: 1) { m[1] + pad($0, m[2].count) + m[3] }
            // 第一卷可能是自解压程序。
            if s.isEmpty, let exe = existing(m[1] + pad(1, m[2].count) + ".exe") {
                return check([exe] + series(from: 2) { m[1] + pad($0, m[2].count) + ".rar" }) ?? [url]
            }
            return check(s) ?? [url]
        }
        // name.7z.001
        if let m = match(name, #"^(.*\.)(\d{3,})$"#), Int(m[2]) != nil {
            return check(series(from: 1) { m[1] + pad($0, m[2].count) }) ?? [url]
        }
        // name.rar, name.r00 … name.r99, name.s00 …
        if let m = match(name, #"^(.*\.)(rar|r\d\d)$"#) {
            let upper = m[2].first == "R"
            guard let first = existing(m[1] + (upper ? "RAR" : "rar")) else { return [url] }
            let rest = series(from: 0) { i in
                let letter = String(UnicodeScalar(UInt8(min(122, 114 + i / 100))))
                return m[1] + (upper ? letter.uppercased() : letter) + pad(i % 100, 2)
            }
            return check([first] + rest) ?? [url]
        }
        // name.z01, name.z02 … name.zip
        if let m = match(name, #"^(.*\.)(zipx?|zx?\d\d+)$"#) {
            let x = m[2].lowercased().hasPrefix("zx") || m[2].lowercased() == "zipx"
            let upper = m[2].first == "Z"
            func styled(_ s: String) -> String { upper ? s.uppercased() : s }
            guard let last = existing(m[1] + styled(x ? "zipx" : "zip")) else { return [url] }
            return check(series(from: 1) { m[1] + styled(x ? "zx" : "z") + pad($0, 2) } + [last]) ?? [url]
        }
        return [url]
    }

    private static func pad(_ n: Int, _ width: Int) -> String {
        let s = String(n)
        return String(repeating: "0", count: max(0, width - s.count)) + s
    }

    private static func match(_ s: String, _ pattern: String) -> [String]? {
        guard let re = try? NSRegularExpression(pattern: pattern, options: .caseInsensitive),
              let m = re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) else { return nil }
        return (0..<m.numberOfRanges).map { Range(m.range(at: $0), in: s).map { String(s[$0]) } ?? "" }
    }
}
