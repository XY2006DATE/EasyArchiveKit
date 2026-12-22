import EasyArchiveKit
import Foundation

let fixtures = Bundle.module.resourceURL!.appendingPathComponent("Fixtures")
func fixture(_ name: String) -> URL { fixtures.appendingPathComponent(name) }

/// 测试结束时自动删除的临时文件夹。
final class TemporaryDirectory {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("eak-\(UUID().uuidString)")
    init() throws { try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true) }
    deinit { try? FileManager.default.removeItem(at: url) }

    func write(_ s: String, _ path: String) throws {
        let u = url.appendingPathComponent(path)
        try FileManager.default.createDirectory(at: u.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(s.utf8).write(to: u)
    }
    func text(_ path: String) -> String? { try? String(contentsOf: url.appendingPathComponent(path), encoding: .utf8) }
    /// 全部相对路径，包含隐藏文件。
    var tree: [String] { (try? FileManager.default.subpathsOfDirectory(atPath: url.path).sorted()) ?? [] }
}

/// 构造最简单的 TAR，用于安全与冲突测试。
struct TarBuilder {
    private(set) var data = Data()

    mutating func add(_ path: String, _ body: String = "", type: Character = "0", link: String = "", mode: Int = 0o644) {
        var h = [UInt8](repeating: 0, count: 512)
        func put(_ s: String, _ at: Int) { for (i, b) in s.utf8.enumerated() { h[at + i] = b } }
        put(path, 0)
        put(String(format: "%07o", mode), 100)
        put(String(format: "%011o", body.utf8.count), 124)
        put("00000000000", 136)
        put("        ", 148)
        put(String(type), 156)
        put(link, 157)
        put("ustar\u{0}00", 257)
        put(String(format: "%06o\u{0}", h.reduce(0) { $0 + Int($1) }), 148)
        data.append(contentsOf: h)
        data.append(contentsOf: Array(body.utf8))
        data.append(Data(count: (512 - body.utf8.count % 512) % 512))
    }

    func archive() async throws -> Archive { try await Archive(data: data + Data(count: 1024)) }
}
