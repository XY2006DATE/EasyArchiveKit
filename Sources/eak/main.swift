import EasyArchiveKit
import Foundation

let usage = """
用法：eak <list|test|extract|cat> [选项] <压缩包> [条目]

  -p, --password <密码>    省略时，如有需要会提示输入
  -o, --output <文件夹>    解压位置，默认为当前文件夹
      --overwrite          替换已有文件
      --skip               保留已有文件
      --skip-unsafe        跳过超出目标文件夹的路径与链接
      --encoding <名称>    文件名编码，例如 gb18030、shift_jis
"""

func fail(_ s: String, _ code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data((s + "\n").utf8))
    exit(code)
}

var args = Array(CommandLine.arguments.dropFirst())
var password: String?, output = ".", options = Archive.Options(), extraction = ExtractionOptions()
var positional: [String] = []
while !args.isEmpty {
    let a = args.removeFirst()
    func value() -> String {
        guard !args.isEmpty else { fail(usage, 2) }
        return args.removeFirst()
    }
    switch a {
    case "-p", "--password": password = value()
    case "-o", "--output": output = value()
    case "--overwrite": extraction.conflictPolicy = .overwrite
    case "--skip": extraction.conflictPolicy = .skip
    case "--skip-unsafe": extraction.skipsUnsafeEntries = true
    case "--encoding":
        let e = CFStringConvertIANACharSetNameToEncoding(value() as CFString)
        guard e != kCFStringEncodingInvalidId else { fail("未知编码", 2) }
        options.nameEncoding = String.Encoding(rawValue: CFStringConvertEncodingToNSStringEncoding(e))
    default: positional.append(a)
    }
}
guard positional.count == (positional.first == "cat" ? 3 : 2) else { fail(usage, 2) }
let (command, url) = (positional[0], URL(fileURLWithPath: positional[1]))

func prompt() -> String {
    guard isatty(STDIN_FILENO) != 0, let p = getpass("密码：") else { fail("需要密码") }
    return String(cString: p)
}

do {
    let archive: Archive
    do {
        archive = try await Archive(url: url, password: password, options: options)
    } catch ArchiveKitError.passwordRequired {
        password = prompt()
        archive = try await Archive(url: url, password: password, options: options)
    }
    if command != "list", archive.isEncrypted, password == nil { password = prompt() }
    switch command {
    case "list":
        for e in archive.entries {
            let size = e.size.map(String.init) ?? "?"
            print(String(repeating: " ", count: max(0, 12 - size.count)) + size, e.isEncrypted ? "*" : " ", e.path)
        }
    case "test":
        try await archive.test(password: password)
        print("正常：\(archive.entries.count) 个条目")
    case "cat":
        guard let e = archive.entries.first(where: { $0.path == positional[2] }) else { fail("没有这个条目") }
        try await archive.read(e, password: password) { try FileHandle.standardOutput.write(contentsOf: Data($0)) }
    case "extract":
        let r = try await archive.extract(to: URL(fileURLWithPath: output), password: password, options: extraction)
        for u in r.topLevelItems { print(u.path) }
        for e in r.skipped { print("已跳过：\(e.path)") }
    default: fail(usage, 2)
    }
} catch {
    fail(error.localizedDescription)
}
