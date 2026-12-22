# EasyArchiveKit

**简体中文** · [English](README.en.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Русский](README.ru.md) · [हिन्दी](README.hi.md)

用 Swift 编写的解压库，支持主流压缩格式、密码与分卷，没有第三方依赖。

本库只负责解压，不创建压缩包。

## 通过 Swift Package Manager 安装

需要 Swift 6.0 或更高版本，支持 iOS 16+、macOS 13+ 和 visionOS 1+。

```swift
// 包依赖
.package(url: "https://github.com/XY2006DATE/EasyArchiveKit.git", from: "0.1.0")

// 目标依赖
.product(name: "EasyArchiveKit", package: "EasyArchiveKit")
```

## 示例

```swift
import EasyArchiveKit

let archive = try await Archive(url: url)
for entry in archive.entries {
    print(entry.path, entry.size ?? 0)
}
try await archive.extract(to: directory, password: "secret") { progress in
    print(progress.fractionCompleted ?? 0)
}
```

## 支持的格式

| 格式 | 压缩算法 | 加密 | 分卷 |
| --- | --- | --- | --- |
| ZIP、ZIPX、ZIP64 | Store、Deflate、Deflate64、BZip2、LZMA、XZ、Zstandard、PPMd | ZipCrypto、WinZip AES-128/192/256 | `.z01`、`.zip.001` |
| 7Z | LZMA、LZMA2、PPMd、Deflate、Deflate64、BZip2、Zstandard、LZ4，以及 BCJ、BCJ2、ARM64、Delta 等过滤器 | AES-256，含文件名加密 | `.7z.001` |
| RAR 2.9–4.x | LZ、PPMd、标准过滤器 | AES-128，含文件名加密 | `.part1.rar`、`.r00` |
| RAR5、RAR7 | LZ、全部过滤器 | AES-256，含文件名加密 | `.part1.rar` |
| TAR（ustar、GNU、PAX） | 可由下列任一单流格式压缩 | — | — |
| CPIO、AR、LZH（lh0、lh4–lh7） | — | — | — |
| 单流 | gz、bz2、xz、lzma、lz、zst、lz4、br、zlib、Z | — | — |

ZIP、7Z、RAR 的自解压程序也可以直接打开。格式根据文件内容识别，不依赖扩展名；Brotli 没有特征码，必须以 `.br` 结尾。

### 不支持

ISO、CAB、DMG；RAR 1.5 与 2.0 的压缩算法；自定义的 RAR 虚拟机过滤器；ZIP 的 PKWARE 强加密；TAR 稀疏文件；RISC-V 过滤器。
遇到这些内容时抛出 `unsupported` 或 `unknownFormat`，不会输出错误的数据。

## 密码

文件名没有加密时，打开压缩包不需要密码；文件名也加密时，缺少密码会抛出 `passwordRequired`。

```swift
do {
    archive = try await Archive(url: url, password: input)
} catch ArchiveKitError.passwordRequired {
    // 请用户输入密码
} catch ArchiveKitError.wrongPassword {
    // 请用户重新输入
}

if archive.isEncrypted, try await !archive.verifyPassword(input) {
    // 解压之前就能知道密码不正确
}
```

ZipCrypto、RAR4 与 7Z 没有可靠的密码校验值，库通过解码结果判断。因此这几种格式的加密数据如果损坏，也会报告为 `wrongPassword`。

## 安全

- **全有或全无**：内容先写入目标文件夹内的临时目录，通过校验后再移动到位。失败或取消时，目标文件夹保持原样；替换已有文件的过程中出错会恢复原文件。
- **路径**：拒绝包含 `..` 的路径；绝对路径按相对路径处理；不会经由符号链接写到目标文件夹之外。
- **链接**：符号链接的目标必须在目标文件夹内；设置 `skipsUnsafeLinks` 可只跳过不符合的链接。
- **资源**：可以限制总大小、膨胀比与条目数；解压前检查磁盘空间。
- **隔离标记**：压缩包来自互联网时，解压出的文件同样带有隔离标记，Gatekeeper 继续生效。

`ExtractionOptions.conflictPolicy` 决定如何处理同名项目：`rename`（默认，改名为“名称 2”）、`fail`、`skip` 或 `overwrite`。

## 沙盒中的分卷

沙盒 App 通常只有用户所选文件的权限，无法自行读取其他分卷。请让用户选中全部分卷，然后按顺序传入：

```swift
let archive = try await Archive(volumes: urls)
```

## 模块

| 模块 | 内容 |
| --- | --- |
| `EasyArchiveKit` | 公开接口与安全解压 |
| `EAKFormats` | 容器格式的解析 |
| `EAKCodecs` | 各压缩算法的解码器 |
| `EAKCrypto` | 解密、摘要、密钥派生 |
| `EAKCore` | 错误类型、数据模型、字节流协议 |

解码器、解密与校验都实现同一个拉取式协议 `ByteSource`，可以任意串联。数据以固定大小的缓冲区流过，内存占用取决于格式要求的字典，与文件大小无关。
只有 `EasyArchiveKit` 与它导出的 `EAKCore` 含有公开符号，其余模块使用 `package` 访问级别。

## 命令行工具

```sh
swift run -c release eak list 文件.7z
swift run -c release eak extract -p 密码 -o 输出文件夹 文件.rar
```

错误描述和 `eak` 的提示目前只有中文。面向其他语言的用户时，请根据 `ArchiveKitError` 的具体类型显示自己的文案。

## 测试

```sh
swift test
# 加大模糊测试的次数
EAK_FUZZ_ITERATIONS=200 swift test -c release --filter FuzzTests
```

## 许可

[Apache License 2.0](LICENSE.txt)。参考资料与测试样本的许可见 [NOTICE.md](NOTICE.md)。
