# 测试样本

| 文件 | 来源 | 许可 |
| --- | --- | --- |
| `7z-*`、`zipx-*` | 7-Zip 26.02 生成，取自 SwiftArchive 的测试集 | `LICENSE.generated-7zip-zipx` |
| `libarchive-*` | libarchive 生成，取自 SwiftArchive 的测试集 | `LICENSE.generated-libarchive` |
| `rar5-*` | rarfile 项目的测试样本，由 WinRAR 生成 | `LICENSE.rarfile` |
| `gen-*` | 为本项目生成 | 与本项目相同 |

密码：默认 `open-sesame`，例外见 `FormatTests.password`。

`gen-*.rar` 与 `gen-lh*.lzh` 由脚本随机生成编码流得到，不是 WinRAR 或 LHA 的输出。其中的校验值取自
UnRAR 7.23 的解码结果，因此测试等价于与 UnRAR 逐字节比较；LZH 样本中 lh5、lh6、lh7 与 bsdtar 一致，
lh4 没有可用的对照工具。
