# 第三方说明

EasyArchiveKit 不包含第三方源代码，运行时只链接系统自带的 zlib、Compression 与 CommonCrypto。
以下项目是理解格式时的参考：

- **LZMA SDK**（Igor Pavlov，公有领域）：LZMA、LZMA2、PPMd、BCJ、BCJ2 与 7Z 容器。
- **PPMd**（Dmitry Shkarin，公有领域）：PPMd 变体 H 与 I 的模型。
- **libarchive**（BSD 2-Clause，Copyright © Tim Kientzle 等）：RAR3 与 RAR5 的解码流程和标准过滤器。

开发时把 UnRAR 编译成独立程序，仅用来核对解码结果；没有使用它的源代码，也没有随包分发。

测试样本的来源与许可见 `Tests/EasyArchiveKitTests/Fixtures/README.md`。
