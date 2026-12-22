// swift-tools-version: 6.0
import PackageDescription

// 模块自下而上：
//   EAKCore     错误、数据模型、字节流协议
//   EAKCrypto   摘要、解密、密钥派生
//   EAKCodecs   单个压缩算法的解码器
//   EAKFormats  容器格式的解析
//   EasyArchiveKit  面向使用者的入口
let package = Package(
    name: "EasyArchiveKit",
    platforms: [.macOS(.v13), .iOS(.v16), .visionOS(.v1)],
    products: [
        .library(name: "EasyArchiveKit", targets: ["EasyArchiveKit"]),
        .executable(name: "eak", targets: ["eak"]),
    ],
    targets: [
        .target(name: "EAKCore"),
        .target(name: "EAKCrypto", dependencies: ["EAKCore"]),
        .target(name: "EAKCodecs", dependencies: ["EAKCore"]),
        .target(name: "EAKFormats", dependencies: ["EAKCore", "EAKCrypto", "EAKCodecs"]),
        .target(
            name: "EasyArchiveKit",
            dependencies: ["EAKCore", "EAKFormats"],
            resources: [.copy("PrivacyInfo.xcprivacy")]
        ),
        .executableTarget(name: "eak", dependencies: ["EasyArchiveKit"]),
        .testTarget(name: "EAKCryptoTests", dependencies: ["EAKCrypto"]),
        .testTarget(
            name: "EasyArchiveKitTests",
            dependencies: ["EasyArchiveKit"],
            resources: [.copy("Fixtures")]
        ),
    ]
)
