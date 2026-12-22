# EasyArchiveKit

[简体中文](README.md) · [English](README.en.md) · **日本語** · [한국어](README.ko.md) · [Русский](README.ru.md) · [हिन्दी](README.hi.md)

Swift で書かれたアーカイブ展開ライブラリです。主要な圧縮形式、パスワード、分割アーカイブに対応し、サードパーティへの依存はありません。

このライブラリは展開専用で、アーカイブの作成には対応していません。

## Swift Package Manager でのインストール

Swift 6.0 以降が必要です。iOS 16 以降、macOS 13 以降、visionOS 1 以降に対応しています。

```swift
// パッケージの依存関係
.package(url: "https://github.com/XY2006DATE/EasyArchiveKit.git", from: "0.1.0")

// ターゲットの依存関係
.product(name: "EasyArchiveKit", package: "EasyArchiveKit")
```

## 使用例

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

## 対応形式

| 形式 | 圧縮方式 | 暗号化 | 分割 |
| --- | --- | --- | --- |
| ZIP、ZIPX、ZIP64 | Store、Deflate、Deflate64、BZip2、LZMA、XZ、Zstandard、PPMd | ZipCrypto、WinZip AES-128/192/256 | `.z01`、`.zip.001` |
| 7Z | LZMA、LZMA2、PPMd、Deflate、Deflate64、BZip2、Zstandard、LZ4、および BCJ、BCJ2、ARM64、Delta などのフィルター | AES-256（ファイル名の暗号化を含む） | `.7z.001` |
| RAR 2.9–4.x | LZ、PPMd、標準フィルター | AES-128（ファイル名の暗号化を含む） | `.part1.rar`、`.r00` |
| RAR5、RAR7 | LZ、すべてのフィルター | AES-256（ファイル名の暗号化を含む） | `.part1.rar` |
| TAR（ustar、GNU、PAX） | 下記の単一ストリーム形式のいずれか | — | — |
| CPIO、AR、LZH（lh0、lh4～lh7） | — | — | — |
| 単一ストリーム | gz、bz2、xz、lzma、lz、zst、lz4、br、zlib、Z | — | — |

ZIP、7Z、RAR の自己解凍プログラムも直接開けます。形式は拡張子ではなくファイルの内容から判定します。ただし、Brotli には識別用のシグネチャがないため、ファイル名の末尾が `.br` である必要があります。

### 非対応

ISO、CAB、DMG、RAR 1.5 と 2.0 の圧縮方式、独自の RAR 仮想マシンフィルター、ZIP の PKWARE 強力暗号化、TAR のスパースファイル、RISC-V フィルターには対応していません。
これらを検出すると `unsupported` または `unknownFormat` をスローし、誤ったデータは出力しません。

## パスワード

ファイル名が暗号化されていなければ、パスワードなしでアーカイブを開けます。ファイル名も暗号化されている場合、パスワードを指定しないと `passwordRequired` がスローされます。

```swift
do {
    archive = try await Archive(url: url, password: input)
} catch ArchiveKitError.passwordRequired {
    // ユーザーにパスワードの入力を求める
} catch ArchiveKitError.wrongPassword {
    // ユーザーに再入力を求める
}

if archive.isEncrypted, try await !archive.verifyPassword(input) {
    // 展開前にパスワードの誤りがわかる
}
```

ZipCrypto、RAR4、7Z にはパスワードを確実に検証できる値がないため、デコード結果から正誤を判断します。そのため、これらの形式では、暗号化データが破損している場合も `wrongPassword` として報告されます。

## 安全性

- **すべて成功するか、何も変えないか**：内容はまず展開先フォルダ内の一時ディレクトリに書き込み、検証に通ってから本来の場所へ移動します。失敗やキャンセルの場合、展開先フォルダは元のまま残ります。既存ファイルの置き換え中にエラーが起きた場合は、元のファイルを復元します。
- **パス**：`..` を含むパスは拒否し、絶対パスは相対パスとして扱います。シンボリックリンクを経由して展開先フォルダの外に書き込むことはありません。
- **リンク**：シンボリックリンクの参照先は展開先フォルダ内でなければなりません。`skipsUnsafeLinks` を設定すると、条件を満たさないリンクだけをスキップします。
- **リソース**：合計サイズ、展開比率、エントリ数を制限できます。展開前にディスクの空き容量を確認します。
- **隔離属性**：インターネットから取得したアーカイブの場合、展開したファイルにも隔離属性が付き、Gatekeeper が引き続き機能します。

同名の項目がある場合の処理は `ExtractionOptions.conflictPolicy` で指定します。`rename`（デフォルト。「名前 2」に変更）、`fail`、`skip`、`overwrite` から選べます。

## サンドボックス環境での分割アーカイブ

サンドボックス化されたアプリは通常、ユーザーが選択したファイルにしかアクセスできず、残りの分割ファイルを自動では読み込めません。ユーザーにすべての分割ファイルを選択してもらい、順番に渡してください。

```swift
let archive = try await Archive(volumes: urls)
```

## モジュール

| モジュール | 内容 |
| --- | --- |
| `EasyArchiveKit` | 公開 API と安全な展開 |
| `EAKFormats` | コンテナ形式の解析 |
| `EAKCodecs` | 各圧縮方式のデコーダー |
| `EAKCrypto` | 復号、ダイジェスト、鍵導出 |
| `EAKCore` | エラー型、データモデル、バイトストリームのプロトコル |

デコーダー、復号、検証はいずれも同じプル型プロトコル `ByteSource` を実装しており、自由に連結できます。データは固定サイズのバッファーを通して処理されます。メモリ使用量は形式が必要とする辞書のサイズで決まり、ファイルサイズには左右されません。
公開シンボルを持つのは `EasyArchiveKit` と、それが再エクスポートする `EAKCore` だけです。その他のモジュールは `package` アクセスレベルを使用しています。

## コマンドラインツール

```sh
swift run -c release eak list archive.7z
swift run -c release eak extract -p password -o output-folder archive.rar
```

エラーの説明と `eak` のメッセージは、現在中国語のみです。ほかの言語で表示する場合は、`ArchiveKitError` の各ケースに応じた文言を用意してください。

## テスト

```sh
swift test
# ファズテストの回数を増やす
EAK_FUZZ_ITERATIONS=200 swift test -c release --filter FuzzTests
```

## ライセンス

[Apache License 2.0](LICENSE.txt)。参考資料とテストサンプルのライセンスについては [NOTICE.md](NOTICE.md)（中国語）をご覧ください。
