# EasyArchiveKit

[简体中文](README.md) · **English** · [日本語](README.ja.md) · [한국어](README.ko.md) · [Русский](README.ru.md) · [हिन्दी](README.hi.md)

An archive extraction library written in Swift. It supports the major archive formats, passwords and multi-volume archives, and has no third-party dependencies.

The library only extracts archives. It does not create them.

## Install with Swift Package Manager

Requires Swift 6.0 or later. Supports iOS 16+, macOS 13+ and visionOS 1+.

```swift
// Package dependencies
.package(url: "https://github.com/XY2006DATE/EasyArchiveKit.git", from: "0.1.0")

// Target dependencies
.product(name: "EasyArchiveKit", package: "EasyArchiveKit")
```

## Example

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

## Supported formats

| Format | Compression methods | Encryption | Volumes |
| --- | --- | --- | --- |
| ZIP, ZIPX, ZIP64 | Store, Deflate, Deflate64, BZip2, LZMA, XZ, Zstandard, PPMd | ZipCrypto, WinZip AES-128/192/256 | `.z01`, `.zip.001` |
| 7Z | LZMA, LZMA2, PPMd, Deflate, Deflate64, BZip2, Zstandard, LZ4, plus filters such as BCJ, BCJ2, ARM64 and Delta | AES-256, including encrypted file names | `.7z.001` |
| RAR 2.9–4.x | LZ, PPMd, standard filters | AES-128, including encrypted file names | `.part1.rar`, `.r00` |
| RAR5, RAR7 | LZ, all filters | AES-256, including encrypted file names | `.part1.rar` |
| TAR (ustar, GNU, PAX) | Any of the single-stream formats below | — | — |
| CPIO, AR, LZH (lh0, lh4–lh7) | — | — | — |
| Single stream | gz, bz2, xz, lzma, lz, zst, lz4, br, zlib, Z | — | — |

Self-extracting ZIP, 7Z and RAR programs can be opened directly. Formats are detected from the file contents, not the extension. The exception is Brotli, which has no signature, so its files must end in `.br`.

### Not supported

ISO, CAB and DMG; the RAR 1.5 and 2.0 compression methods; custom RAR virtual machine filters; PKWARE strong encryption in ZIP; TAR sparse files; the RISC-V filter.
The library throws `unsupported` or `unknownFormat` for these instead of producing incorrect data.

## Passwords

If the file names are not encrypted, you can open an archive without a password. If they are, opening it without one throws `passwordRequired`.

```swift
do {
    archive = try await Archive(url: url, password: input)
} catch ArchiveKitError.passwordRequired {
    // Ask the user for the password
} catch ArchiveKitError.wrongPassword {
    // Ask the user to try again
}

if archive.isEncrypted, try await !archive.verifyPassword(input) {
    // The password is known to be wrong before extraction starts
}
```

ZipCrypto, RAR4 and 7Z have no reliable password check value, so the library judges the password by the decoded result. Damaged encrypted data in these formats is therefore also reported as `wrongPassword`.

## Safety

- **All or nothing**: Contents are written to a temporary directory inside the destination folder and moved into place once they pass verification. If extraction fails or is cancelled, the destination folder is left as it was. If an error occurs while existing files are being replaced, the originals are restored.
- **Paths**: Paths containing `..` are rejected, and absolute paths are treated as relative. Nothing is written outside the destination folder through a symbolic link.
- **Links**: Symbolic links must point inside the destination folder. Set `skipsUnsafeLinks` to skip only the links that do not.
- **Resources**: You can limit the total size, expansion ratio and number of entries. Free disk space is checked before extraction.
- **Quarantine**: If an archive came from the internet, the extracted files are quarantined too, so Gatekeeper still applies.

`ExtractionOptions.conflictPolicy` controls what happens when an item with the same name exists: `rename` (the default, which uses “Name 2”), `fail`, `skip` or `overwrite`.

## Multi-volume archives in a sandbox

A sandboxed app can usually access only the files the user selected, so it cannot read the other volumes by itself. Ask the user to select every volume, then pass them in order:

```swift
let archive = try await Archive(volumes: urls)
```

## Modules

| Module | Contents |
| --- | --- |
| `EasyArchiveKit` | Public API and safe extraction |
| `EAKFormats` | Container format parsing |
| `EAKCodecs` | Decoders for each compression method |
| `EAKCrypto` | Decryption, digests and key derivation |
| `EAKCore` | Error types, data model and byte stream protocol |

Decoders, decryption and verification all implement the same pull-based protocol, `ByteSource`, and can be chained freely. Data flows through fixed-size buffers. Memory use depends on the dictionary the format requires, not on the file size.
Only `EasyArchiveKit` and `EAKCore`, which it re-exports, contain public symbols. The other modules use `package` access.

## Command-line tool

```sh
swift run -c release eak list archive.7z
swift run -c release eak extract -p password -o output-folder archive.rar
```

Error descriptions and `eak` messages are currently available only in Chinese. To show errors in another language, provide your own text for each `ArchiveKitError` case.

## Tests

```sh
swift test
# Run more fuzzing iterations
EAK_FUZZ_ITERATIONS=200 swift test -c release --filter FuzzTests
```

## License

[Apache License 2.0](LICENSE.txt). See [NOTICE.md](NOTICE.md) (in Chinese) for references and the licenses of the test samples.
