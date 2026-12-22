# EasyArchiveKit

[简体中文](README.md) · [English](README.en.md) · [日本語](README.ja.md) · **한국어** · [Русский](README.ru.md) · [हिन्दी](README.hi.md)

Swift로 작성한 압축 해제 라이브러리입니다. 주요 압축 형식과 암호, 분할 압축 파일을 지원하며 서드파티 의존성이 없습니다.

이 라이브러리는 압축 해제만 지원하며 압축 파일을 만들지는 않습니다.

## Swift Package Manager로 설치하기

Swift 6.0 이상이 필요하며 iOS 16 이상, macOS 13 이상, visionOS 1 이상을 지원합니다.

```swift
// 패키지 의존성
.package(url: "https://github.com/XY2006DATE/EasyArchiveKit.git", from: "0.1.0")

// 타깃 의존성
.product(name: "EasyArchiveKit", package: "EasyArchiveKit")
```

## 예제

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

## 지원 형식

| 형식 | 압축 방식 | 암호화 | 분할 파일 |
| --- | --- | --- | --- |
| ZIP, ZIPX, ZIP64 | Store, Deflate, Deflate64, BZip2, LZMA, XZ, Zstandard, PPMd | ZipCrypto, WinZip AES-128/192/256 | `.z01`, `.zip.001` |
| 7Z | LZMA, LZMA2, PPMd, Deflate, Deflate64, BZip2, Zstandard, LZ4 및 BCJ, BCJ2, ARM64, Delta 등의 필터 | AES-256(파일 이름 암호화 포함) | `.7z.001` |
| RAR 2.9–4.x | LZ, PPMd, 표준 필터 | AES-128(파일 이름 암호화 포함) | `.part1.rar`, `.r00` |
| RAR5, RAR7 | LZ, 모든 필터 | AES-256(파일 이름 암호화 포함) | `.part1.rar` |
| TAR(ustar, GNU, PAX) | 아래의 단일 스트림 형식 중 하나 | — | — |
| CPIO, AR, LZH(lh0, lh4–lh7) | — | — | — |
| 단일 스트림 | gz, bz2, xz, lzma, lz, zst, lz4, br, zlib, Z | — | — |

ZIP, 7Z, RAR 자동 압축 풀기 프로그램도 바로 열 수 있습니다. 형식은 확장자가 아니라 파일 내용으로 판별합니다. 단, Brotli에는 식별용 시그니처가 없으므로 파일 이름이 `.br`로 끝나야 합니다.

### 지원하지 않는 항목

ISO, CAB, DMG, RAR 1.5 및 2.0 압축 방식, 사용자 정의 RAR 가상 머신 필터, ZIP의 PKWARE 강력 암호화, TAR 희소 파일, RISC-V 필터는 지원하지 않습니다.
이러한 항목을 만나면 `unsupported` 또는 `unknownFormat` 오류를 던지며 잘못된 데이터를 출력하지 않습니다.

## 암호

파일 이름이 암호화되어 있지 않으면 암호 없이 압축 파일을 열 수 있습니다. 파일 이름까지 암호화되어 있으면 암호를 지정하지 않았을 때 `passwordRequired` 오류가 발생합니다.

```swift
do {
    archive = try await Archive(url: url, password: input)
} catch ArchiveKitError.passwordRequired {
    // 사용자에게 암호 입력을 요청
} catch ArchiveKitError.wrongPassword {
    // 사용자에게 다시 입력하도록 요청
}

if archive.isEncrypted, try await !archive.verifyPassword(input) {
    // 압축을 풀기 전에 암호가 틀렸음을 알 수 있음
}
```

ZipCrypto, RAR4, 7Z에는 암호를 확실하게 검증할 수 있는 값이 없어 디코딩 결과로 판단합니다. 따라서 이 형식들은 암호화된 데이터가 손상된 경우에도 `wrongPassword`로 보고됩니다.

## 안전성

- **전부 아니면 전무**: 내용을 먼저 대상 폴더 안의 임시 디렉터리에 쓰고, 검증을 통과한 뒤 제자리로 옮깁니다. 실패하거나 취소하면 대상 폴더는 원래 상태로 유지됩니다. 기존 파일을 교체하는 중에 오류가 발생하면 원래 파일을 복원합니다.
- **경로**: `..`이 포함된 경로는 거부하고 절대 경로는 상대 경로로 처리합니다. 심볼릭 링크를 통해 대상 폴더 밖에 쓰는 일은 없습니다.
- **링크**: 심볼릭 링크는 대상 폴더 안을 가리켜야 합니다. `skipsUnsafeLinks`를 설정하면 조건에 맞지 않는 링크만 건너뜁니다.
- **리소스**: 전체 크기, 팽창 비율, 항목 수를 제한할 수 있습니다. 압축을 풀기 전에 디스크 여유 공간을 확인합니다.
- **격리 속성**: 인터넷에서 받은 압축 파일이면 압축을 푼 파일에도 격리 속성이 적용되어 Gatekeeper가 계속 작동합니다.

`ExtractionOptions.conflictPolicy`로 이름이 같은 항목을 처리하는 방법을 지정합니다. `rename`(기본값, “이름 2”로 변경), `fail`, `skip`, `overwrite` 중에서 선택할 수 있습니다.

## 샌드박스에서 분할 압축 파일 열기

샌드박스 앱은 보통 사용자가 선택한 파일에만 접근할 수 있어 나머지 분할 파일을 스스로 읽을 수 없습니다. 사용자에게 모든 분할 파일을 선택하게 한 다음 순서대로 전달하세요.

```swift
let archive = try await Archive(volumes: urls)
```

## 모듈

| 모듈 | 내용 |
| --- | --- |
| `EasyArchiveKit` | 공개 API와 안전한 압축 해제 |
| `EAKFormats` | 컨테이너 형식 분석 |
| `EAKCodecs` | 압축 방식별 디코더 |
| `EAKCrypto` | 복호화, 다이제스트, 키 파생 |
| `EAKCore` | 오류 타입, 데이터 모델, 바이트 스트림 프로토콜 |

디코더, 복호화, 검증은 모두 같은 풀 방식 프로토콜인 `ByteSource`를 구현하므로 자유롭게 연결할 수 있습니다. 데이터는 고정 크기 버퍼를 거쳐 처리됩니다. 메모리 사용량은 파일 크기가 아니라 형식이 요구하는 사전 크기에 따라 달라집니다.
공개 심볼은 `EasyArchiveKit`과 이 모듈이 다시 내보내는 `EAKCore`에만 있습니다. 나머지 모듈은 `package` 접근 수준을 사용합니다.

## 명령줄 도구

```sh
swift run -c release eak list archive.7z
swift run -c release eak extract -p password -o output-folder archive.rar
```

오류 설명과 `eak` 메시지는 현재 중국어로만 제공됩니다. 다른 언어로 표시하려면 `ArchiveKitError`의 각 케이스에 맞는 문구를 직접 제공하세요.

## 테스트

```sh
swift test
# 퍼즈 테스트 반복 횟수 늘리기
EAK_FUZZ_ITERATIONS=200 swift test -c release --filter FuzzTests
```

## 라이선스

[Apache License 2.0](LICENSE.txt). 참고 자료와 테스트 샘플의 라이선스는 [NOTICE.md](NOTICE.md)(중국어)를 참고하세요.
