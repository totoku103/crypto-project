# SHA-256 구현 비교: KISA 구현과 JDK 구현

이 라이브러리에는 SHA-256 구현이 두 가지 있으며, 같은 입력에 같은 해시 값을 계산하지만 방식이 다릅니다.

| 구분 | KISA 구현 | JDK 구현 |
|------|-----------|----------|
| 클래스 | `me.totoku103.crypto.kisa.sha2.Sha256` | `me.totoku103.crypto.java.sha2.Sha256` |
| 팩토리 타입 | `CryptoFactory.HashType.SHA256_KISA` (`Sha256Kisa`) | `CryptoFactory.HashType.SHA256_JDK` (`Sha256Jdk`) |
| 방식 | KISA 레퍼런스 코드를 옮긴 순수 자바 구현. 내부 상태를 직접 관리하며 라운드를 수행 | JDK `MessageDigest` 사용. JDK가 제공하는 구현을 그대로 활용 |
| 16진수 문자열 | `Sha256.encrypt(byte[])` (static) | `new Sha256().encrypt(byte[])` |

* 두 구현 모두 동일한 32바이트 해시를 반환합니다.
* 16진수 문자열도 두 구현 모두 각 바이트를 두 자리로 적은 64자리 소문자 문자열을 반환합니다.
* 과거 KISA 구현의 `encrypt(byte[])`는 `0x00`~`0x0f` 바이트를 한 자리로 적어 문자열 길이가 달라질 수 있었으나,
  현재는 두 자리로 맞춰 적으므로 두 구현의 문자열이 같습니다.
* 두 구현의 결과가 같다는 것은 `Sha256CrossImplTest`로 검증합니다.
