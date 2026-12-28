# Crypto Project

## 소개

이 프로젝트는 다양한 암호화 알고리즘(해시, 블록암호 등)을 SOLID 원칙에 따라 구조화하여, 확장성과 유지보수성을 극대화한 Java 암호화 라이브러리입니다.

- **SOLID 원칙** 기반의 구조
- **팩토리 패턴**으로 알고리즘 생성
- **유틸리티 통합**: `ByteUtils` 중심
- **테스트 코드**: 통합/단위/예외/경계/성능 테스트 체계
- **레거시 호환**: 기존 KISA/JDK 구현과의 호환성 유지

---

## 프로젝트 구조

```
lib/src/main/java/me/totoku103/crypto/
  core/           # 인터페이스, 추상클래스, 팩토리, 예외, 유틸리티
  algorithms/     # SOLID 기반 알고리즘 구현 (hash, cipher)
  password/       # 비밀번호 단방향 해시 (bcrypt, Argon2id, PBKDF2-HMAC-SHA512)
  enums/          # 운영 모드, 변환 방식, SHA-3 종류 등 열거형
  kisa/           # KISA 레거시 구현
  java/           # JDK 레거시 구현
  legacy/         # 이전 HexConverter, PaddingUtils 등
```

### 주요 클래스
- `core/CryptoAlgorithm`, `BlockCipher`, `HashAlgorithm`: 핵심 인터페이스
- `core/factory/CryptoFactory`: 팩토리 패턴 구현
- `core/utils/ByteUtils`: 바이트/패딩/16진수 유틸리티 (HexConverter, PaddingUtils 통합)
- `algorithms/hash/Sha256Jdk`, `Sha256Kisa`: 해시 알고리즘 구현
- `algorithms/cipher/SeedBlockCipher`, `AriaBlockCipher`, `Aes256BlockCipher`: 블록 암호화 구현
- `password/PasswordEncoder`: 비밀번호 단방향 해시·검증 인터페이스
- `password/BCryptPasswordEncoder`, `Argon2idPasswordEncoder`, `Pbkdf2Sha512PasswordEncoder`: 비밀번호 해시 구현
- `password/SeparatedPassword`: salt와 해시를 따로 저장할 때 쓰는 인코딩 결과

---

## SOLID 설계 원칙 적용

1. **SRP**: 각 클래스는 단일 책임만 가짐
2. **OCP**: 새로운 알고리즘 추가 시 기존 코드 수정 없이 확장 가능
3. **LSP**: 모든 구현체가 인터페이스를 완전히 구현
4. **ISP**: 인터페이스 분리, 필요한 기능만 제공
5. **DIP**: 팩토리/인터페이스 기반 의존성

---

## 사용법

### 유틸리티 사용
```java
// 16진수 변환
String hex = ByteUtils.stringToHex("Hello");
String text = ByteUtils.hexToString(hex);

// 패딩
byte[] padded = ByteUtils.addPadding(data);
byte[] unpadded = ByteUtils.removePadding(padded);

// 바이트 변환
int value = ByteUtils.bytesToInt(bytes, 0);
ByteUtils.intToBytes(value, result, 0);
```

### 해시 알고리즘 사용
```java
// JDK SHA-256
HashAlgorithm sha256Jdk = CryptoFactory.createHashAlgorithm(CryptoFactory.HashType.SHA256_JDK);
String hash = sha256Jdk.hashToHex("Hello".getBytes());

// KISA SHA-256
HashAlgorithm sha256Kisa = CryptoFactory.createHashAlgorithm(CryptoFactory.HashType.SHA256_KISA);
String hash2 = sha256Kisa.hashToHex("Hello".getBytes());
```

### 블록 암호화 사용
```java
// SEED 암호화
BlockCipher seedCipher = CryptoFactory.createBlockCipher(CryptoFactory.CipherType.SEED);
byte[] encrypted = seedCipher.encrypt(plaintext, key);
byte[] decrypted = seedCipher.decrypt(encrypted, key);

// ARIA 암호화
BlockCipher ariaCipher = CryptoFactory.createBlockCipher(CryptoFactory.CipherType.ARIA);
byte[] encrypted2 = ariaCipher.encrypt(plaintext, key);
byte[] decrypted2 = ariaCipher.decrypt(encrypted2, key);

// AES-256 암호화 (팩토리로 생성하면 ECB 모드, 키는 32바이트)
BlockCipher aesCipher = CryptoFactory.createBlockCipher(CryptoFactory.CipherType.AES256);
byte[] encrypted3 = aesCipher.encrypt(plaintext, key32);
byte[] decrypted3 = aesCipher.decrypt(encrypted3, key32);
```

#### AES-256 CBC 모드
`Aes256BlockCipher`는 생성자로 운영 모드를 정합니다(기본값 ECB). CBC에서 IV를 다루는 방법은 두 가지입니다.

```java
import me.totoku103.crypto.algorithms.cipher.Aes256BlockCipher;
import me.totoku103.crypto.enums.CipherMode;

Aes256BlockCipher aesCbc = new Aes256BlockCipher(CipherMode.CBC);

// IV 자동 처리: 랜덤 IV를 만들어 암호문 앞 16바이트에 붙여 반환하고, 복호화할 때 다시 떼어 씁니다.
byte[] encrypted = aesCbc.encrypt(plaintext, key32);
byte[] decrypted = aesCbc.decrypt(encrypted, key32);

// IV 직접 지정: 암호문에 IV가 붙지 않으므로 복호화할 때 같은 16바이트 IV를 넘겨야 합니다.
byte[] encryptedWithIv = aesCbc.encrypt(plaintext, key32, iv16);
byte[] decryptedWithIv = aesCbc.decrypt(encryptedWithIv, key32, iv16);
```

> ECB 모드에서 IV를 받는 메서드를 호출하면 `UnsupportedOperationException`이 발생합니다.

### 비밀번호 해싱 (단방향, salt 적용)
사용자 비밀번호 저장 전용 모듈입니다. 블록 암호와 달리 **복호화가 불가능한 단방향 해시**이며,
인코딩 시 사용자별 16바이트 랜덤 salt(`SecureRandom`)가 자동 생성되어 결과 문자열에 포함됩니다.
같은 비밀번호라도 매번 다른 해시가 생성되어 레인보우 테이블 공격에 안전합니다.

```java
import me.totoku103.crypto.password.PasswordEncoder;
import me.totoku103.crypto.password.BCryptPasswordEncoder;

// work factor(cost) 기본값 12. 필요 시 new BCryptPasswordEncoder(13)으로 강도 조정
PasswordEncoder encoder = new BCryptPasswordEncoder();

// 비밀번호 저장 시
String stored = encoder.encode("rawPassword");   // 예: $2y$12$... (60자, salt 포함)

// 로그인 검증 시
boolean ok = encoder.matches("rawPassword", stored);

// 점진적 마이그레이션: 저장된 해시가 레거시이거나 cost가 낮으면 재해시 필요
if (encoder.upgradeNeeded(stored)) {
    String rehashed = encoder.encode("rawPassword"); // 로그인 성공 시점에 재저장
}
```

> 알고리즘: bcrypt(OpenBSD `$2y$` 표준 포맷, BouncyCastle `OpenBSDBCrypt`).
> KT 비밀번호 저장 기준(단방향 HASH, salt ≥16byte 사용자별 랜덤) 충족.
> 참고: bcrypt는 비밀번호 앞 72바이트만 사용합니다.

#### Argon2id (권장)

`Argon2idPasswordEncoder`는 메모리-하드 단방향 해시로, **해시 출력 256비트(32byte)**를 보장합니다.
bcrypt와 동일하게 16바이트 사용자별 랜덤 salt(`SecureRandom`)를 적용하며, 결과는 표준 PHC 문자열에
파라미터·salt가 모두 포함(self-contained)되어 별도 컬럼 없이 검증됩니다.

```java
import me.totoku103.crypto.password.PasswordEncoder;
import me.totoku103.crypto.password.Argon2idPasswordEncoder;

// 기본 파라미터: OWASP 옵션 A (메모리 46MiB, 반복 1, 병렬 1)
PasswordEncoder encoder = new Argon2idPasswordEncoder();
// 필요 시 new Argon2idPasswordEncoder(memoryKb, iterations, parallelism)로 조정

// 비밀번호 저장 시
String stored = encoder.encode("rawPassword");
// 예: $argon2id$v=19$m=47104,t=1,p=1$<base64 salt>$<base64 hash>

// 로그인 검증 시
boolean ok = encoder.matches("rawPassword", stored);

// 점진적 마이그레이션: 저장된 파라미터가 현재 정책보다 낮으면 재해시 필요
if (encoder.upgradeNeeded(stored)) {
    String rehashed = encoder.encode("rawPassword");
}
```

> 알고리즘: Argon2id(표준 PHC 포맷, BouncyCastle `Argon2BytesGenerator`), OWASP 1순위 권장.
> 비밀번호 저장 기준(단방향 HASH **256비트 이상**, salt ≥16byte 사용자별 랜덤)을 명시적으로 충족합니다.
> 검증(`matches`)은 저장된 버전(v=16/v=19)으로 수행되어 레거시 Argon2 해시도 인증할 수 있습니다.
> 자세한 기준 충족 근거는 [`docs/password-encryption-evidence.md`](docs/password-encryption-evidence.md) 참고.

#### PBKDF2-HMAC-SHA512

`Pbkdf2Sha512PasswordEncoder`는 PBKDF2(PKCS #5 v2 / RFC 8018)에 HMAC-SHA512를 조합한 단방향 해시입니다.
16바이트 사용자별 랜덤 salt(`SecureRandom`)와 반복 연산을 적용하고 **해시 출력은 256비트(32byte)** 입니다.
salt가 저장 문자열에 포함되므로 **salt용 컬럼 없이 비밀번호 컬럼 하나**로 저장·검증할 수 있습니다.

```java
import me.totoku103.crypto.password.PasswordEncoder;
import me.totoku103.crypto.password.Pbkdf2Sha512PasswordEncoder;

// 기본 반복 횟수 210,000회 (OWASP의 PBKDF2-HMAC-SHA512 권장값)
PasswordEncoder encoder = new Pbkdf2Sha512PasswordEncoder();
// 필요 시 new Pbkdf2Sha512PasswordEncoder(iterations)로 조정 (1 ~ 10,000,000)

// 비밀번호 저장 시
String stored = encoder.encode("rawPassword");
// 예: 1PdsRd8hxSLWmXmA5v4kl/0mD2YFTI5etoNi/hSqL0LCi6vbxFPBMQoluI9wiJE93 (항상 65자)

// 로그인 검증 시
boolean ok = encoder.matches("rawPassword", stored);
```

**다른 방식으로 저장된 값을 옮길 때**

`upgradeNeeded`는 저장값이 이 형식이 아니면(양방향 암호문, 다른 알고리즘의 해시 등) true를 반환합니다.
이런 값에 대해 이 인코더의 `matches`는 항상 false이므로, **기존 저장 방식으로 인증에 성공한 경우에만**
새 형식으로 다시 저장해야 합니다. 인증 결과를 확인하지 않고 재저장하면 틀린 비밀번호로 저장값이 바뀝니다.

```java
boolean authenticated;
if (encoder.upgradeNeeded(stored)) {
    // 기존 저장 방식의 검증 로직 (예: 복호화 후 비교, 기존 PasswordEncoder의 matches)
    authenticated = legacyMatches("rawPassword", stored);
    if (authenticated) {
        String rehashed = encoder.encode("rawPassword"); // 인증 성공 시에만 새 형식으로 재저장
    }
} else {
    authenticated = encoder.matches("rawPassword", stored);
}
```

**저장 형식** (65자 고정)

```
1 | 0GVI2G6/kAR9vSMSQ4Sj7e6QOMHdr7GPiINcYeOSMLLG/ppGVHeSQqg4KFgG0GO1
버전  salt 16byte + 해시 32byte를 이어 붙여 패딩 없는 표준 base64로 적은 64자
```

- 알고리즘 이름과 반복 횟수는 저장값에 적지 않습니다. 버전 문자의 의미는 코드에만 있습니다.
- 사용 문자는 영문 대소문자·숫자·`+`·`/` 입니다. 대소문자를 구분하므로 저장·조회 과정에서 변환하면 안 됩니다.
- 컬럼은 65자 이상의 가변 길이 타입을 사용합니다. 값이 잘리거나 뒤에 공백이 붙으면 검증에 실패합니다.
- 길이가 홀수(65자)라서, 암호문을 16진수나 패딩 있는 base64로 저장한 값과는 길이만으로 구분됩니다.
  저장 형식 여부는 `Pbkdf2Sha512PasswordEncoder.isPbkdf2Sha512Hash(value)`로 확인할 수 있습니다.

**salt를 다른 컬럼에 저장하는 경우**

salt 컬럼이 따로 있는 저장소에서는 `encodeSeparately`로 salt와 해시를 따로 받아 저장합니다.
계산은 한 컬럼 형식과 같고, salt는 비밀 값이 아니므로 어느 형식을 쓰든 안전성은 같습니다.

```java
import me.totoku103.crypto.password.Pbkdf2Sha512PasswordEncoder;
import me.totoku103.crypto.password.SeparatedPassword;

Pbkdf2Sha512PasswordEncoder encoder = new Pbkdf2Sha512PasswordEncoder();

// 비밀번호 저장 시
SeparatedPassword separated = encoder.encodeSeparately("rawPassword");
String salt = separated.getSalt();   // 예: QZaw3HypmTYZBn4QNbuxog (항상 22자)
String hash = separated.getHash();   // 예: 1Jp2e07/PqwdCzc/RWC2EptUuoQM998vyKsNwjcfiqrM (항상 44자)

// 로그인 검증 시: 같은 행에서 읽은 salt와 해시를 함께 넘깁니다.
boolean ok = encoder.matches("rawPassword", salt, hash);

// 이 형식이 아닌 값인지 확인
boolean needsUpgrade = encoder.upgradeNeeded(salt, hash);
```

| 값 | 길이 | 구성 |
|----|------|------|
| salt | 22자 | salt 16byte를 패딩 없는 표준 base64로 적은 값 |
| 해시 | 44자 | 버전 문자 1자 + 해시 32byte를 패딩 없는 표준 base64로 적은 43자 |

- salt와 해시는 한 쌍입니다. 저장할 때 **같은 트랜잭션에서 함께** 쓰고, 검증할 때 같은 행에서 함께 읽어야 합니다.
  한쪽만 바뀌면 검증에 실패합니다.
- `PasswordEncoder` 인터페이스에는 없는 기능이므로 `Pbkdf2Sha512PasswordEncoder` 타입으로 직접 사용합니다.

**저장 형식 간 변환**

두 형식은 같은 salt와 해시를 담으므로, 비밀번호 원문 없이 재계산하지 않고 서로 바꿀 수 있습니다.

```java
// 한 컬럼 형식(65자) → 분리 형식
SeparatedPassword separated = Pbkdf2Sha512PasswordEncoder.toSeparated(stored);

// 분리 형식 → 한 컬럼 형식(65자)
String combined = Pbkdf2Sha512PasswordEncoder.toCombined(salt, hash);
// 위 예시 값이면 1QZaw3HypmTYZBn4QNbuxoiadntO/z6sHQs3P0VgthKbVLqEDPffL8irDcI3H4qqz
```

- 형식이 맞지 않는 값을 넘기면 `IllegalArgumentException`이 발생합니다.
- 한 컬럼 형식의 본문은 salt와 해시 바이트를 이어 붙인 뒤 base64로 적은 값이라, 분리 형식의 두 문자열을
  그대로 이어 붙인 것과 다릅니다. 변환은 반드시 위 메서드로 합니다.

**사용 시 주의**

- **반복 횟수는 저장값에 없습니다.** 저장할 때와 같은 반복 횟수로 설정한 인코더만 검증할 수 있습니다.
  같은 저장소를 쓰는 모든 인스턴스는 반복 횟수를 똑같이 설정해야 하며, 값을 바꾸면 그 전에 저장한 값은
  모두 검증에 실패합니다.
- 강도(반복 횟수·출력 길이)를 바꿔야 할 때는 새 버전 문자를 쓰는 형식을 추가해 기존 값과 구분합니다.
- `upgradeNeeded`는 이 형식인지 아닌지만 판정합니다. bcrypt·Argon2id 구현과 달리, 같은 형식 안에서
  강도가 낮은 값을 가려내지는 못합니다.

> 알고리즘: PBKDF2-HMAC-SHA512(BouncyCastle `PKCS5S2ParametersGenerator` + `SHA512Digest`).
> 비밀번호는 UTF-8 바이트로 입력하며 길이 제한이나 절단이 없습니다.
> UTF-8로 변환할 수 없는 입력(짝이 맞지 않는 surrogate 문자)은 `encode`에서 `IllegalArgumentException`,
> `matches`에서 false로 처리합니다.
> JDK 표준 `PBKDF2WithHmacSHA512`와 같은 입력에 같은 결과를 내는 것을 테스트로 검증합니다.
> 참고: BouncyCastle과 JDK 구현은 KCMVP 검증필 암호모듈이 아닙니다.
> 자세한 기준 충족 근거는 [`docs/pbkdf2-password-encryption-evidence.md`](docs/pbkdf2-password-encryption-evidence.md) 참고.

---

## 지원 알고리즘

### 해시 알고리즘
- SHA-256 (JDK)
- SHA-256 (KISA)

아래 구현은 `CryptoFactory`에 등록되어 있지 않아 클래스를 직접 사용합니다.
- SHA-512 (JDK `java/sha2/Sha512`, KISA `kisa/sha2/Sha512`)
- SHA-3 224/256/384/512 (KISA `kisa/sha3/Sha3`, JDK `java/sha3/Sha3`)
  - JDK 구현은 실행 중인 JDK의 `MessageDigest`가 SHA-3를 제공할 때만 동작하며 `Sha3.isSha3Available`로 확인합니다.
- HMAC-SHA256 (JDK `java/hmac/HmacSha256`)

### 블록 암호화 알고리즘
- SEED (128-bit)
- ARIA (128-bit)
- AES (256-bit, ECB/CBC)

### 비밀번호 해시 알고리즘
- bcrypt (`$2y$`, work factor 설정 가능, 16byte 랜덤 salt 자동 적용)
- Argon2id (PHC 포맷, 256bit 해시 출력, 16byte 랜덤 salt, OWASP 권장 파라미터)
- PBKDF2-HMAC-SHA512 (65자 고정 형식 또는 salt·해시 분리 저장, 256bit 해시 출력, 16byte 랜덤 salt, 반복 횟수 설정 가능)

---

## 테스트

프로젝트는 JUnit 5 기반의 체계적인 테스트를 제공합니다.

### 테스트 실행
```bash
# 전체 테스트 실행
./gradlew test

# 특정 테스트 클래스 실행
./gradlew test --tests "*IntegratedCryptoTest*"

# 특정 패키지 테스트 실행
./gradlew test --tests "me.totoku103.crypto.core.*"
```

### 테스트 구조
- `core/BaseCryptoTest`: 모든 테스트의 기본 클래스, 공통 유틸리티 제공
- `core/IntegratedCryptoTest`: 모든 알고리즘 통합 테스트
- `core/ExceptionTest`: 예외/경계 테스트
- `core/factory/CryptoFactoryTest`: 팩토리 패턴 테스트
- `core/utils/ByteUtilsTest`: 유틸리티 테스트
- `algorithms/hash/Sha256JdkTest`, `cipher/SeedBlockCipherTest` 등: 알고리즘별 단위 테스트
- `password/BCryptPasswordEncoderTest`, `Argon2idPasswordEncoderTest`, `Pbkdf2Sha512PasswordEncoderTest` 등: 비밀번호 해시 테스트
- `kisa/`, `java/`: 레거시 테스트 (하위 호환성)

### Java 호환성
- Gradle Toolchain으로 **JDK 8**을 강제하며, `./gradlew test`는 JDK 8로 전체 테스트를 실행합니다. CI는 Temurin 8을 사용합니다.
- Gradle 9.6 자체는 **JVM 17 이상**에서만 실행됩니다. 기본 JDK가 8이면 Gradle을 실행할 JDK를 `JAVA_HOME`으로 지정합니다.
  컴파일과 테스트는 이와 무관하게 Toolchain의 JDK 8로 수행되므로 JDK 8도 함께 설치되어 있어야 합니다.
  ```bash
  JAVA_HOME=/path/to/jdk-21 ./gradlew test
  ```

### 테스트 커버리지
- 단위 테스트: 각 알고리즘의 개별 기능
- 통합 테스트: 팩토리 기반 생성/사용
- 예외 테스트: 잘못된 입력, 경계값
- 성능 테스트: 대용량 데이터 처리

---

## 빌드 및 실행
```bash
# 빌드
./gradlew build

# 테스트
./gradlew test
```

---

## 레거시/하위 호환성
- 기존 `HexConverter`, `PaddingUtils` 등은 `ByteUtils`로 통합
- `legacy` 패키지에 Deprecated 처리로 이전 코드도 사용 가능
- KISA/JDK 레거시 알고리즘도 테스트 및 사용 가능

---

## 라이선스
MIT License
