# 비밀번호 DB 암호화 저장 기준 충족 증적자료 (PBKDF2-HMAC-SHA512)

## 1. 검토 기준

> 비밀번호 DB 암호화 저장 기준: **단방향 HASH 알고리즘 + salt 적용**
> (단, HASH 알고리즘은 **256비트 이상**이어야 하며, salt는 **16bytes 이상**, **사용자마다 다르게 랜덤 생성** 필요)

## 2. 적용 알고리즘

| 항목 | 내용 |
|------|------|
| 알고리즘 | **PBKDF2-HMAC-SHA512** (salt + 반복 연산 기반 단방향 키 유도 함수) |
| 구현 라이브러리 | BouncyCastle `bcprov-jdk18on` 1.81 (`PKCS5S2ParametersGenerator` + `SHA512Digest`) |
| 표준 | PKCS #5 v2 / RFC 8018 (PBKDF2), [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) |
| 저장 포맷 | 버전 문자 1자 + base64(salt + hash) 64자, 총 65자 (salt 내장) |
| 구현 클래스 | `me.totoku103.crypto.password.Pbkdf2Sha512PasswordEncoder` |

### 2.1 파라미터

| 파라미터 | 값 | 비고 |
|----------|-----|------|
| 의사난수 함수 | **HMAC-SHA512** | |
| 반복 횟수 | **210,000** (기본값) | OWASP의 PBKDF2-HMAC-SHA512 권장값. 생성자로 조정 가능 |
| salt 길이 | **16 bytes** | `SecureRandom` 사용자별 랜덤 |
| 해시 출력 길이 | **32 bytes = 256 bits** | |

## 3. 기준별 충족 매핑

| 검토 기준 | 충족 | 구현 근거 | 검증 테스트 |
|-----------|:----:|-----------|-------------|
| 단방향 HASH 알고리즘 | ✅ | PBKDF2는 복호화가 불가능한 단방향 함수. 클래스에 복호화 기능이 없고 일치 여부만 검증 | `matches_returnsTrueForCorrectPasswordAndFalseForWrong` |
| **HASH 256비트 이상** | ✅ | 해시 출력 `HASH_LENGTH = 32` bytes = **256 bits** | `encode_returnsVersionCharFollowedBySaltAndHash` |
| salt **16bytes 이상** | ✅ | `SALT_LENGTH = 16` bytes | `encode_returnsVersionCharFollowedBySaltAndHash` |
| salt **사용자마다 랜덤** | ✅ | `SecureRandom.nextBytes(salt)`를 `encode()` 호출마다 실행 | `encode_usesRandomSaltPerCall`, `encoder_isThreadSafeAndNeverReusesSalt` |

## 4. 저장 포맷

```
1<base64(salt 16 bytes + hash 32 bytes)>
```

- 첫 글자 `1` : 저장 형식의 버전 문자
- 나머지 64자 : salt와 hash를 이어 붙인 48바이트를 패딩 없는 표준 base64로 적은 값
- salt가 문자열에 포함되어 **별도 컬럼 없이 검증 가능**
- 알고리즘 이름과 반복 횟수는 저장값에 적지 않는다. 반복 횟수는 인코더 설정으로 정하며,
  저장할 때와 같은 반복 횟수로 설정한 인코더만 검증할 수 있다.

### 4.1 salt를 다른 컬럼에 저장하는 형식

salt 컬럼이 따로 있는 저장소를 위해 salt와 해시를 따로 돌려주는 형식도 제공한다. 계산은 위 형식과 같다.

| 값 | 길이 | 구성 |
|----|------|------|
| salt | 22자 | salt 16 bytes를 패딩 없는 표준 base64로 적은 값 |
| hash | 44자 | 버전 문자 1자 + hash 32 bytes를 패딩 없는 표준 base64로 적은 43자 |

두 형식은 같은 salt와 해시를 담으므로 `toSeparated`, `toCombined`로 재계산 없이 서로 바꿀 수 있다.

## 5. 보안 설계 세부

| 항목 | 설명 |
|------|------|
| 사용자별 랜덤 salt | `SecureRandom`(CSPRNG)으로 매 인코딩마다 16바이트 생성 → rainbow table 무력화 |
| 반복 연산 | 비밀번호 1회 시도마다 HMAC-SHA512를 210,000회 반복해 대입 공격 비용을 증가 |
| 상수 시간 비교 | 검증 시 `MessageDigest.isEqual`로 타이밍 공격 방지 |
| 입력 절단 없음 | 비밀번호를 UTF-8 바이트 전체로 입력하며 길이 제한이 없음 |
| 입력 치환 없음 | UTF-8로 변환할 수 없는 문자를 다른 문자로 바꿔 계산하지 않고 거부 |
| 저장값 형식 검사 | 길이·버전 문자·base64가 맞지 않는 값은 계산 없이 불일치 처리 |
| 표준 구현과 일치 | JDK 표준 `PBKDF2WithHmacSHA512`와 같은 입력에 같은 결과 |

## 6. 검증 결과

JUnit 5 기반 단위·경계·보안 명세 테스트 **32개 전부 통과** (JDK 8).

| 검증 항목 | 테스트 |
|-----------|--------|
| 저장 포맷(65자, salt 16byte + hash 32byte) | `encode_returnsVersionCharFollowedBySaltAndHash` |
| 알고리즘·반복 횟수 미포함(본문은 salt + hash뿐) | `encode_storesOnlySaltAndHashWithoutAlgorithmOrIterations` |
| 사용자별 랜덤 salt | `encode_usesRandomSaltPerCall` |
| 정상 비밀번호 검증 성공 / 틀린 비밀번호 실패 | `matches_returnsTrueForCorrectPasswordAndFalseForWrong` |
| 유니코드 비밀번호 | `matches_supportsUnicodePassword` |
| 빈 문자열·긴 비밀번호(절단 없음) | `matches_supportsEmptyAndVeryLongPassword` |
| 변환할 수 없는 문자가 든 입력 거부 | `unpairedSurrogateIsRejectedInsteadOfBeingReplaced` |
| 알려진 정답 벡터 일치 | `matches_knownAnswerVectors` |
| JDK 표준 구현과 결과 일치 | `encode_isInteroperableWithJdkPbkdf2WithHmacSha512` |
| 기본 반복 횟수 210,000 | `defaultConstructor_usesRecommendedIterations` |
| 변조된 salt·hash 거부 | `matches_rejectsTamperedSaltAndHash` |
| 형식이 맞지 않는 저장값 거부 | `matches_returnsFalseForNullOrMalformedInput` |
| 동시 호출 시 salt 중복 없음 | `encoder_isThreadSafeAndNeverReusesSalt` |
| 분리 형식(salt 22자, hash 44자) 생성 | `encodeSeparately_returnsSaltAndVersionedHashAsSeparateStrings` |
| 분리 형식의 사용자별 랜덤 salt | `encodeSeparately_usesRandomSaltPerCall` |
| 분리 형식 검증(짝이 바뀐 salt·hash 거부) | `matchesSeparated_returnsTrueOnlyForCorrectPasswordSaltAndHash` |
| 분리 형식의 잘못된 저장값 거부 | `matchesSeparated_returnsFalseForNullOrMalformedInput` |
| 두 형식 간 변환 시 salt·hash 보존 | `conversion_roundTripsInBothDirections` |

### 재현 방법

```bash
./gradlew :lib:test --tests "me.totoku103.crypto.password.Pbkdf2Sha512PasswordEncoderTest"
```

## 7. 실행 예시 (실제 해시 값)

원문 `P@ssw0rd!` 를 기본 파라미터로 두 번 인코딩한 실제 출력이다.

```
원문 비밀번호 : P@ssw0rd!
해시 결과 #1  : 10GVI2G6/kAR9vSMSQ4Sj7e6QOMHdr7GPiINcYeOSMLLG/ppGVHeSQqg4KFgG0GO1
해시 결과 #2  : 1dq5dogirOvBGOnoq7dXbAQi+VV8unc+cDUwvvSSr4qGPDoCmZ6Daji9VMrfCxGXz
```

### 7.1 포맷 분해 — salt 위치

버전 문자를 뗀 64자를 base64 디코딩하면 48바이트가 나오며, 앞 16바이트가 salt, 뒤 32바이트가 hash다.

| 구획 | 결과 #1 (16진수) | 의미 |
|------|------------------|------|
| 버전 | `1` | 저장 형식 버전 |
| **salt** | `d06548d86ebf90047dbd23124384a3ed` | **16 bytes** |
| hash | `ee9038c1ddafb18f88835c61e39230b2c6fe9a4654779242a838285806d063b5` | **32 bytes(256 bits)** |

### 7.2 salt 적용 확인 결과

```
[salt 확인]
  salt 길이 : 16 bytes (기준: 16 이상)        ✅
  hash 길이 : 32 bytes = 256 bits (기준: 256 이상)  ✅

[사용자별 랜덤 salt 증명]  ← 같은 비밀번호를 두 번 해시했으나 salt가 다름
  #1 salt : d06548d86ebf90047dbd23124384a3ed
  #2 salt : 76ae5da208ab3af0463a7a2aedd5db01
  두 salt가 서로 다른가? true            ✅

[검증]
  matches(올바른 비밀번호) : true         ✅
  matches(틀린 비밀번호)   : false        ✅
```

명령줄에서 salt만 추출하려면:

```bash
HASH='10GVI2G6/kAR9vSMSQ4Sj7e6QOMHdr7GPiINcYeOSMLLG/ppGVHeSQqg4KFgG0GO1'
printf '%s' "${HASH:1}" | base64 -d | head -c 16 | xxd -p    # → d06548d86ebf90047dbd23124384a3ed (salt)
```

> 위 해시 값은 시연용 실제 출력이며, salt가 매 호출마다 랜덤 생성되므로 재실행 시 값은 달라진다.

## 8. 결론

PBKDF2-HMAC-SHA512 기반 비밀번호 저장 구현은 검토 기준의 4개 요건
(**단방향 HASH / 256비트 이상 / salt 16bytes 이상 / 사용자별 랜덤 salt**)을 **모두 충족**한다.

참고: 구현에 사용한 BouncyCastle은 KCMVP 검증필 암호모듈이 아니다. 검증필 모듈 사용이 요구되는 시스템에서는
연산부를 해당 모듈로 교체해야 한다.
