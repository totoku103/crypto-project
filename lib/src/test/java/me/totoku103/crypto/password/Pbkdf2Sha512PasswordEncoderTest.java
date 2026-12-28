package me.totoku103.crypto.password;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.junit.jupiter.api.Test;

/**
 * Pbkdf2Sha512PasswordEncoder 단위 테스트.
 *
 * <p>대부분의 테스트는 빠른 실행을 위해 작은 반복 횟수를 사용한다. 기본 생성자(권장 반복 횟수) 검증은 별도
 * 테스트에서 다룬다.
 */
class Pbkdf2Sha512PasswordEncoderTest {

  private static final int FAST_ITERATIONS = 1000;

  private static final int SALT_BYTES = 16;

  private static final int HASH_BYTES = 32;

  private static final Base64.Encoder B64 = Base64.getEncoder().withoutPadding();

  /** 빠른 테스트용 저비용 인코더. */
  private final Pbkdf2Sha512PasswordEncoder encoder =
      new Pbkdf2Sha512PasswordEncoder(FAST_ITERATIONS);

  @Test
  void encode_returnsVersionCharFollowedBySaltAndHash() {
    final String stored = encoder.encode("P@ssw0rd!");

    assertEquals(65, stored.length(), stored);
    assertTrue(stored.matches("^1[A-Za-z0-9+/]{64}$"), stored);
    assertEquals(SALT_BYTES + HASH_BYTES, Base64.getDecoder().decode(stored.substring(1)).length);
    assertTrue(Pbkdf2Sha512PasswordEncoder.isPbkdf2Sha512Hash(stored));
  }

  @Test
  void encode_storesOnlySaltAndHashWithoutAlgorithmOrIterations() throws Exception {
    final String raw = "P@ssw0rd!";
    final String stored = encoder.encode(raw);
    final byte[] body = Base64.getDecoder().decode(stored.substring(1));

    // 본문 48바이트가 salt 16바이트와 PBKDF2 출력 32바이트로 정확히 채워지므로 다른 정보가 들어갈 자리가 없다
    assertEquals(SALT_BYTES + HASH_BYTES, body.length);
    final PBEKeySpec spec =
        new PBEKeySpec(raw.toCharArray(), saltOf(stored), FAST_ITERATIONS, HASH_BYTES * 8);
    assertArrayEquals(
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).getEncoded(),
        hashOf(stored));
    // 반복 횟수가 달라도 버전 문자와 길이가 같아 저장값만으로는 횟수를 알 수 없다
    final String otherIterations = new Pbkdf2Sha512PasswordEncoder(7).encode(raw);
    assertEquals(stored.length(), otherIterations.length());
    assertEquals(stored.charAt(0), otherIterations.charAt(0));
  }

  @Test
  void unpairedSurrogateIsRejectedInsteadOfBeingReplaced() {
    final String loneHigh = "pw\uD800";
    final String loneLow = "pw\uDC00";
    final String replaced = encoder.encode("pw?");

    assertThrows(IllegalArgumentException.class, () -> encoder.encode(loneHigh));
    assertThrows(IllegalArgumentException.class, () -> encoder.encode(loneLow));
    // 잘못된 문자를 '?'로 바꿔 계산하면 서로 다른 비밀번호가 일치해 버린다
    assertFalse(encoder.matches(loneHigh, replaced));
    assertFalse(encoder.matches(loneLow, replaced));
    assertTrue(encoder.matches("pw?", replaced));
  }

  @Test
  void matches_supportsSupplementaryCharacters() {
    // 짝이 맞는 surrogate(이모지 등)는 정상 입력이다
    final String raw = "pw\uD83D\uDE00\uD83D\uDD11";
    final String stored = encoder.encode(raw);

    assertTrue(encoder.matches(raw, stored));
    assertFalse(encoder.matches("pw\uD83D\uDE00", stored));
  }

  @Test
  void encode_usesRandomSaltPerCall() {
    final String first = encoder.encode("samePassword");
    final String second = encoder.encode("samePassword");

    assertNotEquals(first, second);
    assertFalse(Arrays.equals(saltOf(first), saltOf(second)));
  }

  @Test
  void encode_rejectsNull() {
    assertThrows(IllegalArgumentException.class, () -> encoder.encode(null));
  }

  @Test
  void matches_returnsTrueForCorrectPasswordAndFalseForWrong() {
    final String stored = encoder.encode("correct-horse");

    assertTrue(encoder.matches("correct-horse", stored));
    assertFalse(encoder.matches("wrong-horse", stored));
    assertFalse(encoder.matches("correct-horse ", stored));
    assertFalse(encoder.matches("Correct-horse", stored));
  }

  @Test
  void matches_supportsUnicodePassword() {
    final String raw = "한글비밀번호_123!@#";
    final String stored = encoder.encode(raw);

    assertTrue(encoder.matches(raw, stored));
    assertFalse(encoder.matches("한글비밀번호_124!@#", stored));
  }

  @Test
  void matches_supportsEmptyAndVeryLongPassword() {
    final StringBuilder longPassword = new StringBuilder();
    for (int i = 0; i < 1000; i++) {
      longPassword.append("가a1!");
    }
    final String emptyStored = encoder.encode("");
    final String longStored = encoder.encode(longPassword);

    assertTrue(encoder.matches("", emptyStored));
    assertFalse(encoder.matches(" ", emptyStored));
    assertTrue(encoder.matches(longPassword, longStored));
    // 긴 입력의 마지막 한 글자 차이도 구분한다(입력 절단 없음)
    assertFalse(
        encoder.matches(longPassword.substring(0, longPassword.length() - 1) + "?", longStored));
  }

  @Test
  void matches_failsWhenEncoderIterationsDifferFromEncodingTime() {
    // 반복 횟수는 저장값에 없으므로, 저장할 때와 같은 횟수로 설정한 인코더만 검증할 수 있다
    final String stored = encoder.encode("pw");

    assertTrue(new Pbkdf2Sha512PasswordEncoder(FAST_ITERATIONS).matches("pw", stored));
    assertFalse(new Pbkdf2Sha512PasswordEncoder(FAST_ITERATIONS + 1).matches("pw", stored));
  }

  @Test
  void matches_returnsFalseForNullOrMalformedInput() {
    final String stored = encoder.encode("pw");

    assertFalse(encoder.matches(null, stored));
    assertFalse(encoder.matches("pw", null));
    assertFalse(encoder.matches("pw", ""));
    assertFalse(encoder.matches("pw", "plain-text"));
    assertFalse(encoder.matches("pw", stored.substring(0, 64)));
    assertFalse(encoder.matches("pw", stored + "A"));
    assertFalse(encoder.matches("pw", stored + "="));
    assertFalse(encoder.matches("pw", " " + stored));
    assertFalse(encoder.matches("pw", stored + " "));
    assertFalse(encoder.matches("pw", "2" + stored.substring(1)));
    assertFalse(encoder.matches("pw", stored.substring(1)));
    assertFalse(encoder.matches("pw", stored.substring(0, 64) + "*"));
    assertFalse(encoder.matches("pw", stored.substring(0, 64) + "\n"));
  }

  @Test
  void matches_rejectsOtherEncodersFormats() {
    final String bcrypt = new BCryptPasswordEncoder(4).encode("pw");
    final String argon2 = new Argon2idPasswordEncoder(256, 1, 1).encode("pw");
    final String stored = encoder.encode("pw");

    assertFalse(encoder.matches("pw", bcrypt));
    assertFalse(encoder.matches("pw", argon2));
    assertFalse(new BCryptPasswordEncoder(4).matches("pw", stored));
    assertFalse(new Argon2idPasswordEncoder(256, 1, 1).matches("pw", stored));
  }

  @Test
  void matches_rejectsTamperedSaltAndHash() {
    final String stored = encoder.encode("pw");
    final byte[] body = Base64.getDecoder().decode(stored.substring(1));
    final byte[] tamperedSalt = body.clone();
    tamperedSalt[0] ^= 0x01;
    final byte[] tamperedHash = body.clone();
    tamperedHash[body.length - 1] ^= 0x01;

    assertFalse(encoder.matches("pw", "1" + B64.encodeToString(tamperedSalt)));
    assertFalse(encoder.matches("pw", "1" + B64.encodeToString(tamperedHash)));
    assertTrue(encoder.matches("pw", "1" + B64.encodeToString(body)));
  }

  @Test
  void matches_knownAnswerVectors() {
    // PBKDF2-HMAC-SHA512, P="password", S="saltsaltsaltsalt", dkLen=32. 독립 구현으로 계산한 값.
    assertTrue(
        new Pbkdf2Sha512PasswordEncoder(1)
            .matches(
                "password", "1c2FsdHNhbHRzYWx0c2FsdMzGvSy/V1vTRMnPVCh3/G6Tcsvx8eHfOSxs9fYDi7V0"));
    assertTrue(
        new Pbkdf2Sha512PasswordEncoder(2)
            .matches(
                "password", "1c2FsdHNhbHRzYWx0c2FsdE36Uli0rNbbfSdpiNryHWHqB9RNNw2BqbwXcJYoKWiQ"));
    assertTrue(
        new Pbkdf2Sha512PasswordEncoder(4096)
            .matches(
                "password", "1c2FsdHNhbHRzYWx0c2FsdH3GmZPCKrREoTV0udcbLK/FTmiRTZ3f0A7VwjVFuFTV"));
    assertFalse(
        new Pbkdf2Sha512PasswordEncoder(4096)
            .matches(
                "Password", "1c2FsdHNhbHRzYWx0c2FsdH3GmZPCKrREoTV0udcbLK/FTmiRTZ3f0A7VwjVFuFTV"));
  }

  @Test
  void encode_isInteroperableWithJdkPbkdf2WithHmacSha512() throws Exception {
    final String raw = "interop-한글-P@ss";
    final String stored = encoder.encode(raw);
    final byte[] salt = saltOf(stored);
    final byte[] expected = hashOf(stored);

    final PBEKeySpec spec =
        new PBEKeySpec(raw.toCharArray(), salt, FAST_ITERATIONS, HASH_BYTES * 8);
    final byte[] jdk =
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).getEncoded();

    assertArrayEquals(expected, jdk, "JDK 표준 PBKDF2WithHmacSHA512 결과와 같아야 함");
  }

  @Test
  void upgradeNeeded_falseForOwnFormatAndTrueForEverythingElse() {
    final String stored = encoder.encode("pw");

    assertFalse(encoder.upgradeNeeded(stored));
    assertTrue(encoder.upgradeNeeded(null));
    assertTrue(encoder.upgradeNeeded(""));
    assertTrue(encoder.upgradeNeeded("legacy-cipher-text"));
    assertTrue(encoder.upgradeNeeded(stored.substring(0, 64)));
    assertTrue(encoder.upgradeNeeded("2" + stored.substring(1)));
    assertTrue(encoder.upgradeNeeded(new BCryptPasswordEncoder(4).encode("pw")));
    assertTrue(encoder.upgradeNeeded(new Argon2idPasswordEncoder(256, 1, 1).encode("pw")));
  }

  @Test
  void isPbkdf2Sha512Hash_distinguishesFromHexAndPaddedBase64Values() {
    // 블록 암호문을 16진수나 패딩 있는 base64로 적은 값은 길이가 짝수이거나 4의 배수라서 65자가 될 수 없다
    final String hexCipherText = "1A2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F809";
    final String base64CipherText = B64.encodeToString(new byte[48]);

    assertFalse(Pbkdf2Sha512PasswordEncoder.isPbkdf2Sha512Hash(hexCipherText));
    assertFalse(Pbkdf2Sha512PasswordEncoder.isPbkdf2Sha512Hash(base64CipherText));
    assertFalse(Pbkdf2Sha512PasswordEncoder.isPbkdf2Sha512Hash(null));
    assertTrue(Pbkdf2Sha512PasswordEncoder.isPbkdf2Sha512Hash("1" + base64CipherText));
  }

  @Test
  void constructor_validatesParameters() {
    assertThrows(IllegalArgumentException.class, () -> new Pbkdf2Sha512PasswordEncoder(0));
    assertThrows(IllegalArgumentException.class, () -> new Pbkdf2Sha512PasswordEncoder(-1));
    assertThrows(
        IllegalArgumentException.class,
        () -> new Pbkdf2Sha512PasswordEncoder(Pbkdf2Sha512PasswordEncoder.MAX_ITERATIONS + 1));
    assertEquals(
        Pbkdf2Sha512PasswordEncoder.MAX_ITERATIONS,
        new Pbkdf2Sha512PasswordEncoder(Pbkdf2Sha512PasswordEncoder.MAX_ITERATIONS)
            .getIterations());
  }

  @Test
  void defaultConstructor_usesRecommendedIterations() throws Exception {
    final Pbkdf2Sha512PasswordEncoder defaults = new Pbkdf2Sha512PasswordEncoder();

    final String stored = defaults.encode("default-params");

    assertEquals(210_000, defaults.getIterations());
    assertEquals(65, stored.length());
    assertTrue(defaults.matches("default-params", stored));
    assertFalse(defaults.upgradeNeeded(stored));
    final PBEKeySpec spec =
        new PBEKeySpec("default-params".toCharArray(), saltOf(stored), 210_000, HASH_BYTES * 8);
    assertArrayEquals(
        hashOf(stored),
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).getEncoded());
  }

  @Test
  void encoder_isUsableThroughPasswordEncoderInterface() {
    final PasswordEncoder generic = new Pbkdf2Sha512PasswordEncoder(FAST_ITERATIONS);

    final String stored = generic.encode(new StringBuilder("via-interface"));

    assertTrue(generic.matches("via-interface", stored));
    assertTrue(generic.matches(new StringBuilder("via-interface"), stored));
    assertFalse(generic.upgradeNeeded(stored));
  }

  @Test
  void encoder_isThreadSafeAndNeverReusesSalt() throws Exception {
    final ExecutorService pool = Executors.newFixedThreadPool(8);
    try {
      final List<Future<String>> futures = new ArrayList<>();
      for (int i = 0; i < 64; i++) {
        final String raw = "pw-" + i;
        futures.add(
            pool.submit(
                (Callable<String>)
                    () -> {
                      final String stored = encoder.encode(raw);
                      return encoder.matches(raw, stored) && !encoder.matches(raw + "x", stored)
                          ? stored
                          : null;
                    }));
      }
      final Set<String> salts = new HashSet<>();
      for (final Future<String> future : futures) {
        final String stored = future.get();
        assertNotNull(stored);
        salts.add(B64.encodeToString(saltOf(stored)));
      }
      assertEquals(64, salts.size(), "동시 호출에서도 salt가 겹치지 않아야 함");
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  void encodeSeparately_returnsSaltAndVersionedHashAsSeparateStrings() throws Exception {
    final SeparatedPassword separated = encoder.encodeSeparately("P@ssw0rd!");
    final String salt = separated.getSalt();
    final String hash = separated.getHash();

    assertTrue(salt.matches("^[A-Za-z0-9+/]{22}$"), salt);
    assertTrue(hash.matches("^1[A-Za-z0-9+/]{43}$"), hash);
    final byte[] saltBytes = Base64.getDecoder().decode(salt);
    final byte[] hashBytes = Base64.getDecoder().decode(hash.substring(1));
    assertEquals(SALT_BYTES, saltBytes.length);
    assertEquals(HASH_BYTES, hashBytes.length);
    final PBEKeySpec spec =
        new PBEKeySpec("P@ssw0rd!".toCharArray(), saltBytes, FAST_ITERATIONS, HASH_BYTES * 8);
    assertArrayEquals(
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).getEncoded(),
        hashBytes);
  }

  @Test
  void encodeSeparately_usesRandomSaltPerCall() {
    final SeparatedPassword first = encoder.encodeSeparately("samePassword");
    final SeparatedPassword second = encoder.encodeSeparately("samePassword");

    assertNotEquals(first.getSalt(), second.getSalt());
    assertNotEquals(first.getHash(), second.getHash());
  }

  @Test
  void encodeSeparately_rejectsNullAndUnpairedSurrogate() {
    assertThrows(IllegalArgumentException.class, () -> encoder.encodeSeparately(null));
    assertThrows(IllegalArgumentException.class, () -> encoder.encodeSeparately("pw\uD800"));
  }

  @Test
  void matchesSeparated_returnsTrueOnlyForCorrectPasswordSaltAndHash() {
    final SeparatedPassword separated = encoder.encodeSeparately("correct-horse");
    final SeparatedPassword other = encoder.encodeSeparately("correct-horse");
    final String salt = separated.getSalt();
    final String hash = separated.getHash();

    assertTrue(encoder.matches("correct-horse", salt, hash));
    assertFalse(encoder.matches("wrong-horse", salt, hash));
    // 다른 행의 salt나 해시와 짝이 바뀌면 일치하지 않는다
    assertFalse(encoder.matches("correct-horse", other.getSalt(), hash));
    assertFalse(encoder.matches("correct-horse", salt, other.getHash()));
    assertFalse(encoder.matches("correct-horse", hash, salt));
    assertFalse(new Pbkdf2Sha512PasswordEncoder(FAST_ITERATIONS + 1).matches("correct-horse", salt, hash));
  }

  @Test
  void matchesSeparated_returnsFalseForNullOrMalformedInput() {
    final SeparatedPassword separated = encoder.encodeSeparately("pw");
    final String salt = separated.getSalt();
    final String hash = separated.getHash();
    final String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    assertFalse(encoder.matches(null, salt, hash));
    assertFalse(encoder.matches("pw", null, hash));
    assertFalse(encoder.matches("pw", salt, null));
    assertFalse(encoder.matches("pw", "", hash));
    assertFalse(encoder.matches("pw", salt, ""));
    assertFalse(encoder.matches("pw", salt.substring(1), hash));
    assertFalse(encoder.matches("pw", salt + "A", hash));
    assertFalse(encoder.matches("pw", salt + "==", hash));
    assertFalse(encoder.matches("pw", salt, hash.substring(1)));
    assertFalse(encoder.matches("pw", salt, "2" + hash.substring(1)));
    assertFalse(encoder.matches("pw", salt, hash + "="));
    assertFalse(encoder.matches("pw", salt + " ", hash));
    assertFalse(encoder.matches("pw", salt, hash + " "));
    assertFalse(encoder.matches("pw", salt.substring(0, 21) + "*", hash));
    // 마지막 base64 글자의 남는 비트만 바꾼 값: 디코딩 결과는 같지만 문자열은 다르다
    assertFalse(encoder.matches("pw", bumpLastChar(salt, alphabet), hash));
    assertFalse(encoder.matches("pw", salt, bumpLastChar(hash, alphabet)));
    assertFalse(encoder.matches("pw\uD800", salt, hash));
    assertTrue(encoder.matches("pw", salt, hash));
  }

  @Test
  void upgradeNeededSeparated_falseForOwnFormatAndTrueForEverythingElse() {
    final SeparatedPassword separated = encoder.encodeSeparately("pw");

    assertFalse(encoder.upgradeNeeded(separated.getSalt(), separated.getHash()));
    assertTrue(encoder.upgradeNeeded(null, separated.getHash()));
    assertTrue(encoder.upgradeNeeded(separated.getSalt(), null));
    assertTrue(encoder.upgradeNeeded(separated.getSalt(), "legacy-cipher-text"));
    assertTrue(encoder.upgradeNeeded("", separated.getHash()));
    // 한 컬럼 형식의 값을 해시 자리에 넣은 경우도 이 형식이 아니다
    assertTrue(encoder.upgradeNeeded(separated.getSalt(), encoder.encode("pw")));
  }

  @Test
  void toSeparated_convertsCombinedValueWithoutChangingSaltOrHash() {
    final String combined = encoder.encode("pw");

    final SeparatedPassword separated = Pbkdf2Sha512PasswordEncoder.toSeparated(combined);

    assertArrayEquals(saltOf(combined), Base64.getDecoder().decode(separated.getSalt()));
    assertArrayEquals(
        hashOf(combined), Base64.getDecoder().decode(separated.getHash().substring(1)));
    assertTrue(encoder.matches("pw", separated.getSalt(), separated.getHash()));
    assertFalse(encoder.matches("pw2", separated.getSalt(), separated.getHash()));
  }

  @Test
  void toCombined_convertsSeparatedValueWithoutChangingSaltOrHash() {
    final SeparatedPassword separated = encoder.encodeSeparately("pw");

    final String combined =
        Pbkdf2Sha512PasswordEncoder.toCombined(separated.getSalt(), separated.getHash());

    assertEquals(65, combined.length());
    assertTrue(encoder.matches("pw", combined));
    assertFalse(encoder.matches("pw2", combined));
    assertFalse(encoder.upgradeNeeded(combined));
  }

  @Test
  void conversion_roundTripsInBothDirections() {
    for (int i = 0; i < 50; i++) {
      final String combined = encoder.encode("pw-" + i);
      final SeparatedPassword separated = Pbkdf2Sha512PasswordEncoder.toSeparated(combined);
      assertEquals(
          combined,
          Pbkdf2Sha512PasswordEncoder.toCombined(separated.getSalt(), separated.getHash()));

      final SeparatedPassword original = encoder.encodeSeparately("pw-" + i);
      final SeparatedPassword roundTripped =
          Pbkdf2Sha512PasswordEncoder.toSeparated(
              Pbkdf2Sha512PasswordEncoder.toCombined(original.getSalt(), original.getHash()));
      assertEquals(original, roundTripped);
      assertEquals(original.hashCode(), roundTripped.hashCode());
    }
  }

  @Test
  void conversion_rejectsValuesThatAreNotThisFormat() {
    final SeparatedPassword separated = encoder.encodeSeparately("pw");

    assertThrows(IllegalArgumentException.class, () -> Pbkdf2Sha512PasswordEncoder.toSeparated(null));
    assertThrows(
        IllegalArgumentException.class,
        () -> Pbkdf2Sha512PasswordEncoder.toSeparated("legacy-cipher-text"));
    assertThrows(
        IllegalArgumentException.class,
        () -> Pbkdf2Sha512PasswordEncoder.toSeparated(separated.getHash()));
    assertThrows(
        IllegalArgumentException.class,
        () -> Pbkdf2Sha512PasswordEncoder.toCombined(null, separated.getHash()));
    assertThrows(
        IllegalArgumentException.class,
        () -> Pbkdf2Sha512PasswordEncoder.toCombined(separated.getSalt(), null));
    assertThrows(
        IllegalArgumentException.class,
        () -> Pbkdf2Sha512PasswordEncoder.toCombined(separated.getHash(), separated.getSalt()));
    assertThrows(
        IllegalArgumentException.class,
        () -> Pbkdf2Sha512PasswordEncoder.toCombined(separated.getSalt(), encoder.encode("pw")));
  }

  @Test
  void separatedPassword_rejectsNullParts() {
    assertThrows(IllegalArgumentException.class, () -> new SeparatedPassword(null, "h"));
    assertThrows(IllegalArgumentException.class, () -> new SeparatedPassword("s", null));
    assertNotEquals(new SeparatedPassword("s", "h"), new SeparatedPassword("s", "x"));
  }

  private static String bumpLastChar(String base64, String alphabet) {
    final int last = base64.length() - 1;
    final char bumped = alphabet.charAt(alphabet.indexOf(base64.charAt(last)) + 1);
    return base64.substring(0, last) + bumped;
  }

  private static byte[] saltOf(String stored) {
    final byte[] body = Base64.getDecoder().decode(stored.substring(1));
    return Arrays.copyOfRange(body, 0, SALT_BYTES);
  }

  private static byte[] hashOf(String stored) {
    final byte[] body = Base64.getDecoder().decode(stored.substring(1));
    return Arrays.copyOfRange(body, SALT_BYTES, body.length);
  }
}
