package me.totoku103.crypto.password;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * PBKDF2-HMAC-SHA512 기반 {@link PasswordEncoder} 구현.
 *
 * <p>BouncyCastle {@link PKCS5S2ParametersGenerator}(PKCS #5 v2 / RFC 8018)를 사용하며, 인코딩 시
 * {@link SecureRandom}으로 16바이트 랜덤 salt를 생성하고 256비트(32바이트) 해시를 산출한다. 비밀번호는
 * UTF-8 바이트로 변환해 입력하므로 JDK 표준 {@code PBKDF2WithHmacSHA512}와 같은 결과를 낸다. 입력 길이
 * 제한이나 절단은 없다. UTF-8로 변환할 수 없는 입력(짝이 맞지 않는 surrogate 문자)은 다른 문자로 바꿔
 * 계산하지 않고 거부한다. {@link #encode}는 예외를 던지고 {@link #matches}는 false를 반환한다.
 *
 * <p><b>저장 형식:</b> 버전 문자 한 글자 뒤에 salt와 해시를 이어 붙인 48바이트를 패딩 없는 표준
 * base64(64자)로 적은, 길이 65자의 문자열이다. salt가 포함되어 별도 컬럼 없이 검증할 수 있다. 알고리즘
 * 이름과 반복 횟수는 저장값에 적지 않으며, 버전 문자가 무엇을 뜻하는지는 이 클래스만 안다.
 *
 * <p><b>반복 횟수는 저장값에 없다.</b> 따라서 저장할 때와 같은 반복 횟수로 설정한 인코더만 검증할 수
 * 있다. 같은 저장소를 쓰는 모든 인스턴스는 반복 횟수를 똑같이 설정해야 하고, 값을 바꾸면 그 전에 저장한
 * 값은 모두 검증에 실패한다. 강도를 바꿔야 할 때는 새 버전 문자를 쓰는 형식을 추가해 기존 값과 구분한다.
 *
 * <p>길이가 65자(홀수)이므로, 블록 암호문을 16진수나 패딩 있는 base64로 적은 값과 길이만으로 구분된다.
 *
 * <p><b>salt를 다른 컬럼에 저장하는 경우:</b> {@link #encodeSeparately}는 salt(22자)와 해시(버전 문자 한
 * 글자 + 43자, 총 44자)를 따로 돌려주고, {@link #matches(CharSequence, String, String)}로 검증한다.
 * 계산은 한 컬럼 형식과 같으므로 {@link #toSeparated}와 {@link #toCombined}로 재계산 없이 서로 바꿀 수
 * 있다. salt는 비밀 값이 아니므로 어느 형식을 쓰든 안전성은 같다. 분리 형식에서는 두 값을 항상 함께
 * 저장하고 함께 읽어야 한다.
 */
public class Pbkdf2Sha512PasswordEncoder implements PasswordEncoder {

  /** 저장 형식의 버전 문자. salt 16바이트, 해시 32바이트 구성을 뜻한다. */
  private static final char VERSION = '1';

  /** salt 길이(바이트). */
  private static final int SALT_LENGTH = 16;

  /** 해시 출력 길이(바이트). 256비트. */
  private static final int HASH_LENGTH = 32;

  /** 버전 문자 뒤에 오는 base64 본문의 길이. 48바이트는 패딩 없이 정확히 64자가 된다. */
  private static final int BODY_LENGTH = (SALT_LENGTH + HASH_LENGTH) / 3 * 4;

  /** 저장 문자열 전체 길이. */
  private static final int ENCODED_LENGTH = 1 + BODY_LENGTH;

  /** 분리 형식에서 salt 문자열의 길이. 16바이트를 패딩 없는 base64로 적은 22자. */
  private static final int SEPARATED_SALT_CHARS = 22;

  /** 분리 형식에서 버전 문자 뒤에 오는 해시 문자열의 길이. 32바이트를 패딩 없는 base64로 적은 43자. */
  private static final int SEPARATED_HASH_CHARS = 43;

  /** OWASP가 PBKDF2-HMAC-SHA512에 권장하는 기본 반복 횟수. */
  public static final int DEFAULT_ITERATIONS = 210_000;

  /** 허용하는 반복 횟수의 상한. 설정 실수로 검증 한 번에 과도한 CPU를 쓰는 것을 막는다. */
  public static final int MAX_ITERATIONS = 10_000_000;

  private static final Base64.Encoder BASE64_ENCODER = Base64.getEncoder().withoutPadding();
  private static final Base64.Decoder BASE64_DECODER = Base64.getDecoder();

  private final int iterations;
  private final SecureRandom secureRandom = new SecureRandom();

  /** 기본 반복 횟수({@value #DEFAULT_ITERATIONS})로 생성한다. */
  public Pbkdf2Sha512PasswordEncoder() {
    this(DEFAULT_ITERATIONS);
  }

  /**
   * 지정한 반복 횟수로 생성한다.
   *
   * <p>반복 횟수는 저장값에 기록되지 않으므로, 한번 정한 값을 바꾸면 그 전에 저장한 값을 검증할 수 없다.
   *
   * @param iterations 반복 횟수 (1 ~ {@value #MAX_ITERATIONS})
   * @throws IllegalArgumentException 반복 횟수가 허용 범위를 벗어난 경우
   */
  public Pbkdf2Sha512PasswordEncoder(int iterations) {
    if (iterations < 1 || iterations > MAX_ITERATIONS) {
      throw new IllegalArgumentException(
          "iterations must be between 1 and " + MAX_ITERATIONS + ": " + iterations);
    }
    this.iterations = iterations;
  }

  @Override
  public String encode(CharSequence rawPassword) {
    return combine(newStoredHash(rawPassword));
  }

  /**
   * 원문 비밀번호를 인코딩해 salt와 해시를 따로 돌려준다. salt 컬럼이 따로 있는 저장소에 쓴다.
   *
   * @param rawPassword 원문 비밀번호 (null 불가)
   * @return salt(22자)와 해시(버전 문자 포함 44자)
   * @throws IllegalArgumentException 인자가 null이거나 UTF-8로 변환할 수 없는 경우
   */
  public SeparatedPassword encodeSeparately(CharSequence rawPassword) {
    return separate(newStoredHash(rawPassword));
  }

  @Override
  public boolean matches(CharSequence rawPassword, String encodedPassword) {
    return verify(rawPassword, parseCombined(encodedPassword));
  }

  /**
   * 원문 비밀번호가 따로 저장된 salt, 해시와 일치하는지 검증한다.
   *
   * @param rawPassword 검증할 원문 비밀번호
   * @param salt salt 컬럼에서 읽은 문자열
   * @param hash 비밀번호 컬럼에서 읽은 문자열
   * @return 일치하면 true, 불일치하거나 형식이 올바르지 않으면 false
   */
  public boolean matches(CharSequence rawPassword, String salt, String hash) {
    return verify(rawPassword, parseSeparated(salt, hash));
  }

  /**
   * 저장값이 이 인코더의 형식이 아니면 true를 반환한다.
   *
   * <p>반복 횟수가 저장값에 없으므로, 이 형식의 값끼리는 강도 차이를 가려낼 수 없다. 다른 방식으로 저장된
   * 값(다른 알고리즘의 해시, 양방향 암호문 등)을 이 형식으로 옮길 대상인지 판단하는 용도다.
   */
  @Override
  public boolean upgradeNeeded(String encodedPassword) {
    return parseCombined(encodedPassword) == null;
  }

  /**
   * 따로 저장된 salt와 해시가 이 인코더의 분리 형식이 아니면 true를 반환한다.
   *
   * @param salt salt 컬럼에서 읽은 문자열
   * @param hash 비밀번호 컬럼에서 읽은 문자열
   */
  public boolean upgradeNeeded(String salt, String hash) {
    return parseSeparated(salt, hash) == null;
  }

  /**
   * 문자열이 이 인코더의 한 컬럼 저장 형식인지 확인한다.
   *
   * @param value 검사할 문자열
   * @return 버전 문자와 길이, base64 본문이 모두 유효하면 true
   */
  public static boolean isPbkdf2Sha512Hash(String value) {
    return parseCombined(value) != null;
  }

  /**
   * 한 컬럼 형식의 저장값을 분리 형식으로 바꾼다. salt와 해시는 그대로이며 재계산하지 않는다.
   *
   * @param encodedPassword 한 컬럼 형식의 저장값 (65자)
   * @return 같은 salt와 해시를 담은 분리 형식
   * @throws IllegalArgumentException 한 컬럼 형식이 아닌 경우
   */
  public static SeparatedPassword toSeparated(String encodedPassword) {
    final StoredHash stored = parseCombined(encodedPassword);
    if (stored == null) {
      throw new IllegalArgumentException("encodedPassword is not in the combined format");
    }
    return separate(stored);
  }

  /**
   * 분리 형식의 salt와 해시를 한 컬럼 형식으로 바꾼다. salt와 해시는 그대로이며 재계산하지 않는다.
   *
   * @param salt 분리 형식의 salt (22자)
   * @param hash 분리 형식의 해시 (버전 문자 포함 44자)
   * @return 같은 salt와 해시를 담은 한 컬럼 형식 (65자)
   * @throws IllegalArgumentException 분리 형식이 아닌 경우
   */
  public static String toCombined(String salt, String hash) {
    final StoredHash stored = parseSeparated(salt, hash);
    if (stored == null) {
      throw new IllegalArgumentException("salt and hash are not in the separated format");
    }
    return combine(stored);
  }

  /** 설정된 반복 횟수를 반환한다. */
  public int getIterations() {
    return iterations;
  }

  /** 새 salt를 만들어 비밀번호를 해시한다. */
  private StoredHash newStoredHash(CharSequence rawPassword) {
    if (rawPassword == null) {
      throw new IllegalArgumentException("rawPassword must not be null");
    }
    final byte[] passwordBytes = toUtf8(rawPassword);
    if (passwordBytes == null) {
      throw new IllegalArgumentException("rawPassword contains an unpaired surrogate character");
    }
    final byte[] salt = new byte[SALT_LENGTH];
    secureRandom.nextBytes(salt);
    return new StoredHash(salt, hash(passwordBytes, salt, iterations));
  }

  /** 저장값에서 꺼낸 salt로 다시 계산해 해시와 비교한다. stored가 null이면 불일치다. */
  private boolean verify(CharSequence rawPassword, StoredHash stored) {
    if (rawPassword == null || stored == null) {
      return false;
    }
    final byte[] passwordBytes = toUtf8(rawPassword);
    if (passwordBytes == null) {
      // 변환할 수 없는 입력은 어떤 저장값과도 일치하지 않는다
      return false;
    }
    final byte[] computed = hash(passwordBytes, stored.salt, iterations);
    // 상수 시간 비교로 타이밍 공격 방지
    return MessageDigest.isEqual(stored.hash, computed);
  }

  private static String combine(StoredHash stored) {
    final byte[] body = new byte[SALT_LENGTH + HASH_LENGTH];
    System.arraycopy(stored.salt, 0, body, 0, SALT_LENGTH);
    System.arraycopy(stored.hash, 0, body, SALT_LENGTH, HASH_LENGTH);
    return VERSION + BASE64_ENCODER.encodeToString(body);
  }

  private static SeparatedPassword separate(StoredHash stored) {
    return new SeparatedPassword(
        BASE64_ENCODER.encodeToString(stored.salt),
        VERSION + BASE64_ENCODER.encodeToString(stored.hash));
  }

  /**
   * 한 컬럼 형식의 저장 문자열을 해석한다. 길이, 버전 문자, base64 본문 중 하나라도 맞지 않으면 null을
   * 반환한다. 검증과 형식 판정이 같은 기준으로 판단하도록 한곳에서 검사한다.
   */
  private static StoredHash parseCombined(String value) {
    if (value == null || value.length() != ENCODED_LENGTH || value.charAt(0) != VERSION) {
      return null;
    }
    final byte[] body = decodeExact(value.substring(1), SALT_LENGTH + HASH_LENGTH);
    if (body == null) {
      return null;
    }
    return new StoredHash(
        Arrays.copyOfRange(body, 0, SALT_LENGTH), Arrays.copyOfRange(body, SALT_LENGTH, body.length));
  }

  /** 분리 형식의 salt와 해시 문자열을 해석한다. 어느 한쪽이라도 형식이 맞지 않으면 null을 반환한다. */
  private static StoredHash parseSeparated(String salt, String hash) {
    if (salt == null || salt.length() != SEPARATED_SALT_CHARS) {
      return null;
    }
    if (hash == null
        || hash.length() != 1 + SEPARATED_HASH_CHARS
        || hash.charAt(0) != VERSION) {
      return null;
    }
    final byte[] saltBytes = decodeExact(salt, SALT_LENGTH);
    final byte[] hashBytes = decodeExact(hash.substring(1), HASH_LENGTH);
    if (saltBytes == null || hashBytes == null) {
      return null;
    }
    return new StoredHash(saltBytes, hashBytes);
  }

  /**
   * 패딩 없는 base64를 디코딩한다. 디코딩에 실패하거나, 바이트 수가 기대와 다르거나, 다시 인코딩한 결과가
   * 입력과 다르면(패딩 문자가 섞였거나 남는 비트가 0이 아닌 표기) null을 반환한다.
   */
  private static byte[] decodeExact(String base64, int expectedBytes) {
    final byte[] decoded;
    try {
      decoded = BASE64_DECODER.decode(base64);
    } catch (IllegalArgumentException e) {
      return null;
    }
    if (decoded.length != expectedBytes) {
      return null;
    }
    return BASE64_ENCODER.encodeToString(decoded).equals(base64) ? decoded : null;
  }

  /**
   * 비밀번호를 UTF-8 바이트로 변환한다. 변환할 수 없는 문자가 있으면 null을 반환한다.
   *
   * <p>{@code String.getBytes}는 변환할 수 없는 문자를 {@code ?}로 바꾸므로 서로 다른 비밀번호가 같은
   * 바이트가 될 수 있다. 이를 막기 위해 변환 오류를 그대로 보고받는다.
   */
  private static byte[] toUtf8(CharSequence rawPassword) {
    final ByteBuffer buffer;
    try {
      buffer =
          StandardCharsets.UTF_8
              .newEncoder()
              .onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT)
              .encode(CharBuffer.wrap(rawPassword));
    } catch (CharacterCodingException e) {
      return null;
    }
    final byte[] bytes = new byte[buffer.remaining()];
    buffer.get(bytes);
    if (buffer.hasArray()) {
      Arrays.fill(buffer.array(), (byte) 0);
    }
    return bytes;
  }

  /** PBKDF2-HMAC-SHA512를 계산한다. 계산이 끝나면 넘겨받은 비밀번호 바이트를 0으로 덮는다. */
  private static byte[] hash(byte[] passwordBytes, byte[] salt, int iterations) {
    try {
      final PKCS5S2ParametersGenerator generator =
          new PKCS5S2ParametersGenerator(new SHA512Digest());
      generator.init(passwordBytes, salt, iterations);
      return ((KeyParameter) generator.generateDerivedParameters(HASH_LENGTH * 8)).getKey();
    } finally {
      // 이 클래스가 만든 바이트 사본만 지운다. 호출자가 넘긴 문자열은 지울 수 없다.
      Arrays.fill(passwordBytes, (byte) 0);
    }
  }

  /** 저장값에서 꺼낸 salt와 해시 바이트. */
  private static final class StoredHash {
    private final byte[] salt;
    private final byte[] hash;

    private StoredHash(byte[] salt, byte[] hash) {
      this.salt = salt;
      this.hash = hash;
    }
  }
}
