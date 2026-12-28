package me.totoku103.crypto.password;

/**
 * salt와 해시를 서로 다른 컬럼에 저장하는 경우에 쓰는 인코딩 결과.
 *
 * <p>두 값은 한 쌍이다. 저장할 때 함께 쓰고, 검증할 때 같은 행에서 함께 읽어야 한다. 한쪽만 바뀌면 검증에
 * 실패한다.
 */
public final class SeparatedPassword {

  private final String salt;
  private final String hash;

  /**
   * @param salt salt 컬럼에 저장할 문자열 (null 불가)
   * @param hash 비밀번호 컬럼에 저장할 문자열 (null 불가)
   * @throws IllegalArgumentException 인자가 null인 경우
   */
  public SeparatedPassword(String salt, String hash) {
    if (salt == null) {
      throw new IllegalArgumentException("salt must not be null");
    }
    if (hash == null) {
      throw new IllegalArgumentException("hash must not be null");
    }
    this.salt = salt;
    this.hash = hash;
  }

  /** salt 컬럼에 저장할 문자열을 반환한다. */
  public String getSalt() {
    return salt;
  }

  /** 비밀번호 컬럼에 저장할 문자열을 반환한다. */
  public String getHash() {
    return hash;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof SeparatedPassword)) {
      return false;
    }
    final SeparatedPassword that = (SeparatedPassword) other;
    return salt.equals(that.salt) && hash.equals(that.hash);
  }

  @Override
  public int hashCode() {
    return 31 * salt.hashCode() + hash.hashCode();
  }
}
