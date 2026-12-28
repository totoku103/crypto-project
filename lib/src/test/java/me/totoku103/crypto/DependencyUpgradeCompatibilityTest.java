package me.totoku103.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import me.totoku103.crypto.core.utils.ByteUtils;
import me.totoku103.crypto.enums.SeedCbcTransformations;
import me.totoku103.crypto.java.seed.SeedCbc;
import me.totoku103.crypto.kisa.aria.mode.AriaModes;
import me.totoku103.crypto.password.Argon2idPasswordEncoder;
import me.totoku103.crypto.password.BCryptPasswordEncoder;
import me.totoku103.crypto.password.Pbkdf2Sha512PasswordEncoder;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;

/**
 * 의존 라이브러리와 빌드 도구를 올려도 이미 저장된 값이 그대로 해석되는지 확인한다.
 *
 * <p>기대값은 모두 BouncyCastle 1.81을 쓰던 배포본으로 만든 것이다. BouncyCastle에 위임하는 기능만 대상으로 한다.
 */
class DependencyUpgradeCompatibilityTest {

  private static final String PASSWORD = "P@ssw0rd!한글";
  private static final String WRONG_PASSWORD = "P@ssw0rd!한국";

  private static final byte[] KEY_128 = ByteUtils.fromHexString("000102030405060708090a0b0c0d0e0f");
  private static final byte[] KEY_256 =
      ByteUtils.fromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  private static final byte[] IV = ByteUtils.fromHexString("0f0e0d0c0b0a09080706050403020100");
  private static final byte[] NONCE = ByteUtils.fromHexString("101112131415161718191a1b");
  private static final byte[] AAD = "header".getBytes(StandardCharsets.UTF_8);
  private static final byte[] MESSAGE =
      "BouncyCastle upgrade compatibility 한글 메시지".getBytes(StandardCharsets.UTF_8);
  private static final byte[] TWO_BLOCKS =
      ByteUtils.fromHexString("00112233445566778899aabbccddeeff0123456789abcdeffedcba9876543210");
  private static final int TAG_BITS = 128;

  @Test
  void bouncyCastle_isNotAVersionWithKnownVulnerabilities() {
    final double version = new BouncyCastleProvider().getVersion();

    // 1.85 미만에는 인증서 이름 제약 우회, RSA 서명 검증 누락 등 공개된 취약점이 있다
    assertTrue(version >= 1.85, "BouncyCastle 1.85 이상이어야 함: " + version);
  }

  @Test
  void tests_runOnJava8() {
    // 라이브러리는 Java 8에서 동작해야 하므로 테스트도 Java 8에서 실행한다
    assertEquals("1.8", System.getProperty("java.specification.version"));
  }

  @Test
  void bcrypt_verifiesHashesStoredByEarlierRelease() {
    final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
    final String lowCost = "$2y$04$tju1zD6qdZ/9NUAzqjvyzO2cKyZpdvQfucvH1MI2tAl/IhvEz3PNW";
    final String defaultCost = "$2y$12$Z7bPXz9WEimw/4tTjsADz.HE5IWpemOk6xFmC86VSANDT3TU7xufO";

    assertTrue(encoder.matches(PASSWORD, lowCost));
    assertTrue(encoder.matches(PASSWORD, defaultCost));
    assertFalse(encoder.matches(WRONG_PASSWORD, lowCost));
    assertFalse(encoder.matches(WRONG_PASSWORD, defaultCost));
  }

  @Test
  void argon2id_verifiesHashStoredByEarlierRelease() {
    final Argon2idPasswordEncoder encoder = new Argon2idPasswordEncoder();
    final String stored =
        "$argon2id$v=19$m=47104,t=1,p=1$189C4+4gx4a0O4bhX2Jg2w"
            + "$VXPJQbH4j5260vSDtKJYZbJ1sWyC3t7LqpnP5IBJOmQ";

    assertTrue(encoder.matches(PASSWORD, stored));
    assertFalse(encoder.matches(WRONG_PASSWORD, stored));
    assertFalse(encoder.upgradeNeeded(stored));
  }

  @Test
  void pbkdf2_verifiesValuesStoredByEarlierRelease() {
    final Pbkdf2Sha512PasswordEncoder encoder = new Pbkdf2Sha512PasswordEncoder();
    final String combined = "1TystjmNikeuFstg3NmRqp+whXIrir7vNo7kqrV1L/ZctHGZrNdt1YjBgUq+Qz5tp";
    final String salt = "TystjmNikeuFstg3NmRqpw";
    final String hash = "17CFciuKvu82juSqtXUv9ly0cZms123ViMGBSr5DPm2k";

    assertTrue(encoder.matches(PASSWORD, combined));
    assertTrue(encoder.matches(PASSWORD, salt, hash));
    assertFalse(encoder.matches(WRONG_PASSWORD, combined));
    assertFalse(encoder.matches(WRONG_PASSWORD, salt, hash));
    assertEquals(combined, Pbkdf2Sha512PasswordEncoder.toCombined(salt, hash));
  }

  @Test
  void seedCbc_producesSameCiphertextAsEarlierRelease() {
    final SeedCbc padded = new SeedCbc(SeedCbcTransformations.SEED_CBC_PKCS7_PADDING);
    final SeedCbc unpadded = new SeedCbc(SeedCbcTransformations.SEED_CBC_NO_PADDING);
    final byte[] paddedCiphertext =
        ByteUtils.fromHexString(
            "9140f60c203bccdbd65ebe38da410333cb6db4334f9df51422773fcb62eb11e9"
                + "bbce3b4ad6d9ec7c00fcc3530005765164f29a176ba04c591bf1503cd775f4b7");
    final byte[] unpaddedCiphertext =
        ByteUtils.fromHexString("b35516d1b1f43dcea0fc17a9b02f7f56c84b2fdf50bcb3a0c73bb99752441ed4");

    assertArrayEquals(paddedCiphertext, padded.encrypt(MESSAGE, KEY_128, IV));
    assertArrayEquals(MESSAGE, padded.decrypt(paddedCiphertext, KEY_128, IV));
    assertArrayEquals(unpaddedCiphertext, unpadded.encrypt(TWO_BLOCKS, KEY_128, IV));
    assertArrayEquals(TWO_BLOCKS, unpadded.decrypt(unpaddedCiphertext, KEY_128, IV));
  }

  @Test
  void ariaCbc_producesSameCiphertextAsEarlierRelease() {
    final byte[] ciphertext =
        ByteUtils.fromHexString("08186e7986b43c2c7b93c7c95373c4d85bcf46c0c3067f480fef38beab7666d1");

    assertArrayEquals(ciphertext, AriaModes.encryptCbc(KEY_256, IV, TWO_BLOCKS));
    assertArrayEquals(TWO_BLOCKS, AriaModes.decryptCbc(KEY_256, IV, ciphertext));
  }

  @Test
  void ariaStreamModes_produceSameCiphertextAsEarlierRelease() {
    final byte[] ctr =
        ByteUtils.fromHexString(
            "a39f486dd0e75d85928fd83803066c48e860072acda0071cd67dc6fc897c00f4"
                + "03ec923290659f88cd1a32e4453c2b3d17981e");
    final byte[] cfb =
        ByteUtils.fromHexString(
            "a39f486dd0e75d85928fd83803066c48b4edd21bf4b3b84e13a83dbf2d26651a"
                + "9a6f0cc84579c3bfed821e9effaa402a6b394d");
    final byte[] ofb =
        ByteUtils.fromHexString(
            "a39f486dd0e75d85928fd83803066c4867b9d043cae9d83045f8c072e244bdaf"
                + "765d4f9668fc2c3802d0834970ba4996f8f1bd");

    assertArrayEquals(ctr, AriaModes.processCtr(KEY_256, IV, MESSAGE));
    assertArrayEquals(MESSAGE, AriaModes.processCtr(KEY_256, IV, ctr));
    assertArrayEquals(cfb, AriaModes.encryptCfb(KEY_256, IV, MESSAGE));
    assertArrayEquals(MESSAGE, AriaModes.decryptCfb(KEY_256, IV, cfb));
    assertArrayEquals(ofb, AriaModes.processOfb(KEY_256, IV, MESSAGE));
    assertArrayEquals(MESSAGE, AriaModes.processOfb(KEY_256, IV, ofb));
  }

  @Test
  void ariaGcm_producesSameCiphertextAndTagAsEarlierRelease() throws InvalidCipherTextException {
    final byte[] ciphertext =
        ByteUtils.fromHexString(
            "ed51c7707803f52adb9b4552a63cd0ac978df7f1a46e54cbab5bef0e41e84f81"
                + "de4e31a2998d723d7640c10ce1061dbbd28937");
    final byte[] tag = ByteUtils.fromHexString("46a5e30098868cbc87ccf1750e7105d3");

    final AriaModes.AeadResult result =
        AriaModes.encryptGcm(KEY_256, NONCE, AAD, MESSAGE, TAG_BITS);

    assertArrayEquals(ciphertext, result.ciphertext);
    assertArrayEquals(tag, result.tag);
    assertArrayEquals(MESSAGE, AriaModes.decryptGcm(KEY_256, NONCE, AAD, ciphertext, tag));
  }

  @Test
  void ariaCcm_producesSameCiphertextAndTagAsEarlierRelease() throws InvalidCipherTextException {
    final byte[] ciphertext =
        ByteUtils.fromHexString(
            "620f954b668c88c8356476918c298127541358487e740764271a2b9746dcd8cc"
                + "d168aeb39c8848b037e7931093d8af4facc83e");
    final byte[] tag = ByteUtils.fromHexString("506bdf0be15a94a8f42a74590019748a");

    final AriaModes.AeadResult result =
        AriaModes.encryptCcm(KEY_256, NONCE, AAD, MESSAGE, TAG_BITS);

    assertArrayEquals(ciphertext, result.ciphertext);
    assertArrayEquals(tag, result.tag);
    assertArrayEquals(MESSAGE, AriaModes.decryptCcm(KEY_256, NONCE, AAD, ciphertext, tag));
  }

  @Test
  void ariaCmac_producesSameTagAsEarlierRelease() {
    final byte[] mac = ByteUtils.fromHexString("03c0171ed74ee519f09b1e42b0a08985");

    assertArrayEquals(mac, AriaModes.cmac(KEY_256, MESSAGE));
  }
}
