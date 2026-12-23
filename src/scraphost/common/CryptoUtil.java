package scraphost.common;

import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * Cryptographic helpers: token & recovery-code generation, SHA-256 hashing,
 * PBKDF2 password hashing for /_admin, PEM loading/saving, and pure-Java
 * self-signed ECDSA certificate generation.
 */
public final class CryptoUtil {
  private static final SecureRandom RNG = new SecureRandom();
  // Unambiguous uppercase alphanumeric (omits 0, O, 1, I, L)
  private static final char[] RECOVERY_ALPHABET =
      "23456789ABCDEFGHJKMNPQRSTUVWXYZ".toCharArray();
  private static final int PBKDF2_ITERATIONS = 210_000;

  public record CertMaterial(PrivateKey privateKey, X509Certificate[] chain) {}

  private CryptoUtil() {}

  public static String generateBootId() {
    return randomHex(4);
  }

  public static String generateProbeId() {
    return "prb_" + randomHex(10);
  }

  public static String generateNonce() {
    return randomHex(16);
  }

  public static String generateAuthToken() {
    return "sh_tok_" + randomHex(32);
  }

  public static String generateInviteToken() {
    return "inv_" + randomHex(20);
  }

  public static String generateSessionToken() {
    return randomHex(32);
  }

  /**
   * Generates a human-friendly recovery code like SCRAP-K9X4-M7P2-W3Q8-Z5N6.
   */
  public static String generateRecoveryCode() {
    StringBuilder sb = new StringBuilder("SCRAP");
    for (int group = 0; group < 4; group++) {
      sb.append('-');
      for (int i = 0; i < 4; i++) {
        sb.append(RECOVERY_ALPHABET[RNG.nextInt(RECOVERY_ALPHABET.length)]);
      }
    }
    return sb.toString();
  }

  /**
   * Normalizes a user-typed recovery code (strips hyphens/spaces and uppercases)
   * before hashing so minor formatting differences don't cause failures.
   */
  public static String normalizeRecoveryCode(String code) {
    if (code == null) {
      return "";
    }
    StringBuilder sb = new StringBuilder(code.length());
    for (int i = 0; i < code.length(); i++) {
      char c = code.charAt(i);
      if (c != '-' && !Character.isWhitespace(c)) {
        sb.append(Character.toUpperCase(c));
      }
    }
    return sb.toString();
  }

  public static String hashRecoveryCode(String recoveryCode) {
    return sha256Hex("scraphost-recovery-v1:" + normalizeRecoveryCode(recoveryCode));
  }

  public static boolean verifyRecoveryCode(String providedCode, String expectedHashHex) {
    if (providedCode == null || expectedHashHex == null || expectedHashHex.isBlank()) {
      return false;
    }
    String actualHash = hashRecoveryCode(providedCode);
    return constantTimeEquals(actualHash, expectedHashHex.toLowerCase(Locale.ROOT));
  }

  public static String hashAuthToken(String token) {
    return sha256Hex("scraphost-authtoken-v1:" + (token == null ? "" : token.trim()));
  }

  public static boolean verifyAuthToken(String providedToken, String expectedHashHex) {
    if (providedToken == null || expectedHashHex == null || expectedHashHex.isBlank()) {
      return false;
    }
    String actualHash = hashAuthToken(providedToken);
    return constantTimeEquals(actualHash, expectedHashHex.toLowerCase(Locale.ROOT));
  }

  public static String sha256Hex(String input) {
    return sha256Hex(input.getBytes(StandardCharsets.UTF_8));
  }

  public static String sha256Hex(byte[] bytes) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      return HexFormat.of().formatHex(md.digest(bytes));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  public static boolean constantTimeEquals(String a, String b) {
    if (a == null || b == null) {
      return false;
    }
    return MessageDigest.isEqual(
        a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
  }

  public static String hashPassword(String password) {
    if (password == null || password.isEmpty()) {
      throw new IllegalArgumentException("Password must not be empty");
    }
    byte[] salt = new byte[16];
    RNG.nextBytes(salt);
    byte[] derived = pbkdf2(password.toCharArray(), salt, PBKDF2_ITERATIONS);
    return "pbkdf2_sha256$"
        + PBKDF2_ITERATIONS
        + "$"
        + Base64.getEncoder().encodeToString(salt)
        + "$"
        + Base64.getEncoder().encodeToString(derived);
  }

  public static boolean verifyPassword(String password, String storedHash) {
    if (password == null || storedHash == null) {
      return false;
    }
    String[] parts = storedHash.split("\\$");
    if (parts.length != 4 || !"pbkdf2_sha256".equals(parts[0])) {
      return false;
    }
    try {
      int iterations = Integer.parseInt(parts[1]);
      byte[] salt = Base64.getDecoder().decode(parts[2]);
      byte[] expected = Base64.getDecoder().decode(parts[3]);
      byte[] actual = pbkdf2(password.toCharArray(), salt, iterations);
      return MessageDigest.isEqual(actual, expected);
    } catch (Exception e) {
      return false;
    }
  }

  private static byte[] pbkdf2(char[] password, byte[] salt, int iterations) {
    try {
      PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, 256);
      SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
      return skf.generateSecret(spec).getEncoded();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("PBKDF2 unavailable", e);
    }
  }

  public static KeyPair generateEcKeyPair() {
    try {
      KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
      kpg.initialize(new ECGenParameterSpec("secp256r1"), RNG);
      return kpg.generateKeyPair();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Failed to generate EC keypair", e);
    }
  }

  /**
   * Generates an in-memory self-signed ECDSA P-256 certificate for initial port probing
   * and local testing before Let's Encrypt issuance completes.
   */
  public static CertMaterial generateSelfSignedCert(String commonName) {
    try {
      KeyPair kp = generateEcKeyPair();
      Instant now = Instant.now();
      X500Name subject = new X500Name("CN=" + commonName);
      BigInteger serial = new BigInteger(128, RNG).abs().add(BigInteger.ONE);
      JcaX509v3CertificateBuilder builder =
          new JcaX509v3CertificateBuilder(
              subject,
              serial,
              Date.from(now.minus(1, ChronoUnit.HOURS)),
              Date.from(now.plus(3650, ChronoUnit.DAYS)),
              subject,
              kp.getPublic());

      if (SubdomainValidator.isValidDomainName(commonName) || "localhost".equals(commonName)) {
        GeneralNames sans =
            new GeneralNames(new GeneralName(GeneralName.dNSName, commonName));
        builder.addExtension(Extension.subjectAlternativeName, false, sans);
      }

      ContentSigner signer =
          new JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate());
      X509CertificateHolder holder = builder.build(signer);
      X509Certificate cert =
          new JcaX509CertificateConverter().getCertificate(holder);
      return new CertMaterial(kp.getPrivate(), new X509Certificate[] {cert});
    } catch (Exception e) {
      throw new IllegalStateException("Failed to generate self-signed certificate", e);
    }
  }

  public static void writePemCertMaterial(
      CertMaterial material, Path fullchainPath, Path privkeyPath) throws IOException {
    try {
      Base64.Encoder mime = Base64.getMimeEncoder(64, new byte[] {'\n'});
      StringBuilder certPem = new StringBuilder();
      for (X509Certificate cert : material.chain()) {
        certPem
            .append("-----BEGIN CERTIFICATE-----\n")
            .append(mime.encodeToString(cert.getEncoded()))
            .append("\n-----END CERTIFICATE-----\n");
      }
      AtomicFiles.writeString(fullchainPath, certPem.toString());

      String keyPem =
          "-----BEGIN PRIVATE KEY-----\n"
              + mime.encodeToString(material.privateKey().getEncoded())
              + "\n-----END PRIVATE KEY-----\n";
      AtomicFiles.writeString(privkeyPath, keyPem);
    } catch (GeneralSecurityException e) {
      throw new IOException("Failed encoding certificate/key to PEM", e);
    }
  }

  public static CertMaterial loadPemCertMaterial(Path fullchainPath, Path privkeyPath)
      throws IOException, GeneralSecurityException {
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    List<X509Certificate> certs = new ArrayList<>();
    try (var in = Files.newInputStream(fullchainPath)) {
      for (var c : cf.generateCertificates(in)) {
        certs.add((X509Certificate) c);
      }
    }
    if (certs.isEmpty()) {
      throw new GeneralSecurityException("No X.509 certificates found in " + fullchainPath);
    }

    String keyPem = Files.readString(privkeyPath, StandardCharsets.UTF_8);
    byte[] pkcs8Bytes;
    try (PEMParser parser = new PEMParser(new StringReader(keyPem))) {
      Object obj = parser.readObject();
      if (obj instanceof PrivateKeyInfo pki) {
        pkcs8Bytes = pki.getEncoded();
      } else if (obj instanceof PEMKeyPair kp) {
        pkcs8Bytes = kp.getPrivateKeyInfo().getEncoded();
      } else {
        throw new GeneralSecurityException(
            "Unsupported PEM private key object in " + privkeyPath);
      }
    }

    PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(pkcs8Bytes);
    PrivateKey privateKey = null;
    for (String alg : List.of("EC", "RSA", "Ed25519")) {
      try {
        privateKey = KeyFactory.getInstance(alg).generatePrivate(spec);
        break;
      } catch (GeneralSecurityException ignored) {
      }
    }
    if (privateKey == null) {
      throw new GeneralSecurityException("Could not decode PKCS#8 private key in " + privkeyPath);
    }
    return new CertMaterial(privateKey, certs.toArray(new X509Certificate[0]));
  }

  public static void writeKeyPairPem(KeyPair kp, Path pemPath) throws IOException {
    Base64.Encoder mime = Base64.getMimeEncoder(64, new byte[] {'\n'});
    String pem =
        "-----BEGIN PRIVATE KEY-----\n"
            + mime.encodeToString(kp.getPrivate().getEncoded())
            + "\n-----END PRIVATE KEY-----\n"
            + "-----BEGIN PUBLIC KEY-----\n"
            + mime.encodeToString(kp.getPublic().getEncoded())
            + "\n-----END PUBLIC KEY-----\n";
    AtomicFiles.writeString(pemPath, pem);
  }

  public static KeyPair loadOrCreateEcKeyPairPem(Path pemPath) throws IOException {
    if (Files.isReadable(pemPath)) {
      try {
        String content = Files.readString(pemPath, StandardCharsets.UTF_8);
        byte[] privDer = extractPemBlock(content, "PRIVATE KEY");
        byte[] pubDer = extractPemBlock(content, "PUBLIC KEY");
        if (privDer != null && pubDer != null) {
          KeyFactory kf = KeyFactory.getInstance("EC");
          var priv = kf.generatePrivate(new PKCS8EncodedKeySpec(privDer));
          var pub = kf.generatePublic(new X509EncodedKeySpec(pubDer));
          return new KeyPair(pub, priv);
        }
      } catch (Exception ignored) {
        // Regenerate cleanly if legacy single-block or corrupted
      }
    }
    KeyPair fresh = generateEcKeyPair();
    writeKeyPairPem(fresh, pemPath);
    return fresh;
  }

  private static byte[] extractPemBlock(String pem, String label) {
    String begin = "-----BEGIN " + label + "-----";
    String end = "-----END " + label + "-----";
    int s = pem.indexOf(begin);
    if (s < 0) {
      return null;
    }
    int e = pem.indexOf(end, s + begin.length());
    if (e < 0) {
      return null;
    }
    String b64 = pem.substring(s + begin.length(), e).replaceAll("\\s+", "");
    return Base64.getDecoder().decode(b64);
  }

  private static String randomHex(int numBytes) {
    byte[] buf = new byte[numBytes];
    RNG.nextBytes(buf);
    return HexFormat.of().formatHex(buf);
  }
}
