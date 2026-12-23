package scraphost.common;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import org.junit.Test;
import scraphost.common.CryptoUtil.CertMaterial;

public class CommonTest {

  @Test
  public void fixedWidthUtcTimestampsSortChronologically() {
    Instant exactSecond = Instant.parse("2026-12-19T18:30:00Z");
    Instant withMillis = Instant.parse("2026-12-19T18:30:00.123Z");

    String s0 = TimeUtil.formatUtc(exactSecond);
    String s1 = TimeUtil.formatUtc(withMillis);

    assertEquals(24, s0.length());
    assertEquals("2026-12-19T18:30:00.000Z", s0);
    assertEquals("2026-12-19T18:30:00.123Z", s1);
    assertTrue("Exact whole second must sort before .123Z", s0.compareTo(s1) < 0);
  }

  @Test
  public void ipv6PrefixAndCgnatChecks() {
    InetAddress a = IpUtil.parseLiteral("2601:600:1234:5678:aaaa:bbbb:cccc:1111").orElseThrow();
    InetAddress b = IpUtil.parseLiteral("2601:0600:1234:5678::42").orElseThrow();
    InetAddress c = IpUtil.parseLiteral("2601:600:1234:5679::42").orElseThrow();

    assertTrue(IpUtil.inSameIpv6Prefix(a, b, 64));
    assertFalse(IpUtil.inSameIpv6Prefix(a, c, 64));
    assertTrue(IpUtil.inSameIpv6Prefix(a, c, 48));

    assertEquals("2601:600:1234:5678::/64", IpUtil.formatIpv6Prefix((Inet6Address) a, 64));
    assertEquals("2601:600:1234::/48", IpUtil.formatIpv6Prefix((Inet6Address) a, 48));

    assertTrue(IpUtil.isGlobalUnicastIpv6((Inet6Address) a));
    Inet6Address linkLocal = (Inet6Address) IpUtil.parseLiteral("fe80::1").orElseThrow();
    assertFalse(IpUtil.isGlobalUnicastIpv6(linkLocal));

    Inet6Address eui64 =
        (Inet6Address) IpUtil.parseLiteral("2602:f687:1:c5ab:dcec:b2ff:fecc:ff02").orElseThrow();
    Inet6Address opaque7217 =
        (Inet6Address) IpUtil.parseLiteral("2602:f687:1:c5ab:fd98:b42:32a0:1f9c").orElseThrow();
    assertTrue(IpUtil.isModifiedEui64(eui64));
    assertFalse(IpUtil.isModifiedEui64(opaque7217));

    Inet4Address cgnat = (Inet4Address) IpUtil.parseLiteral("100.64.12.9").orElseThrow();
    Inet4Address pub4 = (Inet4Address) IpUtil.parseLiteral("8.8.8.8").orElseThrow();
    assertTrue(IpUtil.isCgnatIpv4(cgnat));
    assertFalse(IpUtil.isGlobalPublicIpv4(cgnat));
    assertTrue(IpUtil.isGlobalPublicIpv4(pub4));

    assertTrue("Hostname must not trigger DNS or parse as literal", IpUtil.parseLiteral("scraphost.org").isEmpty());
  }

  @Test
  public void subdomainValidation() {
    assertTrue(SubdomainValidator.isValidSubdomainLabel("flowers"));
    assertTrue(SubdomainValidator.isValidSubdomainLabel("my-art-2026"));
    assertTrue(SubdomainValidator.isValidSubdomainLabel("a"));
    assertFalse(SubdomainValidator.isValidSubdomainLabel("-bad"));
    assertFalse(SubdomainValidator.isValidSubdomainLabel("bad-"));
    assertFalse(SubdomainValidator.isValidSubdomainLabel("sub.domain"));
    assertFalse(SubdomainValidator.isValidSubdomainLabel("xn--p1ai"));
  }

  @Test
  public void recoveryCodeAndPasswordAndPemRoundTrip() throws Exception {
    String code = CryptoUtil.generateRecoveryCode();
    assertTrue(code.startsWith("SCRAP-"));
    String hash = CryptoUtil.hashRecoveryCode(code);
    assertTrue(CryptoUtil.verifyRecoveryCode(code, hash));
    assertTrue(CryptoUtil.verifyRecoveryCode(code.toLowerCase().replace("-", " "), hash));
    assertFalse(CryptoUtil.verifyRecoveryCode("SCRAP-2222-3333-4444-5555", hash));

    String pwHash = CryptoUtil.hashPassword("correct horse battery staple");
    assertTrue(CryptoUtil.verifyPassword("correct horse battery staple", pwHash));
    assertFalse(CryptoUtil.verifyPassword("wrong password", pwHash));

    Path dir = Files.createTempDirectory("scraphost-cert-test");
    Path certFile = dir.resolve("fullchain.pem");
    Path keyFile = dir.resolve("privkey.pem");
    CertMaterial mat = CryptoUtil.generateSelfSignedCert("flowers.selfhost.wtf");
    CryptoUtil.writePemCertMaterial(mat, certFile, keyFile);

    CertMaterial reloaded = CryptoUtil.loadPemCertMaterial(certFile, keyFile);
    assertEquals(1, reloaded.chain().length);
    assertNotNull(reloaded.privateKey());
    assertArrayEquals(mat.chain()[0].getEncoded(), reloaded.chain()[0].getEncoded());

    Path acctKey = dir.resolve("acme-account.pem");
    var kp1 = CryptoUtil.loadOrCreateEcKeyPairPem(acctKey);
    var kp2 = CryptoUtil.loadOrCreateEcKeyPairPem(acctKey);
    assertArrayEquals(kp1.getPrivate().getEncoded(), kp2.getPrivate().getEncoded());
    assertArrayEquals(kp1.getPublic().getEncoded(), kp2.getPublic().getEncoded());

    // Atomic stream quota check leaves no partial file
    Path quotaTarget = dir.resolve("too-big.bin");
    byte[] data = new byte[1024];
    boolean threw = false;
    try {
      AtomicFiles.writeStream(quotaTarget, new ByteArrayInputStream(data), 512);
    } catch (AtomicFiles.QuotaExceededException expected) {
      threw = true;
    }
    assertTrue(threw);
    assertFalse("Atomic upload failure must not leave target file behind", Files.exists(quotaTarget));
    assertEquals(
        "Temp files must be cleaned up",
        3,
        Files.list(dir).count()); // fullchain.pem, privkey.pem, acme-account.pem
  }

  @Test
  public void windowsNetshIpv6TemporaryAndDeprecatedParsing() {
    String sampleNetsh =
        """
        Interface 12: Ethernet

        Addr Type  DAD State   Valid Life Pref. Life Address
        ---------  ----------- ---------- ---------- ------------------------
        Public     Preferred     6d23h59m   6d23h59m 2602:f687:1:c5ab::10
        Temporary  Preferred      23h58m    23h58m   2602:f687:1:c5ab::20
        Temporary  Deprecated     18h12m        0s   2602:f687:1:c5ab::30
        Link       Preferred     infinite   infinite fe80::1234%12
        """;
    IpUtil.WindowsIpv6Flags flags = IpUtil.parseWindowsNetshIpv6Flags(sampleNetsh);
    assertEquals(1, flags.temporaryHex().size());
    assertEquals(1, flags.deprecatedHex().size());
    assertTrue(flags.temporaryHex().contains("2602f6870001c5ab0000000000000020"));
    assertTrue(flags.deprecatedHex().contains("2602f6870001c5ab0000000000000030"));
  }
}
