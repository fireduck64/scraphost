package scraphost.server;

import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.shredzone.acme4j.Account;
import org.shredzone.acme4j.AccountBuilder;
import org.shredzone.acme4j.Authorization;
import org.shredzone.acme4j.Certificate;
import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.Session;
import org.shredzone.acme4j.Status;
import org.shredzone.acme4j.challenge.Http01Challenge;
import scraphost.common.CryptoUtil;
import scraphost.common.CryptoUtil.CertMaterial;
import scraphost.common.IpUtil;
import scraphost.server.ServerDatabase.DomainRow;

/**
 * Automatic Let's Encrypt HTTP-01 certificate issuer & renewer for the server monolith
 * itself (covering scraphost.1209k.com, v4./v6.scraphost.1209k.com, and all apex domains
 * in the SQLite `domains` table once their DNS points to this server).
 */
public final class ServerAcmeManager {
  private final Path certsRootDir;
  private final String acmeDirectoryUrl;
  private final ServerDatabase db;
  private final MonolithHttpServer server;
  private final Set<String> localServerIps;

  public ServerAcmeManager(
      Path certsRootDir,
      String acmeDirectoryUrl,
      ServerDatabase db,
      MonolithHttpServer server,
      Set<String> localServerIps) {
    this.certsRootDir = certsRootDir;
    this.acmeDirectoryUrl = acmeDirectoryUrl;
    this.db = db;
    this.server = server;
    this.localServerIps = localServerIps;
  }

  public void syncAllCertificates() {
    List<String> desiredHosts = new ArrayList<>();
    String primary =
        db.listAllDomains().stream()
            .filter(DomainRow::isPrimary)
            .map(DomainRow::baseDomain)
            .findFirst()
            .orElse("scraphost.org");
    desiredHosts.add(primary);
    desiredHosts.add("v4." + primary);
    desiredHosts.add("v6." + primary);
    for (DomainRow d : db.listAllDomains()) {
      desiredHosts.add(d.baseDomain());
    }

    Set<String> uniqueHosts = new LinkedHashSet<>(desiredHosts);
    for (String host : uniqueHosts) {
      try {
        if (!needsIssuanceOrRenewal(host)) {
          loadIntoSni(host);
          continue;
        }
        if (!resolvesToThisServer(host)) {
          continue;
        }
        System.out.println("[ACME] Issuing/renewing Let's Encrypt certificate for " + host + "...");
        issueHttp01Certificate(host);
        System.out.println("[ACME] Certificate live for " + host + "!");
      } catch (Exception e) {
        System.err.println("[ACME] Deferred cert for " + host + ": " + e.getMessage());
      }
    }
  }

  private boolean resolvesToThisServer(String host) {
    try {
      InetAddress[] resolved = InetAddress.getAllByName(host);
      if (resolved.length == 0) {
        return false;
      }
      if (localServerIps.isEmpty()) {
        return true;
      }
      for (InetAddress addr : resolved) {
        if (localServerIps.contains(IpUtil.normalizeIp(addr))) {
          return true;
        }
      }
      return false;
    } catch (Exception e) {
      return false;
    }
  }

  private boolean needsIssuanceOrRenewal(String host) {
    Path dir = certsRootDir.resolve(host);
    Path chain = dir.resolve("fullchain.pem");
    Path key = dir.resolve("privkey.pem");
    if (!Files.isReadable(chain) || !Files.isReadable(key)) {
      return true;
    }
    try {
      CertMaterial mat = CryptoUtil.loadPemCertMaterial(chain, key);
      Instant notAfter = mat.chain()[0].getNotAfter().toInstant();
      return Instant.now().plus(30, ChronoUnit.DAYS).isAfter(notAfter);
    } catch (Exception e) {
      return true;
    }
  }

  private void loadIntoSni(String host) {
    Path dir = certsRootDir.resolve(host);
    Path chain = dir.resolve("fullchain.pem");
    Path key = dir.resolve("privkey.pem");
    if (Files.isReadable(chain) && Files.isReadable(key)) {
      try {
        CertMaterial mat = CryptoUtil.loadPemCertMaterial(chain, key);
        server.sniKeyManager().putSiteCert(host, mat);
        if ("scraphost.org".equalsIgnoreCase(host)) {
          server.sniKeyManager().setDefaultCert(mat);
        }
      } catch (Exception ignored) {
      }
    }
  }

  private void issueHttp01Certificate(String host) throws Exception {
    Files.createDirectories(certsRootDir);
    KeyPair accountKey =
        CryptoUtil.loadOrCreateEcKeyPairPem(certsRootDir.resolve("acme-account.pem"));
    Session session = new Session(acmeDirectoryUrl);
    Account account =
        new AccountBuilder()
            .agreeToTermsOfService()
            .useKeyPair(accountKey)
            .create(session);

    Order order = account.newOrder().domains(host).create();
    for (Authorization auth : order.getAuthorizations()) {
      if (auth.getStatus() == Status.VALID) {
        continue;
      }
      Http01Challenge ch =
          auth.findChallenge(Http01Challenge.TYPE)
              .map(Http01Challenge.class::cast)
              .orElseThrow(
                  () -> new IllegalStateException("CA did not offer HTTP-01 for " + host));
      server.putAcmeHttp01Challenge(ch.getToken(), ch.getAuthorization());
      try {
        ch.trigger();
        int attempts = 0;
        while (auth.getStatus() != Status.VALID && attempts++ < 25) {
          if (auth.getStatus() == Status.INVALID) {
            throw new IllegalStateException("ACME HTTP-01 validation failed for " + host);
          }
          Thread.sleep(2500L);
          auth.update();
        }
        if (auth.getStatus() != Status.VALID) {
          throw new IllegalStateException("Timed out waiting for ACME HTTP-01 validation");
        }
      } finally {
        server.removeAcmeHttp01Challenge(ch.getToken());
      }
    }

    KeyPair domainKey = CryptoUtil.generateEcKeyPair();
    order.execute(domainKey);

    int attempts = 0;
    while (order.getStatus() != Status.VALID && attempts++ < 25) {
      if (order.getStatus() == Status.INVALID) {
        throw new IllegalStateException("ACME order marked INVALID for " + host);
      }
      Thread.sleep(2500L);
      order.update();
    }

    Certificate cert = order.getCertificate();
    if (cert == null) {
      throw new IllegalStateException("No certificate returned by ACME CA for " + host);
    }
    List<X509Certificate> chain = cert.getCertificateChain();
    CertMaterial mat =
        new CertMaterial(domainKey.getPrivate(), chain.toArray(new X509Certificate[0]));

    Path hostDir = certsRootDir.resolve(host);
    Files.createDirectories(hostDir);
    CryptoUtil.writePemCertMaterial(
        mat, hostDir.resolve("fullchain.pem"), hostDir.resolve("privkey.pem"));
    loadIntoSni(host);
  }
}
