package scraphost.client;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import org.shredzone.acme4j.Account;
import org.shredzone.acme4j.AccountBuilder;
import org.shredzone.acme4j.Authorization;
import org.shredzone.acme4j.Certificate;
import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.Session;
import org.shredzone.acme4j.Status;
import org.shredzone.acme4j.challenge.Dns01Challenge;
import org.shredzone.acme4j.challenge.Http01Challenge;
import scraphost.client.WorkspaceManager.SiteConfig;
import scraphost.common.CryptoUtil;
import scraphost.common.CryptoUtil.CertMaterial;

/**
 * Pure-Java Let's Encrypt ACME certificate manager using acme4j.
 * Uses scoped DNS-01 delegation via the ScrapHost server for broker-managed sites
 * (or HTTP-01 for custom domains), writing certs atomically into sites/<fqdn>/certs/.
 */
public final class AcmeCertManager {
  private final WorkspaceManager workspace;
  private final BrokerApiClient broker;
  private final MultiSiteWebServer webServer;

  public AcmeCertManager(
      WorkspaceManager workspace,
      BrokerApiClient broker,
      MultiSiteWebServer webServer) {
    this.workspace = workspace;
    this.broker = broker;
    this.webServer = webServer;
  }

  public boolean needsIssuanceOrRenewal(String fqdn) {
    Path chainPath = workspace.certsDir(fqdn).resolve("fullchain.pem");
    Path keyPath = workspace.certsDir(fqdn).resolve("privkey.pem");
    if (!Files.isReadable(chainPath) || !Files.isReadable(keyPath)) {
      return true;
    }
    try {
      CertMaterial mat = CryptoUtil.loadPemCertMaterial(chainPath, keyPath);
      X509Certificate leaf = mat.chain()[0];
      Instant notAfter = leaf.getNotAfter().toInstant();
      return Instant.now().plus(30, ChronoUnit.DAYS).isAfter(notAfter);
    } catch (Exception e) {
      return true;
    }
  }

  public void ensureValidCertificate(SiteConfig site) throws Exception {
    if (!needsIssuanceOrRenewal(site.fqdn())) {
      webServer.reloadSiteCert(site.fqdn());
      return;
    }
    issueCertificate(site);
  }

  public void issueCertificate(SiteConfig site) throws Exception {
    Path certsDir = workspace.certsDir(site.fqdn());
    Files.createDirectories(certsDir);

    KeyPair accountKey =
        CryptoUtil.loadOrCreateEcKeyPairPem(certsDir.resolve("acme-account.pem"));
    Session session = new Session(workspace.hostConfig().acmeDirectoryUrl());
    Account account =
        new AccountBuilder()
            .agreeToTermsOfService()
            .useKeyPair(accountKey)
            .create(session);

    Order order = account.newOrder().domains(site.fqdn()).create();

    for (Authorization auth : order.getAuthorizations()) {
      if (auth.getStatus() == Status.VALID) {
        continue;
      }
      if (site.managedByBroker()) {
        Dns01Challenge dns01 = auth.findChallenge(Dns01Challenge.TYPE).map(Dns01Challenge.class::cast)
            .orElseThrow(() -> new IllegalStateException("CA did not offer DNS-01 challenge"));
        String digest = dns01.getDigest();
        try {
          broker.putAcmeTxtAndWaitForSync(
              site.baseDomain(),
              site.subdomain(),
              site.authToken(),
              digest,
              Duration.ofSeconds(45));
          dns01.trigger();
          waitForAuthValid(auth);
        } finally {
          try {
            broker.deleteAcmeTxt(site.baseDomain(), site.subdomain(), site.authToken());
          } catch (Exception ignored) {
          }
        }
      } else {
        Http01Challenge http01 = auth.findChallenge(Http01Challenge.TYPE).map(Http01Challenge.class::cast)
            .orElseThrow(() -> new IllegalStateException("CA did not offer HTTP-01 challenge"));
        webServer.putAcmeHttp01Challenge(http01.getToken(), http01.getAuthorization());
        try {
          http01.trigger();
          waitForAuthValid(auth);
        } finally {
          webServer.removeAcmeHttp01Challenge(http01.getToken());
        }
      }
    }

    KeyPair domainKey = CryptoUtil.generateEcKeyPair();
    order.execute(domainKey);

    int attempts = 0;
    while (order.getStatus() != Status.VALID && attempts++ < 25) {
      if (order.getStatus() == Status.INVALID) {
        throw new IllegalStateException("ACME certificate order marked INVALID by CA");
      }
      Thread.sleep(2500L);
      order.update();
    }

    Certificate cert = order.getCertificate();
    if (cert == null) {
      throw new IllegalStateException("ACME order completed without certificate");
    }
    List<X509Certificate> chain = cert.getCertificateChain();
    CertMaterial material =
        new CertMaterial(domainKey.getPrivate(), chain.toArray(new X509Certificate[0]));

    CryptoUtil.writePemCertMaterial(
        material, certsDir.resolve("fullchain.pem"), certsDir.resolve("privkey.pem"));
    webServer.reloadSiteCert(site.fqdn());
  }

  private static void waitForAuthValid(Authorization auth) throws Exception {
    int attempts = 0;
    while (auth.getStatus() != Status.VALID && attempts++ < 25) {
      if (auth.getStatus() == Status.INVALID) {
        throw new IllegalStateException("ACME challenge validation failed (INVALID)");
      }
      Thread.sleep(2500L);
      auth.update();
    }
    if (auth.getStatus() != Status.VALID) {
      throw new IllegalStateException("Timed out waiting for ACME authorization");
    }
  }
}
