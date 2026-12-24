package scraphost.client;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import scraphost.client.NetworkInspector.StartupNetworkReport;
import scraphost.client.WorkspaceManager.HostConfig;
import scraphost.client.WorkspaceManager.SiteConfig;
import scraphost.common.ApiModels.ClaimResponse;
import scraphost.common.ApiModels.DnsUpdateResponse;
import scraphost.common.ApiModels.DomainItem;
import scraphost.common.ApiModels.GetHelpResponse;
import scraphost.common.ApiModels.RecoverResponse;
import scraphost.common.ApiModels.SubdomainCheckResponse;
import scraphost.common.AtomicFiles;
import scraphost.common.TimeUtil;

/**
 * Core client orchestrator shared by both the native Swing desktop GUI and --headless mode.
 */
public final class ClientEngine implements AutoCloseable {
  private final WorkspaceManager workspace;
  private final MultiSiteWebServer webServer;
  private final BrokerApiClient broker;
  private final AcmeCertManager acme;
  private final ScheduledExecutorService scheduler;
  private final Consumer<String> logger;
  private final java.util.concurrent.atomic.AtomicInteger maintenanceTickCount =
      new java.util.concurrent.atomic.AtomicInteger(0);
  private volatile StartupNetworkReport latestNetworkReport;
  private volatile boolean duplicateInstanceDetected;
  private volatile boolean enableAcmeAutoIssue = true;

  public ClientEngine(
      Path workspaceDir,
      Integer portOverride,
      SSLContext customBrokerSsl,
      boolean enableAcmeAutoIssue,
      Consumer<String> logger)
      throws IOException {
    this.workspace = new WorkspaceManager(workspaceDir);
    this.enableAcmeAutoIssue = enableAcmeAutoIssue;
    this.logger = logger != null ? logger : System.out::println;

    HostConfig cfg = workspace.hostConfig();
    int listenPort = (portOverride != null) ? portOverride : cfg.httpsPort();
    this.webServer = new MultiSiteWebServer(workspace, listenPort);
    this.broker =
        new BrokerApiClient(
            cfg.serverBaseUrl(), cfg.v6BaseUrl(), cfg.v4BaseUrl(), customBrokerSsl);
    this.acme = new AcmeCertManager(workspace, broker, webServer);
    this.scheduler =
        Executors.newSingleThreadScheduledExecutor(
            r -> {
              Thread t = new Thread(r, "scraphost-ddns-heartbeat");
              t.setDaemon(true);
              return t;
            });
  }

  public void start() throws Exception {
    webServer.start();
    log(
        "ScrapHost v"
            + scraphost.common.ApiModels.VERSION
            + " ("
            + scraphost.common.ApiModels.BUILD
            + ") listening on [::]:"
            + webServer.boundHttpsPort()
            + " (workspace: "
            + workspace.rootDir()
            + ", bootId="
            + BrokerApiClient.processBootId()
            + ")");
    scheduler.scheduleWithFixedDelay(this::backgroundMaintenanceTick, 5, 5, TimeUnit.MINUTES);
  }

  public WorkspaceManager workspace() {
    return workspace;
  }

  public MultiSiteWebServer webServer() {
    return webServer;
  }

  public BrokerApiClient broker() {
    return broker;
  }

  public StartupNetworkReport latestNetworkReport() {
    return latestNetworkReport;
  }

  void setLatestNetworkReportForTest(StartupNetworkReport report) {
    this.latestNetworkReport = report;
  }

  public boolean duplicateInstanceDetected() {
    return duplicateInstanceDetected;
  }

  public StartupNetworkReport runNetworkCheck() {
    log("Running network & port 443 check...");
    HostConfig cfg = workspace.hostConfig();
    StartupNetworkReport report =
        NetworkInspector.runStartupCheck(
            broker, webServer, webServer.boundHttpsPort(), cfg.attemptUpnpIpv4(), this::log);
    this.latestNetworkReport = report;

    if (report.ipv6Reachable()) {
      log("IPv6 Port Check PASSED: [" + report.localStableIpv6() + "]");
    } else if (report.ipv6PortTest() != null) {
      log("IPv6 Port Check FAILED (" + report.ipv6PortTest().failureMode() + "): "
          + report.ipv6PortTest().diagnosticMessage());
    }
    if (report.ipv4Reachable()) {
      log("IPv4 Port Check PASSED: " + report.observedPublicIpv4()
          + (report.upnpPortMapped() ? " (opened via UPnP)" : ""));
    } else if (report.ipv4PortTest() != null) {
      log("IPv4 Port Check FAILED (" + report.ipv4PortTest().failureMode() + "): "
          + report.ipv4PortTest().diagnosticMessage());
    } else if ("CGNAT".equals(report.ipv4Status())) {
      log("IPv4 is behind ISP Carrier-Grade NAT (CGNAT).");
    }
    return report;
  }

  public GetHelpResponse fetchTroubleshootingGuide(StartupNetworkReport report)
      throws IOException, InterruptedException {
    log("Fetching router/ISP guide for " + report.routerFingerprint() + " on " + report.ispName() + "...");
    GetHelpResponse resp = broker.getHelp(report.toGetHelpRequest());
    String personalized = report.interpolateGuidePlaceholders(resp.guideMarkdown());
    return new GetHelpResponse(
        resp.cacheResult(),
        resp.detectedSummary(),
        resp.ispAsn(),
        resp.ispName(),
        personalized);
  }

  public List<DomainItem> listSelectableDomains() throws IOException, InterruptedException {
    return broker.listDomains().domains();
  }

  public SubdomainCheckResponse checkSubdomain(String baseDomain, String subdomain)
      throws IOException, InterruptedException {
    return broker.checkSubdomain(baseDomain, subdomain);
  }

  public boolean hasValidTlsCert(String fqdn) {
    return !acme.needsIssuanceOrRenewal(fqdn);
  }

  public record ClaimedSiteBundle(
      SiteConfig site, String recoveryCode, String initialInviteUrl) {}

  public ClaimedSiteBundle claimNewSite(
      String subdomain, String baseDomain, long quotaBytes) throws Exception {
    return claimNewSite(subdomain, baseDomain, quotaBytes, step -> {});
  }

  public ClaimedSiteBundle claimNewSite(
      String subdomain,
      String baseDomain,
      long quotaBytes,
      Consumer<String> stepProgress)
      throws Exception {
    Consumer<String> step = stepProgress != null ? stepProgress : s -> {};
    String fqdnPreview = subdomain.trim().toLowerCase() + "." + baseDomain.trim().toLowerCase();

    step.accept("Step 1/3: Claiming " + fqdnPreview + "...");
    ClaimResponse claimed = broker.claimSubdomain(subdomain, baseDomain);
    SiteConfig site =
        workspace.createOrUpdateBrokerSite(
            claimed.subdomain(), claimed.baseDomain(), claimed.authToken(), quotaBytes);
    writeStarterWelcomeIfEmpty(site.fqdn());
    String inviteToken = workspace.issueFriendInviteToken(site.fqdn());
    String inviteUrl = "https://" + site.fqdn() + "/_admin/claim?token=" + inviteToken;

    log("Claimed " + site.fqdn() + "!");
    syncSingleSiteDnsAndCert(site, false, step);
    step.accept("Ready: https://" + site.fqdn());
    return new ClaimedSiteBundle(
        workspace.getSite(site.fqdn()).orElse(site), claimed.recoveryCode(), inviteUrl);
  }

  public ClaimedSiteBundle recoverExistingSite(
      String subdomain, String baseDomain, String recoveryCode, long quotaBytes)
      throws Exception {
    return recoverExistingSite(subdomain, baseDomain, recoveryCode, quotaBytes, step -> {});
  }

  public ClaimedSiteBundle recoverExistingSite(
      String subdomain,
      String baseDomain,
      String recoveryCode,
      long quotaBytes,
      Consumer<String> stepProgress)
      throws Exception {
    Consumer<String> step = stepProgress != null ? stepProgress : s -> {};
    String fqdnPreview = subdomain.trim().toLowerCase() + "." + baseDomain.trim().toLowerCase();

    step.accept("Step 1/3: Verifying recovery code for " + fqdnPreview + "...");
    RecoverResponse rec = broker.recoverSubdomain(subdomain, baseDomain, recoveryCode);
    SiteConfig site =
        workspace.createOrUpdateBrokerSite(
            rec.subdomain(), rec.baseDomain(), rec.authToken(), quotaBytes);
    writeStarterWelcomeIfEmpty(site.fqdn());
    String inviteToken = workspace.issueFriendInviteToken(site.fqdn());
    String inviteUrl = "https://" + site.fqdn() + "/_admin/claim?token=" + inviteToken;

    log("Recovered " + site.fqdn() + " and rotated credentials.");
    syncSingleSiteDnsAndCert(site, false, step);
    step.accept("Ready: https://" + site.fqdn());
    return new ClaimedSiteBundle(
        workspace.getSite(site.fqdn()).orElse(site), rec.recoveryCode(), inviteUrl);
  }

  public String generateNewFriendInviteUrl(String fqdn) throws IOException {
    String tok = workspace.issueFriendInviteToken(fqdn);
    return "https://" + fqdn + "/_admin/claim?token=" + tok;
  }

  /**
   * Returns https://<fqdn>/_admin/ if an admin password is already configured on the site,
   * or generates a one-time setup link if no password has been set yet.
   */
  public String getWebAdminLaunchUrl(String fqdn) throws IOException {
    var siteOpt = workspace.getSite(fqdn);
    if (siteOpt.isPresent() && siteOpt.get().adminPasswordHash() != null) {
      return "https://" + fqdn + "/_admin/";
    }
    return generateNewFriendInviteUrl(fqdn);
  }

  public void syncAllSitesDnsAndCerts() {
    syncAllSitesDnsAndCerts(false);
  }

  public void syncAllSitesDnsAndCerts(boolean quietUnchangedHeartbeat) {
    try {
      for (SiteConfig site : workspace.listSites()) {
        syncSingleSiteDnsAndCert(site, quietUnchangedHeartbeat, s -> {});
      }
    } catch (IOException e) {
      log("Error listing sites: " + e.getMessage());
    }
  }

  public void syncSingleSiteDnsAndCert(SiteConfig site) {
    syncSingleSiteDnsAndCert(site, false, s -> {});
  }

  public void syncSingleSiteDnsAndCert(
      SiteConfig site,
      boolean quietUnchangedHeartbeat,
      Consumer<String> stepProgress) {
    if (!site.managedByBroker()) {
      return;
    }
    Consumer<String> step = stepProgress != null ? stepProgress : s -> {};
    StartupNetworkReport rep = this.latestNetworkReport;
    if (rep == null) {
      rep = runNetworkCheck();
    }

    step.accept("Step 2/3: Publishing DNS records for " + site.fqdn() + "...");
    boolean v6Ok = rep.ipv6Reachable() && rep.localStableIpv6() != null;
    boolean v4Ok = rep.ipv4Reachable() && rep.observedPublicIpv4() != null;
    DnsUpdateResponse latestResp = null;

    if (v6Ok) {
      try {
        DnsUpdateResponse r6 =
            broker.upsertSiteDnsWithProbe(
                site.baseDomain(),
                site.subdomain(),
                site.authToken(),
                "IPV6",
                rep.localStableIpv6(),
                quietUnchangedHeartbeat,
                webServer);
        latestResp = r6;
        if (r6.duplicateInstanceWarning()) {
          this.duplicateInstanceDetected = true;
          log("WARNING: Another computer appears to be updating " + site.fqdn() + " at the same time!");
        }
        if (!quietUnchangedHeartbeat || r6.route53Changed()) {
          log("Published AAAA for " + site.fqdn() + " -> " + r6.publishedIpv6());
        }
      } catch (Exception e) {
        log("IPv6 DNS update skipped/failed for " + site.fqdn() + ": " + e.getMessage());
      }
    }

    if (v4Ok) {
      try {
        DnsUpdateResponse r4 =
            broker.upsertSiteDnsWithProbe(
                site.baseDomain(),
                site.subdomain(),
                site.authToken(),
                "IPV4",
                rep.observedPublicIpv4(),
                quietUnchangedHeartbeat,
                webServer);
        latestResp = r4;
        if (r4.duplicateInstanceWarning()) {
          this.duplicateInstanceDetected = true;
        }
        if (!quietUnchangedHeartbeat || r4.route53Changed()) {
          log("Published A for " + site.fqdn() + " -> " + r4.publishedIpv4());
        }
      } catch (Exception e) {
        log("IPv4 DNS update skipped/failed for " + site.fqdn() + ": " + e.getMessage());
      }
    }

    // Whenever one protocol is live and the other is unreachable, clear any stale DNS record
    // on the unreachable protocol so dual-stack / single-stack visitors aren't sent to a dead IP.
    if (v6Ok && !v4Ok) {
      if (latestResp == null || latestResp.publishedIpv4() != null) {
        try {
          String staleV4 = latestResp != null ? latestResp.publishedIpv4() : null;
          DnsUpdateResponse cleared =
              broker.clearSiteDns(site.baseDomain(), site.subdomain(), site.authToken(), "IPV4");
          if (cleared.route53Changed()) {
            log(
                "Cleared unreachable IPv4 A record for "
                    + site.fqdn()
                    + (staleV4 != null ? " (was " + staleV4 + ")" : ""));
          }
        } catch (Exception e) {
          log("IPv4 DNS clear skipped/failed for " + site.fqdn() + ": " + e.getMessage());
        }
      }
    } else if (v4Ok && !v6Ok) {
      if (latestResp == null || latestResp.publishedIpv6() != null) {
        try {
          String staleV6 = latestResp != null ? latestResp.publishedIpv6() : null;
          DnsUpdateResponse cleared =
              broker.clearSiteDns(site.baseDomain(), site.subdomain(), site.authToken(), "IPV6");
          if (cleared.route53Changed()) {
            log(
                "Cleared unreachable IPv6 AAAA record for "
                    + site.fqdn()
                    + (staleV6 != null ? " (was " + staleV6 + ")" : ""));
          }
        } catch (Exception e) {
          log("IPv6 DNS clear skipped/failed for " + site.fqdn() + ": " + e.getMessage());
        }
      }
    }

    if (enableAcmeAutoIssue && acme.needsIssuanceOrRenewal(site.fqdn())) {
      try {
        step.accept(
            "Step 3/3: Waiting ~30s for Route 53 & Let's Encrypt TLS cert on "
                + site.fqdn()
                + "...");
        log("Requesting Let's Encrypt TLS certificate for " + site.fqdn() + "...");
        acme.ensureValidCertificate(site);
        log("TLS certificate ready and loaded for " + site.fqdn() + "!");
      } catch (Exception e) {
        log("TLS certificate issuance deferred for " + site.fqdn() + ": " + e.getMessage());
      }
    }
  }

  private void writeStarterWelcomeIfEmpty(String fqdn) throws IOException {
    Path contentDir = workspace.contentDir(fqdn);
    try (var stream = Files.list(contentDir)) {
      if (stream.findAny().isPresent()) {
        return;
      }
    }
    AtomicFiles.writeString(
        contentDir.resolve("welcome.txt"),
        "Welcome to "
            + fqdn
            + "!\n\n"
            + "Drop photos, videos, HTML, or Markdown files into this folder,\n"
            + "or manage your site remotely at https://"
            + fqdn
            + "/_admin\n");
  }

  private void backgroundMaintenanceTick() {
    try {
      int tick = maintenanceTickCount.incrementAndGet();
      StartupNetworkReport prev = this.latestNetworkReport;
      var v6Cands = scraphost.common.IpUtil.discoverLocalGlobalIpv6Candidates();
      String curStableV6 =
          v6Cands.isEmpty() ? null : scraphost.common.IpUtil.normalizeIp(v6Cands.get(0));
      String curLanV4 = NetworkInspector.discoverLocalLanIpv4().orElse(null);

      // Re-run full check if local IPv6/IPv4 changed, no protocol was reachable,
      // or every 30 minutes (6 x 5m ticks) to renew 1-hour UPnP leases & verify external ports.
      boolean ipUnchanged =
          prev != null
              && prev.anyReachable()
              && (tick % 6 != 0)
              && java.util.Objects.equals(prev.localStableIpv6(), curStableV6)
              && java.util.Objects.equals(prev.localLanIpv4(), curLanV4);

      if (!ipUnchanged) {
        runNetworkCheck();
        syncAllSitesDnsAndCerts(false);
      } else {
        syncAllSitesDnsAndCerts(true);
      }
    } catch (Exception e) {
      log("Background sync warning: " + e.getMessage());
    }
  }

  public Path logFilePath() {
    return workspace.rootDir().resolve("scraphost.log");
  }

  public synchronized void log(String msg) {
    String ts = TimeUtil.nowUtc();
    logger.accept("[" + ts.substring(11, 19) + "] " + msg);
    try {
      Path logFile = logFilePath();
      if (Files.isRegularFile(logFile) && Files.size(logFile) > 5L * 1024 * 1024) {
        Files.move(
            logFile,
            workspace.rootDir().resolve("scraphost.log.1"),
            StandardCopyOption.REPLACE_EXISTING);
      }
      Files.writeString(
          logFile,
          ts + " " + msg + System.lineSeparator(),
          StandardCharsets.UTF_8,
          StandardOpenOption.CREATE,
          StandardOpenOption.APPEND);
    } catch (IOException ignored) {
    }
  }

  @Override
  public void close() throws Exception {
    scheduler.shutdownNow();
    webServer.close();
  }
}
