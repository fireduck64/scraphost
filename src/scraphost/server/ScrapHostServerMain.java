package scraphost.server;

import java.net.InetAddress;
import java.net.NetworkInterface;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import scraphost.common.IpUtil;

/**
 * Production entry point for the scraphost.1209k.com server monolith.
 */
public final class ScrapHostServerMain {
  private ScrapHostServerMain() {}

  public static void main(String[] args) throws Exception {
    Path dataDir = Path.of("/var/lib/scraphost");
    int httpsPort = 443;
    int httpPort = 80;
    boolean mockDns = false;
    boolean disableAcme = false;

    for (int i = 0; i < args.length; i++) {
      switch (args[i]) {
        case "--data-dir" -> dataDir = Path.of(args[++i]);
        case "--https-port" -> httpsPort = Integer.parseInt(args[++i]);
        case "--http-port" -> httpPort = Integer.parseInt(args[++i]);
        case "--mock-dns" -> mockDns = true;
        case "--disable-acme" -> disableAcme = true;
        default ->
            throw new IllegalArgumentException("Unknown argument: " + args[i]);
      }
    }

    ServerConfig base = ServerConfig.defaults(dataDir);
    ServerConfig config =
        new ServerConfig(
            base.dbPath(),
            httpsPort,
            httpPort,
            443,
            base.operatorMasterRecoveryCodeHash(),
            base.geminiApiKey(),
            base.abuseEmail(),
            base.staticWebDir(),
            base.downloadsDir(),
            base.certsDir(),
            base.asnTsvPath(),
            base.maxClaimsPerHourPer64(),
            base.maxClaimsPerDayPer48(),
            base.maxRecoveryFailsPerHour(),
            base.maxGeminiCallsPerDay());

    ServerDatabase db = new ServerDatabase(config.dbPath());
    DnsProvider dns = mockDns ? new InMemoryDnsProvider() : new AwsRoute53DnsProvider();
    PortProber prober = new PortProber(config.clientProbePort());
    AsnLookup asnLookup = AsnLookup.loadFromTsvIfPresent(config.asnTsvPath());
    HelpGuideGenerator helpGen =
        new HelpGuideGenerator.GeminiOrFallbackGenerator(config.geminiApiKey());

    MonolithHttpServer server =
        new MonolithHttpServer(config, db, dns, prober, asnLookup, helpGen);
    ScheduledExecutorService acmeSched =
        Executors.newSingleThreadScheduledExecutor(
            r -> {
              Thread t = new Thread(r, "scraphost-server-acme");
              t.setDaemon(true);
              return t;
            });

    Runtime.getRuntime()
        .addShutdownHook(
            new Thread(
                () -> {
                  acmeSched.shutdownNow();
                  try {
                    server.close();
                  } catch (Exception ignored) {
                  }
                }));

    server.start();
    System.out.println(
        "ScrapHost Monolith started (HTTPS="
            + server.boundHttpsPort()
            + ", HTTP="
            + server.boundHttpPort()
            + ", DB="
            + config.dbPath()
            + ", mockDns="
            + mockDns
            + ")");

    if (!disableAcme && httpPort == 80 && httpsPort == 443) {
      String acmeUrl =
          System.getenv().getOrDefault("SCRAPHOST_ACME_URL", "acme://letsencrypt.org");
      ServerAcmeManager acmeMgr =
          new ServerAcmeManager(
              config.certsDir(), acmeUrl, db, server, discoverLocalPublicIps());
      acmeSched.scheduleWithFixedDelay(acmeMgr::syncAllCertificates, 2, 3600, TimeUnit.SECONDS);
    }

    Thread.currentThread().join();
  }

  private static Set<String> discoverLocalPublicIps() {
    Set<String> ips = new HashSet<>();
    try {
      var nics = NetworkInterface.getNetworkInterfaces();
      if (nics != null) {
        for (NetworkInterface nic : Collections.list(nics)) {
          if (!nic.isUp() || nic.isLoopback()) {
            continue;
          }
          for (InetAddress addr : Collections.list(nic.getInetAddresses())) {
            if (!addr.isLoopbackAddress() && !addr.isLinkLocalAddress()) {
              ips.add(IpUtil.normalizeIp(addr));
            }
          }
        }
      }
    } catch (Exception ignored) {
    }
    return ips;
  }
}
