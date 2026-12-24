package scraphost.client;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import org.junit.Test;
import scraphost.client.ClientEngine.ClaimedSiteBundle;
import scraphost.client.WorkspaceManager.HostConfig;
import scraphost.common.AtomicFiles;
import scraphost.common.CryptoUtil;
import scraphost.common.JsonUtil;
import scraphost.server.AsnLookup;
import scraphost.server.HelpGuideGenerator;
import scraphost.server.InMemoryDnsProvider;
import scraphost.server.MonolithHttpServer;
import scraphost.server.PortProber;
import scraphost.server.ServerConfig;
import scraphost.server.ServerDatabase;

public class ClientIntegrationTest {

  @Test
  public void multiSiteSniRangeAutoIndexAdminCrudAndBlog() throws Exception {
    // Allow setting custom Host headers in jdk.httpclient for virtual-host testing
    System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");

    Path wsDir = Files.createTempDirectory("scraphost-client-ws");
    WorkspaceManager ws = new WorkspaceManager(wsDir);
    ws.createOrUpdateBrokerSite("alice", "selfhost.wtf", "sh_tok_alice", 50_000L);
    ws.createOrUpdateBrokerSite("bob", "1209a.com", "sh_tok_bob", 0L);

    // Distinct per-site TLS certificates to verify dynamic SNI routing
    CryptoUtil.writePemCertMaterial(
        CryptoUtil.generateSelfSignedCert("alice.selfhost.wtf"),
        ws.certsDir("alice.selfhost.wtf").resolve("fullchain.pem"),
        ws.certsDir("alice.selfhost.wtf").resolve("privkey.pem"));
    CryptoUtil.writePemCertMaterial(
        CryptoUtil.generateSelfSignedCert("bob.1209a.com"),
        ws.certsDir("bob.1209a.com").resolve("fullchain.pem"),
        ws.certsDir("bob.1209a.com").resolve("privkey.pem"));

    // Local file drop into alice's content/ folder (no index.html -> triggers Auto-Index)
    byte[] fakeVideo = new byte[1000];
    for (int i = 0; i < fakeVideo.length; i++) {
      fakeVideo[i] = (byte) (i & 0x7F);
    }
    AtomicFiles.writeBytes(ws.contentDir("alice.selfhost.wtf").resolve("demo.mp4"), fakeVideo);
    AtomicFiles.writeString(ws.contentDir("bob.1209a.com").resolve("index.html"), "<h1>Bob's Shack</h1>");

    // Path traversal jail check
    try {
      ws.resolveJailedContentPath("alice.selfhost.wtf", "../site.json");
      fail("Expected SecurityException on ../site.json");
    } catch (SecurityException expected) {
    }

    SSLContext trustAllCtx = buildTrustAllSslContext();
    HttpClient http =
        HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .sslContext(trustAllCtx)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    try (MultiSiteWebServer srv = new MultiSiteWebServer(ws, 0)) {
      srv.start();
      int port = srv.boundHttpsPort();
      String base = "https://127.0.0.1:" + port;

      // 1. Verify TLS SNI serves the exact per-site X.509 certificate for each domain!
      assertEquals("CN=alice.selfhost.wtf", readPresentedSniCertSubject(port, "alice.selfhost.wtf"));
      assertEquals("CN=bob.1209a.com", readPresentedSniCertSubject(port, "bob.1209a.com"));

      // 2. Verify Auto-Index on Alice (no index.html) vs index.html on Bob
      HttpResponse<String> aliceIdx =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/"))
                  .header("Host", "alice.selfhost.wtf")
                  .GET()
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(200, aliceIdx.statusCode());
      assertTrue(aliceIdx.body().contains("demo.mp4"));
      assertFalse("Auto-index must never expose site.json", aliceIdx.body().contains("site.json"));

      HttpResponse<String> bobIdx =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/"))
                  .header("Host", "bob.1209a.com")
                  .GET()
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(200, bobIdx.statusCode());
      assertEquals("<h1>Bob's Shack</h1>", bobIdx.body());

      // 3. Verify HTTP Range 206 Partial Content & 416 Range Not Satisfiable on video streaming
      HttpResponse<byte[]> rangeResp =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/demo.mp4"))
                  .header("Host", "alice.selfhost.wtf")
                  .header("Range", "bytes=100-199")
                  .GET()
                  .build(),
              HttpResponse.BodyHandlers.ofByteArray());
      assertEquals(206, rangeResp.statusCode());
      assertEquals(
          "bytes 100-199/1000",
          rangeResp.headers().firstValue("Content-Range").orElse(""));
      assertArrayEquals(Arrays.copyOfRange(fakeVideo, 100, 200), rangeResp.body());

      HttpResponse<String> badRange =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/demo.mp4"))
                  .header("Host", "alice.selfhost.wtf")
                  .header("Range", "bytes=5000-6000")
                  .GET()
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(416, badRange.statusCode());

      // 4. Remote Friend Invite-Link Onboarding & Cross-Site Session Isolation
      String inviteTok = ws.issueFriendInviteToken("alice.selfhost.wtf");
      HttpResponse<String> claimPost =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/_admin/claim"))
                  .header("Host", "alice.selfhost.wtf")
                  .header("Content-Type", "application/x-www-form-urlencoded")
                  .POST(
                      HttpRequest.BodyPublishers.ofString(
                          "token=" + inviteTok + "&username=alice&password=super-secret-password"))
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(302, claimPost.statusCode());
      String setCookie = claimPost.headers().firstValue("Set-Cookie").orElseThrow();
      String cookieHeader = setCookie.split(";")[0];

      // Replaying the one-time invite token must fail (403)
      HttpResponse<String> replayClaim =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/_admin/claim"))
                  .header("Host", "alice.selfhost.wtf")
                  .header("Content-Type", "application/x-www-form-urlencoded")
                  .POST(
                      HttpRequest.BodyPublishers.ofString(
                          "token=" + inviteTok + "&username=alice&password=another-password"))
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(403, replayClaim.statusCode());

      // Alice's session cookie must NOT work on Bob's /_admin!
      HttpResponse<String> crossSiteAttempt =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/_admin/api/list?path="))
                  .header("Host", "bob.1209a.com")
                  .header("Cookie", cookieHeader)
                  .GET()
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(401, crossSiteAttempt.statusCode());

      // 5. Sandboxed Upload, Quota Enforcement & CSRF Header Check
      HttpResponse<String> csrfBlocked =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/_admin/api/mkdir"))
                  .header("Host", "alice.selfhost.wtf")
                  .header("Cookie", cookieHeader)
                  .POST(HttpRequest.BodyPublishers.ofString("{\"path\":\"gallery\"}"))
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(403, csrfBlocked.statusCode());

      HttpResponse<String> uploadOk =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/_admin/api/upload?path=gallery/hello.txt"))
                  .header("Host", "alice.selfhost.wtf")
                  .header("Cookie", cookieHeader)
                  .header("X-ScrapHost-Admin", "1")
                  .POST(HttpRequest.BodyPublishers.ofString("Hello from remote friend!"))
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(200, uploadOk.statusCode());
      assertEquals(
          "Hello from remote friend!",
          Files.readString(ws.contentDir("alice.selfhost.wtf").resolve("gallery/hello.txt")));

      // Upload exceeding Alice's 50KB quota returns 413 and leaves no partial file
      byte[] hugeUpload = new byte[60_000];
      HttpResponse<String> overQuota =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/_admin/api/upload?path=gallery/huge.bin"))
                  .header("Host", "alice.selfhost.wtf")
                  .header("Cookie", cookieHeader)
                  .header("X-ScrapHost-Admin", "1")
                  .POST(HttpRequest.BodyPublishers.ofByteArray(hugeUpload))
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(413, overQuota.statusCode());
      assertFalse(Files.exists(ws.contentDir("alice.selfhost.wtf").resolve("gallery/huge.bin")));

      // 6. Minimal Built-In Blog + RSS (100% visible files on disk + local .md drop refresh!)
      HttpResponse<String> blogInit =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/_admin/api/blog/init"))
                  .header("Host", "alice.selfhost.wtf")
                  .header("Cookie", cookieHeader)
                  .header("X-ScrapHost-Admin", "1")
                  .header("Content-Type", "application/json")
                  .POST(
                      HttpRequest.BodyPublishers.ofString(
                          "{\"path\":\"blog\",\"title\":\"Alice Pottery Notes\",\"description\":\"Kiln logs\"}"))
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(200, blogInit.statusCode());

      Path blogDir = ws.contentDir("alice.selfhost.wtf").resolve("blog");
      assertTrue(Files.isRegularFile(blogDir.resolve("_blog.json")));
      assertTrue(Files.isRegularFile(blogDir.resolve("_template.html")));
      assertTrue(Files.isRegularFile(blogDir.resolve("style.css")));
      assertTrue(Files.isRegularFile(blogDir.resolve("rss.xml")));

      // Create a post via /_admin AND drop a second .md post directly onto disk
      http.send(
          HttpRequest.newBuilder(URI.create(base + "/_admin/api/blog/new-post"))
              .header("Host", "alice.selfhost.wtf")
              .header("Cookie", cookieHeader)
              .header("X-ScrapHost-Admin", "1")
              .header("Content-Type", "application/json")
              .POST(
                  HttpRequest.BodyPublishers.ofString(
                      "{\"path\":\"blog\",\"title\":\"Glaze Firing #1\",\"markdown\":\"Turned out great!\"}"))
              .build(),
          HttpResponse.BodyHandlers.ofString());

      // Local drop directly into folder (simulating Explorer/Finder drop)
      Thread.sleep(15L); // ensure mtime advances past rss.xml
      AtomicFiles.writeString(
          blogDir.resolve("2026-12-25-local-drop.md"),
          "# Dropped Straight on Disk\n\nNo CMS database required!\n");

      HttpResponse<String> blogIndex =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/blog/"))
                  .header("Host", "alice.selfhost.wtf")
                  .GET()
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(200, blogIndex.statusCode());
      assertTrue(blogIndex.body().contains("Glaze Firing #1"));
      assertTrue(blogIndex.body().contains("Dropped Straight on Disk"));

      HttpResponse<String> rssResp =
          http.send(
              HttpRequest.newBuilder(URI.create(base + "/blog/rss.xml"))
                  .header("Host", "alice.selfhost.wtf")
                  .GET()
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(200, rssResp.statusCode());
      assertTrue(rssResp.body().contains("<title>Alice Pottery Notes</title>"));
      assertTrue(rssResp.body().contains("Dropped Straight on Disk"));
    }
  }

  @Test
  public void fullClientEngineToMonolithEndToEndRegistration() throws Exception {
    Path serverDir = Files.createTempDirectory("scraphost-e2e-server");
    Path clientDir = Files.createTempDirectory("scraphost-e2e-client");

    // Pre-allocate client port by picking an ephemeral port, or start client first then monolith!
    // Notice: PortProber on monolith targets clientProbePort, so starting client workspace + engine
    // after monolith or binding client first lets us wire the exact ephemeral port!
    WorkspaceManager preWs = new WorkspaceManager(clientDir);
    SSLContext trustAll = buildTrustAllSslContext();

    // Reserve a real listening MultiSiteWebServer via ClientEngine after starting monolith?
    // Even simpler: find a free port or start ClientEngine on port 0, then start Monolith with clientProbePort = engine.webServer().boundHttpsPort(),
    // and update client host-config URLs to point to monolith.boundHttpsPort()!
    int freeClientPort;
    try (java.net.ServerSocket ss = new java.net.ServerSocket(0)) {
      freeClientPort = ss.getLocalPort();
    }

    ServerConfig srvCfg =
        new ServerConfig(
            serverDir.resolve("scraphost.db"),
            0,
            -1,
            freeClientPort,
            "",
            "",
            "abuse@scraphost.org",
            null,
            null,
            null,
            null,
            10,
            20,
            10,
            10);
    ServerDatabase db = new ServerDatabase(srvCfg.dbPath());
    db.upsertDomain("selfhost.wtf", "Z_WTF", true, true, "Test domain");
    InMemoryDnsProvider dns = new InMemoryDnsProvider();

    try (MonolithHttpServer monolith =
        new MonolithHttpServer(
            srvCfg,
            db,
            dns,
            new PortProber(freeClientPort),
            new AsnLookup(),
            new HelpGuideGenerator.GeminiOrFallbackGenerator(""))) {
      monolith.start();
      String v4ServerUrl = "https://127.0.0.1:" + monolith.boundHttpsPort();
      String v6ServerUrl = "https://[::1]:" + monolith.boundHttpsPort();

      preWs.saveHostConfig(
          new HostConfig(
              v4ServerUrl,
              v6ServerUrl,
              v4ServerUrl,
              freeClientPort,
              "acme://letsencrypt.org/staging",
              false)); // skip LAN UPnP multicast in hermetic test

      try (ClientEngine engine =
          new ClientEngine(clientDir, freeClientPort, trustAll, false, line -> {})) {
        engine.start();
        var netReport = engine.runNetworkCheck();
        assertTrue("Loopback port test must succeed", netReport.anyReachable());

        ClaimedSiteBundle claimed = engine.claimNewSite("kiln", "selfhost.wtf", 0L);
        assertEquals("kiln.selfhost.wtf", claimed.site().fqdn());
        assertNotNull(claimed.recoveryCode());

        // 1. Force dual-stack reachable (::1 and 127.0.0.1) -> BOTH AAAA and A are published via live 2-step probes!
        var okV6 = new scraphost.common.ApiModels.PortTestResponse(true, "::1", "IPV6", "NONE", "ok", 1L);
        var okV4 = new scraphost.common.ApiModels.PortTestResponse(true, "127.0.0.1", "IPV4", "NONE", "ok", 1L);
        var failV6 = new scraphost.common.ApiModels.PortTestResponse(false, "::1", "IPV6", "TIMEOUT", "blocked", 1L);
        var failV4 = new scraphost.common.ApiModels.PortTestResponse(false, "127.0.0.1", "IPV4", "TIMEOUT", "blocked", 1L);

        engine.setLatestNetworkReportForTest(
            new NetworkInspector.StartupNetworkReport(
                "::1", "127.0.0.1", null, "Test Router", "LOCAL", "Local",
                "::1", "127.0.0.1", "PUBLIC", "PUBLIC", false, okV6, okV4));
        engine.syncAllSitesDnsAndCerts();
        assertEquals("::1", dns.getRecord("Z_WTF", "kiln.selfhost.wtf", "AAAA"));
        assertEquals("127.0.0.1", dns.getRecord("Z_WTF", "kiln.selfhost.wtf", "A"));

        // 2. Transition from dual-stack -> IPv6-only (wee.selfhost.wtf repro!):
        //    Stale IPv4 A record MUST be deleted from DNS and SQLite while AAAA stays live!
        engine.setLatestNetworkReportForTest(
            new NetworkInspector.StartupNetworkReport(
                "::1", "10.3.200.43", null, "Test Router", "LOCAL", "Local",
                "::1", "23.138.36.252", "NAT", "PUBLIC", false, okV6, failV4));
        engine.syncAllSitesDnsAndCerts();
        assertEquals("::1", dns.getRecord("Z_WTF", "kiln.selfhost.wtf", "AAAA"));
        assertNull(
            "Stale IPv4 A record must be removed when host returns to IPv6-only",
            dns.getRecord("Z_WTF", "kiln.selfhost.wtf", "A"));
        assertNull(db.findRegistration("kiln", "selfhost.wtf").orElseThrow().currentIpv4());

        // 3. Symmetrically: transition from IPv6-only -> IPv4-only:
        //    Stale IPv6 AAAA record MUST be deleted while A=127.0.0.1 is published!
        engine.setLatestNetworkReportForTest(
            new NetworkInspector.StartupNetworkReport(
                "::1", "127.0.0.1", null, "Test Router", "LOCAL", "Local",
                "::1", "127.0.0.1", "PUBLIC", "NONE", false, failV6, okV4));
        engine.syncAllSitesDnsAndCerts();
        assertNull(
            "Stale IPv6 AAAA record must be removed when host becomes IPv4-only",
            dns.getRecord("Z_WTF", "kiln.selfhost.wtf", "AAAA"));
        assertEquals("127.0.0.1", dns.getRecord("Z_WTF", "kiln.selfhost.wtf", "A"));
      }
    }
  }

  @Test
  public void windowsIcoGenerationAndStartupCommandFormatting() throws Exception {
    Path tmpDir = Files.createTempDirectory("scraphost-ico-test");
    Path ico = tmpDir.resolve("scraphost.ico");
    AppIcon.writeWindowsIco(ico);
    byte[] bytes = Files.readAllBytes(ico);
    assertTrue("ICO should contain multiple PNG frames", bytes.length > 1000);
    // ICONDIR header: 00 00 (reserved), 01 00 (type=1 ICO), 04 00 (4 images: 16, 32, 48, 256)
    assertEquals(0, bytes[0]);
    assertEquals(0, bytes[1]);
    assertEquals(1, bytes[2]);
    assertEquals(0, bytes[3]);
    assertEquals(4, bytes[4]);
    assertEquals(0, bytes[5]);

    String cmd =
        WindowsStartupManager.buildStartupCommandValue(Path.of("scraphost.exe"));
    assertTrue(cmd.endsWith("scraphost.exe\" --minimized"));

    String regAdd =
        WindowsStartupManager.buildRegFileContent("C:\\Program Files\\ScrapHost\\ScrapHost.exe");
    assertTrue(
        regAdd.contains(
            "\"ScrapHost\"=\"\\\"C:\\\\Program Files\\\\ScrapHost\\\\ScrapHost.exe\\\" --minimized\""));
    String regDel = WindowsStartupManager.buildRegFileContent(null);
    assertTrue(regDel.contains("\"ScrapHost\"=-"));
  }

  @Test
  public void networkInspectorIgnoresLanSwitchUpnpAndParsesWindowsGateway() {
    // Even if a managed LAN switch (like NETGEAR GS110EMX at 10.3.0.22) falsely claims
    // <deviceType>InternetGatewayDevice</deviceType>, it must be rejected when the real
    // Default Gateway is 10.3.0.1!
    String netgearSwitchXml =
        """
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <device>
            <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
            <manufacturer>NETGEAR</manufacturer>
            <modelName>GS110EMX</modelName>
          </device>
        </root>
        """;
    assertFalse(
        "Managed LAN switch at non-gateway IP must never be mistaken for the router",
        NetworkInspector.isGatewayUpnpDevice(netgearSwitchXml, "10.3.0.22", "10.3.0.1"));

    String realIgdRouterXml =
        """
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <device>
            <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
            <manufacturer>ASUS</manufacturer>
            <modelName>RT-AX86U</modelName>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                <controlURL>/ctl/IPConn</controlURL>
              </service>
            </serviceList>
          </device>
        </root>
        """;
    assertTrue(
        NetworkInspector.isGatewayUpnpDevice(realIgdRouterXml, "10.3.0.1", "10.3.0.1"));

    String winRoutePrint =
        """
        IPv4 Route Table
        ===========================================================================
        Active Routes:
        Network Destination        Netmask          Gateway       Interface  Metric
                  0.0.0.0          0.0.0.0         10.3.0.1    10.3.200.45     25
                 10.3.0.0      255.255.0.0         On-link     10.3.200.45    281
        ===========================================================================
        """;
    assertEquals(
        "10.3.0.1",
        NetworkInspector.parseWindowsRoutePrintGateway(winRoutePrint).orElse(""));
  }

  @Test
  public void singleInstanceManagerWakesPrimaryRunningInstance() throws Exception {
    Path dir = Files.createTempDirectory("scraphost-single-inst");
    Path lockPath = dir.resolve("instance.lock");
    Path portPath = dir.resolve("instance.port");

    java.util.concurrent.CountDownLatch wokeLatch =
        new java.util.concurrent.CountDownLatch(1);

    try (SingleInstanceManager primary = new SingleInstanceManager(lockPath, portPath)) {
      assertTrue(primary.tryAcquireOrWakeExisting(wokeLatch::countDown));

      try (SingleInstanceManager secondClick = new SingleInstanceManager(lockPath, portPath)) {
        assertFalse(
            "Second launch must detect primary instance and return false",
            secondClick.tryAcquireOrWakeExisting(() -> {}));
      }

      assertTrue(
          "Primary instance must receive wake callback from second launch",
          wokeLatch.await(3, java.util.concurrent.TimeUnit.SECONDS));
    }
  }

  private static String readPresentedSniCertSubject(
      int port, String sniHostname) throws Exception {
    SSLContext freshClientCtx = buildTrustAllSslContext();
    try (SSLSocket sock = (SSLSocket) freshClientCtx.getSocketFactory().createSocket()) {
      SSLParameters params = sock.getSSLParameters();
      params.setServerNames(List.of(new SNIHostName(sniHostname)));
      sock.setSSLParameters(params);
      sock.connect(new InetSocketAddress("127.0.0.1", port), 3000);
      sock.startHandshake();
      X509Certificate leaf =
          (X509Certificate) sock.getSession().getPeerCertificates()[0];
      return leaf.getSubjectX500Principal().getName();
    }
  }

  private static SSLContext buildTrustAllSslContext() throws Exception {
    TrustManager trustAll =
        new X509ExtendedTrustManager() {
          @Override
          public void checkClientTrusted(X509Certificate[] chain, String authType) {}

          @Override
          public void checkServerTrusted(X509Certificate[] chain, String authType) {}

          @Override
          public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
          }

          @Override
          public void checkClientTrusted(X509Certificate[] c, String a, Socket s) {}

          @Override
          public void checkServerTrusted(X509Certificate[] c, String a, Socket s) {}

          @Override
          public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine e) {}

          @Override
          public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine e) {}
        };
    SSLContext ctx = SSLContext.getInstance("TLS");
    ctx.init(null, new TrustManager[] {trustAll}, new SecureRandom());
    return ctx;
  }
}
