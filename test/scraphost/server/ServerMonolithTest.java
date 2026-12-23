package scraphost.server;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.SecureRequestCustomizer;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.SslConnectionFactory;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.ssl.SslContextFactory;
import org.junit.Test;
import scraphost.common.ApiModels;
import scraphost.common.ApiModels.AcmeChallengePutRequest;
import scraphost.common.ApiModels.AcmeChallengeStatusResponse;
import scraphost.common.ApiModels.ClaimRequest;
import scraphost.common.ApiModels.ClaimResponse;
import scraphost.common.ApiModels.DnsUpdateRequest;
import scraphost.common.ApiModels.DnsUpdateResponse;
import scraphost.common.ApiModels.DomainsResponse;
import scraphost.common.ApiModels.GetHelpRequest;
import scraphost.common.ApiModels.GetHelpResponse;
import scraphost.common.ApiModels.PortTestRequest;
import scraphost.common.ApiModels.PortTestResponse;
import scraphost.common.ApiModels.ProbeChallengeRequest;
import scraphost.common.ApiModels.ProbeChallengeResponse;
import scraphost.common.ApiModels.ProbeResponse;
import scraphost.common.ApiModels.RecoverRequest;
import scraphost.common.ApiModels.RecoverResponse;
import scraphost.common.ApiModels.SubdomainCheckResponse;
import scraphost.common.ApiModels.WhoAmIResponse;
import scraphost.common.CryptoUtil;
import scraphost.common.DynamicSniKeyManager;
import scraphost.common.JsonUtil;

public class ServerMonolithTest {

  @Test
  public void endToEndMonolithFlow() throws Exception {
    Path tempDir = Files.createTempDirectory("scraphost-monolith-test");
    String masterCode = CryptoUtil.generateRecoveryCode();
    String masterHash = CryptoUtil.hashRecoveryCode(masterCode);

    // Start a tiny HTTPS probe responder simulating a client box on an ephemeral port
    Map<String, String> armedClientNonces = new ConcurrentHashMap<>();
    Server fakeClient = new Server();
    DynamicSniKeyManager clientSni =
        new DynamicSniKeyManager(CryptoUtil.generateSelfSignedCert("localhost"));
    SslContextFactory.Server clientSsl = new SslContextFactory.Server();
    clientSsl.setSslContext(clientSni.buildServerSslContext());
    HttpConfiguration clientHttpsCfg = new HttpConfiguration();
    clientHttpsCfg.addCustomizer(new SecureRequestCustomizer(false));
    ServerConnector clientConn =
        new ServerConnector(
            fakeClient,
            new SslConnectionFactory(clientSsl, "http/1.1"),
            new HttpConnectionFactory(clientHttpsCfg));
    clientConn.setPort(0);
    fakeClient.addConnector(clientConn);
    fakeClient.setHandler(
        new Handler.Abstract() {
          @Override
          public boolean handle(Request request, Response response, Callback callback) {
            String p = Request.getPathInContext(request);
            String prefix = "/.well-known/scraphost-probe/";
            if (p.startsWith(prefix)) {
              String probeId = p.substring(prefix.length());
              String nonce = armedClientNonces.remove(probeId);
              if (nonce != null) {
                byte[] body =
                    JsonUtil.toJson(new ProbeResponse("scraphost", nonce))
                        .getBytes(StandardCharsets.UTF_8);
                response.setStatus(200);
                response
                    .getHeaders()
                    .put(HttpHeader.CONTENT_TYPE, "application/json; charset=utf-8");
                response.write(true, ByteBuffer.wrap(body), callback);
                return true;
              }
            }
            response.setStatus(404);
            callback.succeeded();
            return true;
          }
        });
    fakeClient.start();
    int fakeClientPort = clientConn.getLocalPort();

    AtomicInteger geminiCalls = new AtomicInteger(0);
    HelpGuideGenerator fakeGemini =
        (os, router, asn, isp, v4, v6, fail) -> {
          geminiCalls.incrementAndGet();
          return new HelpGuideGenerator.GeneratedGuide(
              "Open {{GATEWAY_URL}} and forward 443 to {{LOCAL_IPV6}} on " + router,
              "test-gemini");
        };

    ServerConfig config =
        new ServerConfig(
            tempDir.resolve("scraphost.db"),
            0,
            0,
            fakeClientPort,
            masterHash,
            "",
            "abuse@scraphost.org",
            tempDir.resolve("web"),
            tempDir.resolve("downloads"),
            tempDir.resolve("certs"),
            null,
            10,
            20,
            10,
            2); // max 2 Gemini calls/day to test budget cap!

    ServerDatabase db = new ServerDatabase(config.dbPath());
    db.upsertDomain("scraphost.org", "Z_SCRAP", true, true, "Primary domain");
    db.upsertDomain("selfhost.wtf", "Z_WTF", false, true, "Loud self-hosting");

    InMemoryDnsProvider dns = new InMemoryDnsProvider();
    PortProber prober = new PortProber(fakeClientPort);

    try (MonolithHttpServer monolith =
        new MonolithHttpServer(config, db, dns, prober, new AsnLookup(), fakeGemini)) {
      monolith.start();
      String baseUrl = "https://127.0.0.1:" + monolith.boundHttpsPort();
      HttpClient http = buildInsecureTestClient();

      // 1. whoami over IPv4 loopback
      WhoAmIResponse who =
          sendJson(http, "GET", baseUrl + "/api/v1/whoami", null, null, "boot1111", WhoAmIResponse.class, 200);
      assertEquals("127.0.0.1", who.observedIp());
      assertEquals("IPV4", who.ipFamily());

      // 2. Domains & per-domain scoping check
      DomainsResponse doms =
          sendJson(http, "GET", baseUrl + "/api/v1/domains", null, null, "boot1111", DomainsResponse.class, 200);
      assertEquals(2, doms.domains().size());
      assertEquals("scraphost.org", doms.domains().get(0).baseDomain());

      // Reserved name 'abuse' blocked across ALL domains
      SubdomainCheckResponse abuseChk =
          sendJson(
              http,
              "GET",
              baseUrl + "/api/v1/domains/selfhost.wtf/check?subdomain=abuse",
              null,
              null,
              "boot1111",
              SubdomainCheckResponse.class,
              200);
      assertFalse(abuseChk.available());
      assertEquals("RESERVED_SUBDOMAIN", abuseChk.reason());

      sendJson(
          http,
          "POST",
          baseUrl + "/api/v1/registrations/claim",
          new ClaimRequest("abuse", "selfhost.wtf"),
          null,
          "boot1111",
          ApiModels.ErrorResponse.class,
          403);

      // 3. Operator claims global reserved name 'abuse' on scraphost.org using Master Recovery Code!
      RecoverResponse opClaim =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/registrations/recover",
              new RecoverRequest("abuse", "scraphost.org", masterCode),
              null,
              "boot9999",
              RecoverResponse.class,
              200);
      assertEquals("abuse.scraphost.org", opClaim.fqdn());
      assertNotNull(opClaim.authToken());

      // 4. Two different users claim 'flowers' on two different domains!
      ClaimResponse flowersWtf =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/registrations/claim",
              new ClaimRequest("flowers", "selfhost.wtf"),
              null,
              "bootA1",
              ClaimResponse.class,
              201);
      ClaimResponse flowersScrap =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/registrations/claim",
              new ClaimRequest("flowers", "scraphost.org"),
              null,
              "bootB1",
              ClaimResponse.class,
              201);
      assertEquals("flowers.selfhost.wtf", flowersWtf.fqdn());
      assertEquals("flowers.scraphost.org", flowersScrap.fqdn());
      assertNotEquals(flowersWtf.authToken(), flowersScrap.authToken());

      // 5. Source-IP mismatch rejected when requesting probe for an IP we don't own
      sendJson(
          http,
          "POST",
          baseUrl + "/api/v1/probe-challenges",
          new ProbeChallengeRequest("198.51.100.77"),
          null,
          "bootA1",
          ApiModels.ErrorResponse.class,
          403);

      // 6. Probe fails when client hasn't armed the serverNonce -> DNS must remain NULL!
      ProbeChallengeResponse badCh =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/probe-challenges",
              new ProbeChallengeRequest("127.0.0.1"),
              null,
              "bootA1",
              ProbeChallengeResponse.class,
              200);
      sendJson(
          http,
          "POST",
          baseUrl + "/api/v1/registrations/selfhost.wtf/flowers/dns",
          new DnsUpdateRequest("IPV4", "UPSERT", "127.0.0.1", badCh.probeId(), false),
          flowersWtf.authToken(),
          "bootA1",
          ApiModels.ErrorResponse.class,
          422);
      assertNull(dns.getRecord("Z_WTF", "flowers.selfhost.wtf", "A"));

      // 7. Armed serverNonce passes startup Port Test AND publishes DNS A record!
      ProbeChallengeResponse ch1 =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/probe-challenges",
              new ProbeChallengeRequest("127.0.0.1"),
              null,
              "bootA1",
              ProbeChallengeResponse.class,
              200);
      armedClientNonces.put(ch1.probeId(), ch1.serverNonce());
      PortTestResponse ptOk =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/port-test",
              new PortTestRequest(ch1.probeId()),
              null,
              "bootA1",
              PortTestResponse.class,
              200);
      assertTrue(ptOk.reachable());
      assertEquals("NONE", ptOk.failureMode());

      // Single-use probeId cannot be replayed for DNS update; obtain a fresh one
      ProbeChallengeResponse ch2 =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/probe-challenges",
              new ProbeChallengeRequest("127.0.0.1"),
              null,
              "bootA1",
              ProbeChallengeResponse.class,
              200);
      armedClientNonces.put(ch2.probeId(), ch2.serverNonce());
      DnsUpdateResponse dnsUp =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/registrations/selfhost.wtf/flowers/dns",
              new DnsUpdateRequest("IPV4", "UPSERT", "127.0.0.1", ch2.probeId(), false),
              flowersWtf.authToken(),
              "bootA1",
              DnsUpdateResponse.class,
              200);
      assertTrue(dnsUp.route53Changed());
      assertEquals("127.0.0.1", dns.getRecord("Z_WTF", "flowers.selfhost.wtf", "A"));
      assertFalse(dnsUp.duplicateInstanceWarning());

      // 8. Alternating boot_ids on heartbeats trigger duplicateInstanceWarning!
      sendJson(
          http,
          "POST",
          baseUrl + "/api/v1/registrations/selfhost.wtf/flowers/dns",
          new DnsUpdateRequest("IPV4", "UPSERT", "127.0.0.1", null, false),
          flowersWtf.authToken(),
          "bootA2_clonemachine",
          DnsUpdateResponse.class,
          200);
      DnsUpdateResponse flapResp =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/registrations/selfhost.wtf/flowers/dns",
              new DnsUpdateRequest("IPV4", "UPSERT", "127.0.0.1", null, false),
              flowersWtf.authToken(),
              "bootA1",
              DnsUpdateResponse.class,
              200);
      assertTrue("Server must detect alternating boot_ids", flapResp.duplicateInstanceWarning());

      // 9. ACME DNS-01 TXT set, status poll, and delete
      String validDigest = "LPsIwTo7o8BoG0-vjCyGQGBWSVIPxI-i_X336eUOQZo";
      AcmeChallengeStatusResponse acmeSet =
          sendJson(
              http,
              "PUT",
              baseUrl + "/api/v1/registrations/selfhost.wtf/flowers/acme-challenge",
              new AcmeChallengePutRequest(validDigest),
              flowersWtf.authToken(),
              "bootA1",
              AcmeChallengeStatusResponse.class,
              200);
      assertEquals("INSYNC", acmeSet.syncStatus());
      assertEquals(validDigest, dns.getRecord("Z_WTF", "_acme-challenge.flowers.selfhost.wtf", "TXT"));

      sendJson(
          http,
          "DELETE",
          baseUrl + "/api/v1/registrations/selfhost.wtf/flowers/acme-challenge",
          null,
          flowersWtf.authToken(),
          "bootA1",
          ApiModels.AcmeChallengeDeleteResponse.class,
          200);
      assertNull(dns.getRecord("Z_WTF", "_acme-challenge.flowers.selfhost.wtf", "TXT"));

      // 10. Normal site recovery rotates credentials and invalidates old authToken
      RecoverResponse userRec =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/registrations/recover",
              new RecoverRequest("flowers", "selfhost.wtf", flowersWtf.recoveryCode()),
              null,
              "bootNewPC",
              RecoverResponse.class,
              200);
      assertNotEquals(flowersWtf.authToken(), userRec.authToken());

      sendJson(
          http,
          "GET",
          baseUrl + "/api/v1/registrations/selfhost.wtf/flowers",
          null,
          flowersWtf.authToken(), // old token must now 401!
          "bootA1",
          ApiModels.ErrorResponse.class,
          401);

      // 11. gethelp caching & daily Gemini budget cap
      GetHelpResponse h1 =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/gethelp",
              new GetHelpRequest("WINDOWS_11", "Zyxel EX5510", "CGNAT", "PUBLIC", "IPV6_ICMP_PROHIBITED"),
              null,
              "bootH1",
              GetHelpResponse.class,
              200);
      assertEquals("MISS_GENERATED", h1.cacheResult());
      assertEquals(1, geminiCalls.get());

      GetHelpResponse h2 =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/gethelp",
              new GetHelpRequest("WINDOWS_11", "Zyxel EX5510", "CGNAT", "PUBLIC", "IPV6_ICMP_PROHIBITED"),
              null,
              "bootH1",
              GetHelpResponse.class,
              200);
      assertEquals("HIT", h2.cacheResult());
      assertEquals(1, geminiCalls.get());

      // Second unique router consumes 2nd daily slot; third unique router hits BUDGET_CAPPED!
      sendJson(
          http,
          "POST",
          baseUrl + "/api/v1/gethelp",
          new GetHelpRequest("MACOS", "Asus RT-AX86U", "NAT", "PUBLIC", "TIMEOUT"),
          null,
          "bootH1",
          GetHelpResponse.class,
          200);
      GetHelpResponse hCapped =
          sendJson(
              http,
              "POST",
              baseUrl + "/api/v1/gethelp",
              new GetHelpRequest("LINUX", "Netgear R7000", "NAT", "NONE", "TIMEOUT"),
              null,
              "bootH1",
              GetHelpResponse.class,
              200);
      assertEquals("BUDGET_CAPPED", hCapped.cacheResult());
      assertEquals(2, geminiCalls.get());

      // 12. Tombstone deletes DNS and blocks site API calls with 403 TOMBSTONED
      db.tombstoneSite("flowers", "selfhost.wtf", "Phishing report #42");
      dns.deleteAddressRecordIfPresent("Z_WTF", "flowers.selfhost.wtf", "IPV4", "127.0.0.1", 60L);
      sendJson(
          http,
          "GET",
          baseUrl + "/api/v1/registrations/selfhost.wtf/flowers",
          null,
          userRec.authToken(),
          "bootNewPC",
          ApiModels.ErrorResponse.class,
          403);

      // 13. Primary web/ Markdown rendering, clean URLs, {{DOWNLOADS}} injection & _template blocking
      Files.createDirectories(config.staticWebDir());
      Files.createDirectories(config.downloadsDir());
      Files.writeString(
          config.downloadsDir().resolve("ScrapHost-latest.msi"),
          "fake-msi-bytes",
          StandardCharsets.UTF_8);
      Files.writeString(
          config.staticWebDir().resolve("_template.html"),
          "<!DOCTYPE html><html><head><title>{{PAGE_TITLE}}</title></head><body>{{CONTENT}}</body></html>",
          StandardCharsets.UTF_8);
      Files.writeString(
          config.staticWebDir().resolve("index.md"),
          "# ScrapHost Home\n\nWelcome!\n\n{{DOWNLOADS}}\n",
          StandardCharsets.UTF_8);
      Files.writeString(
          config.staticWebDir().resolve("how-it-works.md"),
          "# How It Works\n\nZero proxy magic.\n",
          StandardCharsets.UTF_8);

      HttpResponse<String> homeResp =
          http.send(
              HttpRequest.newBuilder(URI.create(baseUrl + "/")).GET().build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(200, homeResp.statusCode());
      assertTrue(homeResp.body().contains("<title>ScrapHost Home</title>"));
      assertTrue(homeResp.body().contains("ScrapHost-latest.msi"));

      HttpResponse<String> howResp =
          http.send(
              HttpRequest.newBuilder(URI.create(baseUrl + "/how-it-works")).GET().build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(200, howResp.statusCode());
      assertTrue(howResp.body().contains("<title>How It Works — ScrapHost</title>"));
      assertTrue(howResp.body().contains("Zero proxy magic."));

      HttpResponse<String> tplBlocked =
          http.send(
              HttpRequest.newBuilder(URI.create(baseUrl + "/_template.html")).GET().build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(404, tplBlocked.statusCode());
    } finally {
      fakeClient.stop();
    }
  }

  @Test
  public void porkbunDomainParsingAndNsSetComparison() throws Exception {
    String sample =
        """
        {
          "status": "SUCCESS",
          "domains": [
            {"domain": "SelfHost.WTF", "status": "ACTIVE"},
            {"domain": "scraphost.org", "status": "ACTIVE"},
            {"domain": "expired.org", "status": "EXPIRED"}
          ]
        }
        """;
    var parsed = PorkbunRoute53Sync.parseActiveDomainsFromListAll(JsonUtil.mapper().readTree(sample));
    assertEquals(java.util.List.of("scraphost.org", "selfhost.wtf"), parsed);

    assertTrue(
        PorkbunRoute53Sync.sameNameserverSet(
            java.util.List.of("ns-10.awsdns-01.com.", "NS-20.awsdns-02.org"),
            java.util.List.of("ns-20.awsdns-02.org.", "ns-10.awsdns-01.com")));
    assertFalse(
        PorkbunRoute53Sync.sameNameserverSet(
            java.util.List.of("curitiba.ns.porkbun.com"),
            java.util.List.of("ns-10.awsdns-01.com")));
  }

  @Test
  public void geminiGroundedResponseParsingSkipsThoughtsAndIncludesSources() throws Exception {
    String geminiJson =
        """
        {
          "candidates": [
            {
              "content": {
                "parts": [
                  {"thought": true, "text": "Internal reasoning that must not appear..."},
                  {"text": "### Step 1\\nOpen {{GATEWAY_URL}} and allow TCP 443 to `{{LOCAL_IPV6}}`."}
                ]
              },
              "groundingMetadata": {
                "groundingChunks": [
                  {"web": {"uri": "https://support.zyxel.example/ipv6", "title": "Zyxel IPv6 Firewall Docs"}}
                ]
              }
            }
          ]
        }
        """;
    String md =
        HelpGuideGenerator.GeminiOrFallbackGenerator.extractGroundedMarkdown(
            JsonUtil.mapper().readTree(geminiJson));
    assertFalse(md.contains("Internal reasoning"));
    assertTrue(md.contains("Open {{GATEWAY_URL}}"));
    assertTrue(md.contains("[Zyxel IPv6 Firewall Docs](https://support.zyxel.example/ipv6)"));
  }

  private static <T> T sendJson(
      HttpClient http,
      String method,
      String url,
      Object reqBody,
      String bearerToken,
      String bootId,
      Class<T> respType,
      int expectedStatus)
      throws Exception {
    HttpRequest.Builder b =
        HttpRequest.newBuilder(URI.create(url))
            .header(ApiModels.HEADER_VERSION, "0.1.0")
            .header(ApiModels.HEADER_BUILD, "test-build")
            .header(ApiModels.HEADER_BOOT_ID, bootId)
            .header(ApiModels.HEADER_OS, "Linux-Test");
    if (bearerToken != null) {
      b.header("Authorization", "Bearer " + bearerToken);
    }
    if (reqBody != null) {
      b.header("Content-Type", "application/json");
      b.method(method, HttpRequest.BodyPublishers.ofString(JsonUtil.toJson(reqBody)));
    } else if ("POST".equals(method) || "PUT".equals(method)) {
      b.method(method, HttpRequest.BodyPublishers.noBody());
    } else {
      b.method(method, HttpRequest.BodyPublishers.noBody());
    }
    HttpResponse<String> resp = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    assertEquals("Body: " + resp.body(), expectedStatus, resp.statusCode());
    return JsonUtil.fromJson(resp.body(), respType);
  }

  private static HttpClient buildInsecureTestClient() throws Exception {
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
    return HttpClient.newBuilder().sslContext(ctx).build();
  }
}
