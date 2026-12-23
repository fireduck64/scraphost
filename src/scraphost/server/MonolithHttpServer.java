package scraphost.server;

import java.io.IOException;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URLDecoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.commonmark.node.Node;
import org.commonmark.parser.Parser;
import org.commonmark.renderer.html.HtmlRenderer;
import org.eclipse.jetty.alpn.server.ALPNServerConnectionFactory;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http2.server.HTTP2ServerConnectionFactory;
import org.eclipse.jetty.io.Content;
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
import org.eclipse.jetty.util.thread.QueuedThreadPool;
import scraphost.common.ApiModels;
import scraphost.common.ApiModels.AcmeChallengeDeleteResponse;
import scraphost.common.ApiModels.AcmeChallengePutRequest;
import scraphost.common.ApiModels.AcmeChallengeStatusResponse;
import scraphost.common.ApiModels.ClaimRequest;
import scraphost.common.ApiModels.ClaimResponse;
import scraphost.common.ApiModels.ClientTelemetry;
import scraphost.common.ApiModels.DnsUpdateRequest;
import scraphost.common.ApiModels.DnsUpdateResponse;
import scraphost.common.ApiModels.DomainItem;
import scraphost.common.ApiModels.DomainsResponse;
import scraphost.common.ApiModels.ErrorResponse;
import scraphost.common.ApiModels.GetHelpRequest;
import scraphost.common.ApiModels.GetHelpResponse;
import scraphost.common.ApiModels.PortTestRequest;
import scraphost.common.ApiModels.PortTestResponse;
import scraphost.common.ApiModels.ProbeChallengeRequest;
import scraphost.common.ApiModels.ProbeChallengeResponse;
import scraphost.common.ApiModels.RecoverRequest;
import scraphost.common.ApiModels.RecoverResponse;
import scraphost.common.ApiModels.RegistrationStatusResponse;
import scraphost.common.ApiModels.WhoAmIResponse;
import scraphost.common.CryptoUtil;
import scraphost.common.DynamicSniKeyManager;
import scraphost.common.IpUtil;
import scraphost.common.JsonUtil;
import scraphost.common.TimeUtil;
import scraphost.server.AsnLookup.IspInfo;
import scraphost.server.HelpGuideGenerator.GeneratedGuide;
import scraphost.server.ProbeChallengeStore.Challenge;
import scraphost.server.ServerDatabase.DnsMutationOutcome;
import scraphost.server.ServerDatabase.DomainRow;
import scraphost.server.ServerDatabase.HelpGuideRow;
import scraphost.server.ServerDatabase.RegistrationRow;

/**
 * The ScrapHost Central Server Monolith (scraphost.1209k.com):
 * - Serves all /api/v1/* endpoints from api.md
 * - Enforces source-IP / /64 ownership + live port-443 serverNonce round-trip probes
 * - Manages AWS Route 53 A/AAAA/TXT records
 * - Serves root/apex informational & download pages for primary and secondary domains
 */
public final class MonolithHttpServer implements AutoCloseable {
  private static final Pattern ACME_TXT_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{40,64}$");
  private static final Pattern SAFE_ROUTER_CHARS = Pattern.compile("[^A-Za-z0-9 ._/-]");
  private static final Set<String> VALID_CLIENT_OS =
      Set.of("WINDOWS_11", "WINDOWS_OTHER", "MACOS", "LINUX", "OTHER");
  private static final Set<String> VALID_IPV4_STATUS =
      Set.of("PUBLIC", "NAT", "CGNAT", "NONE");
  private static final Set<String> VALID_IPV6_STATUS =
      Set.of("PUBLIC", "NONE");
  private static final Set<String> VALID_FAILURE_MODES =
      Set.of(
          "IPV6_ICMP_PROHIBITED",
          "NO_ROUTE",
          "TIMEOUT",
          "CONN_REFUSED",
          "TLS_ERROR",
          "NONCE_MISMATCH",
          "NO_PUBLIC_IP");
  private static final long DNS_TTL_SECONDS = 60L;
  private static final Parser MD_PARSER = Parser.builder().build();
  private static final HtmlRenderer MD_RENDERER = HtmlRenderer.builder().build();

  private final ServerConfig config;
  private final ServerDatabase db;
  private final DnsProvider dns;
  private final ProbeChallengeStore challengeStore;
  private final PortProber prober;
  private final AsnLookup asnLookup;
  private final HelpGuideGenerator helpGenerator;
  private final DynamicSniKeyManager sniKeyManager;
  private final Server jetty;
  private final Map<String, String> acmeHttp01Challenges =
      new java.util.concurrent.ConcurrentHashMap<>();
  private ServerConnector httpsConnector;
  private ServerConnector httpConnector;

  public MonolithHttpServer(
      ServerConfig config,
      ServerDatabase db,
      DnsProvider dns,
      PortProber prober,
      AsnLookup asnLookup,
      HelpGuideGenerator helpGenerator) {
    this.config = config;
    this.db = db;
    this.dns = dns;
    this.challengeStore = new ProbeChallengeStore();
    this.prober = prober;
    this.asnLookup = asnLookup;
    this.helpGenerator = helpGenerator;
    this.sniKeyManager =
        new DynamicSniKeyManager(CryptoUtil.generateSelfSignedCert("scraphost.org"));
    loadServerCertsIfPresent();

    QueuedThreadPool pool = new QueuedThreadPool();
    pool.setVirtualThreadsExecutor(java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor());
    this.jetty = new Server(pool);

    HttpConfiguration baseHttp = new HttpConfiguration();
    baseHttp.setSendServerVersion(false);

    if (config.httpsPort() >= 0) {
      SslContextFactory.Server ssl = new SslContextFactory.Server();
      ssl.setSslContext(sniKeyManager.buildServerSslContext());

      HttpConfiguration httpsCfg = new HttpConfiguration(baseHttp);
      httpsCfg.addCustomizer(new SecureRequestCustomizer(false));

      HTTP2ServerConnectionFactory h2 = new HTTP2ServerConnectionFactory(httpsCfg);
      ALPNServerConnectionFactory alpn = new ALPNServerConnectionFactory();
      alpn.setDefaultProtocol("http/1.1");
      SslConnectionFactory tls = new SslConnectionFactory(ssl, alpn.getProtocol());

      this.httpsConnector =
          new ServerConnector(
              jetty, tls, alpn, h2, new HttpConnectionFactory(httpsCfg));
      this.httpsConnector.setPort(config.httpsPort());
      jetty.addConnector(httpsConnector);
    }

    if (config.httpPort() >= 0) {
      this.httpConnector =
          new ServerConnector(jetty, new HttpConnectionFactory(baseHttp));
      this.httpConnector.setPort(config.httpPort());
      jetty.addConnector(httpConnector);
    }

    jetty.setHandler(new MonolithHandler());
  }

  private void loadServerCertsIfPresent() {
    Path certsDir = config.certsDir();
    if (certsDir == null || !Files.isDirectory(certsDir)) {
      return;
    }
    try (var stream = Files.list(certsDir)) {
      for (Path sub : stream.toList()) {
        if (Files.isDirectory(sub)) {
          Path chain = sub.resolve("fullchain.pem");
          Path key = sub.resolve("privkey.pem");
          if (Files.isReadable(chain) && Files.isReadable(key)) {
            var mat = CryptoUtil.loadPemCertMaterial(chain, key);
            String host = sub.getFileName().toString();
            sniKeyManager.putSiteCert(host, mat);
            if ("scraphost.org".equalsIgnoreCase(host)) {
              sniKeyManager.setDefaultCert(mat);
            }
          }
        }
      }
    } catch (Exception e) {
      System.err.println("Warning: failed loading server certs: " + e.getMessage());
    }
  }

  public DynamicSniKeyManager sniKeyManager() {
    return sniKeyManager;
  }

  public void putAcmeHttp01Challenge(String token, String content) {
    acmeHttp01Challenges.put(token, content);
  }

  public void removeAcmeHttp01Challenge(String token) {
    acmeHttp01Challenges.remove(token);
  }

  public void start() throws Exception {
    jetty.start();
  }

  public int boundHttpsPort() {
    return httpsConnector == null ? -1 : httpsConnector.getLocalPort();
  }

  public int boundHttpPort() {
    return httpConnector == null ? -1 : httpConnector.getLocalPort();
  }

  @Override
  public void close() throws Exception {
    jetty.stop();
  }

  private final class MonolithHandler extends Handler.Abstract {
    @Override
    public boolean handle(Request request, Response response, Callback callback) {
      String path = Request.getPathInContext(request);
      String method = request.getMethod();
      try {
        if (path.startsWith("/.well-known/acme-challenge/") && "GET".equalsIgnoreCase(method)) {
          String tok = path.substring("/.well-known/acme-challenge/".length());
          String val = acmeHttp01Challenges.get(tok);
          if (val != null) {
            sendText(response, callback, 200, "text/plain; charset=utf-8", val);
            return true;
          }
        }
        // Redirect plain HTTP port 80 browser/API visits to HTTPS when HTTPS is enabled on 443
        if (!request.isSecure() && config.httpsPort() == 443) {
          String host = extractHostWithoutPort(request);
          if (!host.isEmpty()) {
            String q = request.getHttpURI().getQuery();
            String loc = "https://" + host + path + (q == null || q.isEmpty() ? "" : ("?" + q));
            response.setStatus(301);
            response.getHeaders().put(HttpHeader.LOCATION, loc);
            callback.succeeded();
            return true;
          }
        }
        if (path.startsWith("/api/v1/")) {
          handleApi(method, path, request, response, callback);
        } else if (path.startsWith("/downloads/") && "GET".equalsIgnoreCase(method)) {
          handleDownload(path.substring("/downloads/".length()), response, callback);
        } else if ("/.well-known/security.txt".equals(path)) {
          sendText(
              response,
              callback,
              200,
              "text/plain; charset=utf-8",
              "Contact: mailto:" + config.abuseEmail() + "\n");
        } else {
          handleApexLandingPage(request, response, callback);
        }
      } catch (ApiException apiErr) {
        if (apiErr.retryAfterSeconds() != null) {
          response
              .getHeaders()
              .put("Retry-After", String.valueOf(apiErr.retryAfterSeconds()));
        }
        sendJson(
            response,
            callback,
            apiErr.httpStatus(),
            new ErrorResponse(
                apiErr.errorCode(), apiErr.getMessage(), apiErr.retryAfterSeconds()));
      } catch (Exception e) {
        e.printStackTrace();
        sendJson(
            response,
            callback,
            500,
            new ErrorResponse("INTERNAL_ERROR", "Internal server error", null));
      }
      return true;
    }
  }

  private void handleApi(
      String method, String path, Request request, Response response, Callback callback)
      throws Exception {
    InetAddress callerAddr = resolveCallerAddress(request);
    String callerIp = IpUtil.normalizeIp(callerAddr);
    ClientTelemetry telemetry = extractTelemetry(request);

    if ("GET".equalsIgnoreCase(method) && "/api/v1/whoami".equals(path)) {
      String family = IpUtil.ipFamily(callerAddr);
      String prefix =
          (callerAddr instanceof Inet6Address ipv6)
              ? IpUtil.formatIpv6Prefix(ipv6, 64)
              : (callerIp + "/32");
      IspInfo isp = asnLookup.lookup(callerAddr);
      sendJson(
          response,
          callback,
          200,
          new WhoAmIResponse(
              callerIp, family, prefix, isp.asn(), isp.name(), TimeUtil.nowUtc()));
      return;
    }

    if ("POST".equalsIgnoreCase(method) && "/api/v1/probe-challenges".equals(path)) {
      db.enforceRateLimit("PORT_TEST", callerAddr, 300, 30, 60);
      ProbeChallengeRequest body = readJsonBody(request, ProbeChallengeRequest.class);
      InetAddress targetAddr =
          validateAndResolveTargetIp(
              callerAddr, body == null ? null : body.targetIp());
      String normalizedTarget = IpUtil.normalizeIp(targetAddr);
      String family = IpUtil.ipFamily(targetAddr);
      Challenge ch = challengeStore.issue(normalizedTarget, family);
      sendJson(
          response,
          callback,
          200,
          new ProbeChallengeResponse(
              ch.probeId(),
              ch.targetIp(),
              ch.ipFamily(),
              ch.serverNonce(),
              ProbeChallengeStore.TTL_SECONDS));
      return;
    }

    if ("POST".equalsIgnoreCase(method) && "/api/v1/port-test".equals(path)) {
      PortTestRequest body = readJsonBody(request, PortTestRequest.class);
      if (body == null || body.probeId() == null || body.probeId().isBlank()) {
        throw new ApiException(400, "INVALID_REQUEST", "probeId is required.");
      }
      Challenge ch =
          challengeStore
              .consume(body.probeId())
              .orElseThrow(
                  () ->
                      new ApiException(
                          400,
                          "INVALID_REQUEST",
                          "Unknown, expired, or already-used probeId."));
      // Ensure caller still matches target network
      InetAddress targetAddr =
          IpUtil.parseLiteral(ch.targetIp())
              .orElseThrow(() -> new ApiException(400, "INVALID_REQUEST", "Bad target IP"));
      enforceSourceMatchesTarget(callerAddr, targetAddr);

      PortTestResponse result = prober.probe(ch);
      sendJson(response, callback, 200, result);
      return;
    }

    if ("POST".equalsIgnoreCase(method) && "/api/v1/gethelp".equals(path)) {
      GetHelpRequest body = readJsonBody(request, GetHelpRequest.class);
      if (body == null) {
        throw new ApiException(400, "INVALID_REQUEST", "Missing request body.");
      }
      String clientOs = normalizeEnum(body.clientOs(), VALID_CLIENT_OS, "OTHER");
      String ipv4Status = normalizeEnum(body.ipv4Status(), VALID_IPV4_STATUS, "NONE");
      String ipv6Status = normalizeEnum(body.ipv6Status(), VALID_IPV6_STATUS, "NONE");
      String failureMode =
          normalizeEnum(body.portFailureMode(), VALID_FAILURE_MODES, "TIMEOUT");
      String routerType = sanitizeRouterType(body.routerType());
      IspInfo isp = asnLookup.lookup(callerAddr);

      String cacheKey =
          (clientOs
                  + "|"
                  + routerType.toLowerCase(Locale.ROOT)
                  + "|"
                  + isp.asn().toLowerCase(Locale.ROOT)
                  + "|"
                  + ipv4Status
                  + "|"
                  + ipv6Status
                  + "|"
                  + failureMode);

      String summary = routerType + " on " + isp.name() + " (" + isp.asn() + ")";
      Optional<HelpGuideRow> cached = db.findAndIncrementHelpGuide(cacheKey);
      if (cached.isPresent()) {
        db.recordHelpCall(
            cached.get().guideId(),
            "HIT",
            clientOs,
            routerType,
            isp.asn(),
            isp.name(),
            ipv4Status,
            ipv6Status,
            failureMode,
            telemetry,
            0L,
            null);
        sendJson(
            response,
            callback,
            200,
            new GetHelpResponse(
                "HIT", summary, isp.asn(), isp.name(), cached.get().guideMarkdown()));
        return;
      }

      // Cache miss -> enforce network rate limit & daily global Gemini budget cap
      try {
        db.enforceRateLimit("GETHELP_MISS", callerAddr, 3600, 5, 15);
      } catch (ApiException rl) {
        db.recordHelpCall(
            null,
            "RATE_LIMITED",
            clientOs,
            routerType,
            isp.asn(),
            isp.name(),
            ipv4Status,
            ipv6Status,
            failureMode,
            telemetry,
            null,
            rl.getMessage());
        throw rl;
      }

      if (!db.tryConsumeDailyBudget("GEMINI_CALLS", config.maxGeminiCallsPerDay())) {
        String fallback =
            HelpGuideGenerator.GeminiOrFallbackGenerator.buildFallbackGuide(
                clientOs,
                routerType,
                isp.asn(),
                isp.name(),
                ipv4Status,
                ipv6Status,
                failureMode);
        db.recordHelpCall(
            null,
            "BUDGET_CAPPED",
            clientOs,
            routerType,
            isp.asn(),
            isp.name(),
            ipv4Status,
            ipv6Status,
            failureMode,
            telemetry,
            0L,
            "Daily Gemini budget reached; served built-in fallback");
        sendJson(
            response,
            callback,
            200,
            new GetHelpResponse(
                "BUDGET_CAPPED", summary, isp.asn(), isp.name(), fallback));
        return;
      }

      long startMs = System.currentTimeMillis();
      try {
        GeneratedGuide gen =
            helpGenerator.generate(
                clientOs,
                routerType,
                isp.asn(),
                isp.name(),
                ipv4Status,
                ipv6Status,
                failureMode);
        long elapsed = System.currentTimeMillis() - startMs;
        long guideId =
            db.saveHelpGuide(
                cacheKey,
                clientOs,
                routerType,
                isp.asn(),
                isp.name(),
                ipv4Status,
                ipv6Status,
                failureMode,
                gen.markdown(),
                "GEMINI",
                gen.modelName(),
                false);
        db.recordHelpCall(
            guideId,
            "MISS_GENERATED",
            clientOs,
            routerType,
            isp.asn(),
            isp.name(),
            ipv4Status,
            ipv6Status,
            failureMode,
            telemetry,
            elapsed,
            null);
        sendJson(
            response,
            callback,
            200,
            new GetHelpResponse(
                "MISS_GENERATED", summary, isp.asn(), isp.name(), gen.markdown()));
      } catch (Exception genErr) {
        long elapsed = System.currentTimeMillis() - startMs;
        db.recordHelpCall(
            null,
            "ERROR",
            clientOs,
            routerType,
            isp.asn(),
            isp.name(),
            ipv4Status,
            ipv6Status,
            failureMode,
            telemetry,
            elapsed,
            genErr.getMessage());
        String fallback =
            HelpGuideGenerator.GeminiOrFallbackGenerator.buildFallbackGuide(
                clientOs,
                routerType,
                isp.asn(),
                isp.name(),
                ipv4Status,
                ipv6Status,
                failureMode);
        sendJson(
            response,
            callback,
            200,
            new GetHelpResponse("ERROR", summary, isp.asn(), isp.name(), fallback));
      }
      return;
    }

    if ("GET".equalsIgnoreCase(method) && "/api/v1/domains".equals(path)) {
      List<DomainItem> domains = db.listClaimableDomains();
      sendJson(response, callback, 200, new DomainsResponse(domains));
      return;
    }

    // GET /api/v1/domains/{baseDomain}/check?subdomain=...
    if ("GET".equalsIgnoreCase(method) && path.startsWith("/api/v1/domains/") && path.endsWith("/check")) {
      String baseDomain =
          path.substring("/api/v1/domains/".length(), path.length() - "/check".length());
      Map<String, String> query = parseQuery(request.getHttpURI().getQuery());
      String subdomain = query.getOrDefault("subdomain", "");
      sendJson(response, callback, 200, db.checkAvailability(subdomain, baseDomain));
      return;
    }

    if ("POST".equalsIgnoreCase(method) && "/api/v1/registrations/claim".equals(path)) {
      db.enforceRateLimit(
          "CLAIM",
          callerAddr,
          3600,
          config.maxClaimsPerHourPer64(),
          config.maxClaimsPerDayPer48());
      ClaimRequest body = readJsonBody(request, ClaimRequest.class);
      if (body == null) {
        throw new ApiException(400, "INVALID_REQUEST", "Missing request body.");
      }
      ClaimResponse claimed =
          db.claimSubdomain(body.subdomain(), body.baseDomain(), callerIp, telemetry);
      sendJson(response, callback, 201, claimed);
      return;
    }

    if ("POST".equalsIgnoreCase(method) && "/api/v1/registrations/recover".equals(path)) {
      RecoverRequest body = readJsonBody(request, RecoverRequest.class);
      if (body == null) {
        throw new ApiException(400, "INVALID_REQUEST", "Missing request body.");
      }
      // Check rate limit on previous failed recovery attempts before verifying
      db.enforceRateLimit(
          "RECOVERY_ATTEMPT",
          callerAddr,
          3600,
          config.maxRecoveryFailsPerHour(),
          config.maxRecoveryFailsPerHour() * 2);
      RecoverResponse recovered =
          db.recoverSubdomain(
              body.subdomain(),
              body.baseDomain(),
              body.recoveryCode(),
              config.operatorMasterRecoveryCodeHash(),
              callerIp,
              telemetry);
      sendJson(response, callback, 200, recovered);
      return;
    }

    // Authenticated per-site routes: /api/v1/registrations/{baseDomain}/{subdomain}...
    if (path.startsWith("/api/v1/registrations/")) {
      String rest = path.substring("/api/v1/registrations/".length());
      String[] segs = rest.split("/");
      if (segs.length >= 2) {
        String baseDomain = segs[0];
        String subdomain = segs[1];
        String bearer = extractBearerToken(request);
        RegistrationRow site = db.authenticateSite(subdomain, baseDomain, bearer);

        if (segs.length == 2 && "GET".equalsIgnoreCase(method)) {
          boolean dup = db.hasRecentDuplicateBootIds(site.registrationId());
          sendJson(
              response,
              callback,
              200,
              new RegistrationStatusResponse(
                  site.subdomain(),
                  site.baseDomain(),
                  site.fqdn(),
                  site.status(),
                  site.currentIpv6(),
                  site.currentIpv4(),
                  dup));
          return;
        }

        if (segs.length == 3 && "dns".equals(segs[2]) && "POST".equalsIgnoreCase(method)) {
          handleDnsUpdate(site, callerAddr, callerIp, telemetry, request, response, callback);
          return;
        }

        if (segs.length == 3 && "acme-challenge".equals(segs[2])) {
          handleAcmeChallenge(
              method, site, callerIp, telemetry, request, response, callback);
          return;
        }

        if (segs.length == 4
            && "acme-challenge".equals(segs[2])
            && "status".equals(segs[3])
            && "GET".equalsIgnoreCase(method)) {
          Map<String, String> query = parseQuery(request.getHttpURI().getQuery());
          String changeId = query.getOrDefault("changeId", "");
          if (changeId.isBlank()) {
            throw new ApiException(400, "INVALID_REQUEST", "changeId is required.");
          }
          String syncStatus = dns.getChangeSyncStatus(changeId);
          sendJson(
              response,
              callback,
              200,
              new AcmeChallengeStatusResponse(
                  "_acme-challenge." + site.fqdn(), changeId, syncStatus));
          return;
        }
      }
    }

    throw new ApiException(404, "NOT_FOUND", "Unknown API endpoint: " + method + " " + path);
  }

  private void handleDnsUpdate(
      RegistrationRow site,
      InetAddress callerAddr,
      String callerIp,
      ClientTelemetry telemetry,
      Request request,
      Response response,
      Callback callback)
      throws Exception {
    DnsUpdateRequest body = readJsonBody(request, DnsUpdateRequest.class);
    if (body == null || body.ipFamily() == null || body.action() == null) {
      throw new ApiException(400, "INVALID_REQUEST", "ipFamily and action are required.");
    }
    String family = body.ipFamily().trim().toUpperCase(Locale.ROOT);
    if (!"IPV6".equals(family) && !"IPV4".equals(family)) {
      throw new ApiException(400, "INVALID_REQUEST", "ipFamily must be IPV6 or IPV4.");
    }
    String action = body.action().trim().toUpperCase(Locale.ROOT);
    String currentPublished =
        "IPV6".equals(family) ? site.currentIpv6() : site.currentIpv4();

    if ("CLEAR".equals(action)) {
      boolean changed = currentPublished != null;
      if (changed) {
        dns.deleteAddressRecordIfPresent(
            site.route53ZoneId(),
            site.fqdn(),
            family,
            currentPublished,
            DNS_TTL_SECONDS);
      }
      DnsMutationOutcome out =
          db.recordDnsState(
              site.registrationId(),
              family,
              null,
              changed,
              callerIp,
              telemetry,
              "Cleared " + family + " DNS record");
      sendJson(
          response,
          callback,
          200,
          new DnsUpdateResponse(
              site.fqdn(),
              out.publishedIpv6(),
              out.publishedIpv4(),
              changed,
              (int) DNS_TTL_SECONDS,
              out.duplicateInstanceWarning()));
      return;
    }

    if (!"UPSERT".equals(action)) {
      throw new ApiException(400, "INVALID_REQUEST", "action must be UPSERT or CLEAR.");
    }

    // Enforce caller family & source-IP / /64 match
    if ("IPV6".equals(family) && !(callerAddr instanceof Inet6Address)) {
      throw new ApiException(
          403,
          "SOURCE_IP_MISMATCH",
          "IPv6 DNS updates must be sent over IPv6 (use v6.scraphost.org).");
    }
    if ("IPV4".equals(family) && !(callerAddr instanceof Inet4Address)) {
      throw new ApiException(
          403,
          "SOURCE_IP_MISMATCH",
          "IPv4 DNS updates must be sent over IPv4 (use v4.scraphost.org).");
    }
    InetAddress targetAddr = validateAndResolveTargetIp(callerAddr, body.targetIp());
    String normalizedTarget = IpUtil.normalizeIp(targetAddr);

    boolean ipChanged = !normalizedTarget.equals(currentPublished);
    if (!ipChanged && !body.forceProbe()) {
      // Unchanged heartbeat: skip probe and skip Route 53 write
      DnsMutationOutcome out =
          db.recordDnsState(
              site.registrationId(),
              family,
              normalizedTarget,
              false,
              callerIp,
              telemetry,
              "Heartbeat");
      sendJson(
          response,
          callback,
          200,
          new DnsUpdateResponse(
              site.fqdn(),
              out.publishedIpv6(),
              out.publishedIpv4(),
              false,
              (int) DNS_TTL_SECONDS,
              out.duplicateInstanceWarning()));
      return;
    }

    // Initial IP or Changed IP (or forceProbe): MUST pass fresh server-issued probe bound to normalizedTarget!
    if (body.probeId() == null || body.probeId().isBlank()) {
      throw new ApiException(
          400,
          "INVALID_REQUEST",
          "probeId is required when setting or changing an IP address.");
    }
    Challenge ch =
        challengeStore
            .consume(body.probeId())
            .orElseThrow(
                () ->
                    new ApiException(
                        400,
                        "INVALID_REQUEST",
                        "Unknown, expired, or already-used probeId."));
    if (!normalizedTarget.equals(ch.targetIp()) || !family.equals(ch.ipFamily())) {
      throw new ApiException(
          403,
          "SOURCE_IP_MISMATCH",
          "probeId was not issued for targetIp " + normalizedTarget);
    }

    PortTestResponse probeResult = prober.probe(ch);
    if (!probeResult.reachable()) {
      db.appendRegistrationEvent(
          site,
          "PORT_TEST_FAILED",
          callerIp,
          telemetry,
          family
              + " probe failed for "
              + normalizedTarget
              + ": "
              + probeResult.failureMode()
              + " ("
              + probeResult.diagnosticMessage()
              + ")");
      throw new ApiException(
          422,
          "PORT_UNREACHABLE",
          probeResult.diagnosticMessage());
    }

    if (ipChanged) {
      dns.upsertAddressRecord(
          site.route53ZoneId(),
          site.fqdn(),
          family,
          normalizedTarget,
          DNS_TTL_SECONDS);
    }
    DnsMutationOutcome out =
        db.recordDnsState(
            site.registrationId(),
            family,
            normalizedTarget,
            ipChanged,
            callerIp,
            telemetry,
            "Verified port " + prober.targetPort() + " and published " + family);
    sendJson(
        response,
        callback,
        200,
        new DnsUpdateResponse(
            site.fqdn(),
            out.publishedIpv6(),
            out.publishedIpv4(),
            ipChanged,
            (int) DNS_TTL_SECONDS,
            out.duplicateInstanceWarning()));
  }

  private void handleAcmeChallenge(
      String method,
      RegistrationRow site,
      String callerIp,
      ClientTelemetry telemetry,
      Request request,
      Response response,
      Callback callback)
      throws Exception {
    String recordName = "_acme-challenge." + site.fqdn();
    if ("PUT".equalsIgnoreCase(method)) {
      AcmeChallengePutRequest body = readJsonBody(request, AcmeChallengePutRequest.class);
      if (body == null
          || body.txtValue() == null
          || !ACME_TXT_PATTERN.matcher(body.txtValue().trim()).matches()) {
        throw new ApiException(
            400,
            "INVALID_REQUEST",
            "txtValue must be a valid base64url ACME DNS-01 digest.");
      }
      String txt = body.txtValue().trim();
      String changeId =
          dns.upsertAcmeTxtRecord(site.route53ZoneId(), recordName, txt, DNS_TTL_SECONDS);
      String status = dns.getChangeSyncStatus(changeId);
      db.appendRegistrationEvent(
          site, "ACME_TXT_SET", callerIp, telemetry, "Set " + recordName);
      sendJson(
          response,
          callback,
          200,
          new AcmeChallengeStatusResponse(recordName, changeId, status));
      return;
    }

    if ("DELETE".equalsIgnoreCase(method)) {
      dns.deleteAcmeTxtRecord(site.route53ZoneId(), recordName);
      db.appendRegistrationEvent(
          site, "ACME_TXT_CLEARED", callerIp, telemetry, "Cleared " + recordName);
      sendJson(response, callback, 200, new AcmeChallengeDeleteResponse(true));
      return;
    }

    throw new ApiException(405, "INVALID_REQUEST", "Unsupported method for acme-challenge");
  }

  // -------------------------------------------------------------------------
  // Apex / Root Domain Informational & Download Pages
  // -------------------------------------------------------------------------

  private void handleApexLandingPage(
      Request request, Response response, Callback callback) throws IOException {
    String host = extractHostWithoutPort(request);
    String path = Request.getPathInContext(request);

    Optional<DomainRow> domOpt = db.getDomain(host);
    boolean isPrimary =
        domOpt.map(DomainRow::isPrimary).orElse(true)
            || host.contains("scraphost");

    String primaryDomain =
        db.listAllDomains().stream()
            .filter(DomainRow::isPrimary)
            .map(DomainRow::baseDomain)
            .findFirst()
            .orElse("scraphost.org");

    // Serve shared favicon assets across both primary and secondary apex domains
    if (("/favicon.png".equals(path) || "/favicon.ico".equals(path))
        && config.staticWebDir() != null
        && Files.isDirectory(config.staticWebDir())) {
      if (tryServePrimaryWebDir(path, response, callback)) {
        return;
      }
    }

    // On the primary domain (scraphost.org), serve Markdown pages & static assets from staticWebDir
    if (isPrimary
        && config.staticWebDir() != null
        && Files.isDirectory(config.staticWebDir())) {
      if (tryServePrimaryWebDir(path, response, callback)) {
        return;
      }
    }

    if (!"/".equals(path) && !"/index.html".equals(path)) {
      sendText(response, callback, 404, "text/plain; charset=utf-8", "Not Found\n");
      return;
    }

    String html = buildApexHtml(host, isPrimary, primaryDomain);
    sendText(response, callback, 200, "text/html; charset=utf-8", html);
  }

  private boolean tryServePrimaryWebDir(
      String rawPath, Response response, Callback callback) throws IOException {
    if (rawPath == null
        || rawPath.contains("..")
        || rawPath.contains("\\")
        || rawPath.indexOf('\0') >= 0) {
      return false;
    }
    Path webRoot = config.staticWebDir().toAbsolutePath().normalize();
    String rel = "/".equals(rawPath) ? "" : rawPath.substring(1);
    while (rel.endsWith("/") && !rel.isEmpty()) {
      rel = rel.substring(0, rel.length() - 1);
    }

    // Block dotfiles and underscore-prefixed layout files (e.g. _template.html)
    if (!rel.isEmpty()) {
      for (String seg : rel.split("/")) {
        if (seg.startsWith(".") || seg.startsWith("_")) {
          sendText(response, callback, 404, "text/plain; charset=utf-8", "Not Found\n");
          return true;
        }
      }
    }

    Path matched = resolvePrimaryWebFile(webRoot, rel);
    if (matched == null) {
      if (!"/".equals(rawPath) && !"/index.html".equals(rawPath)) {
        sendText(response, callback, 404, "text/plain; charset=utf-8", "Not Found\n");
        return true;
      }
      return false;
    }

    String nameLower = matched.getFileName().toString().toLowerCase(Locale.ROOT);
    if (nameLower.endsWith(".md")) {
      String html = renderPrimaryMarkdownPage(webRoot, matched);
      sendText(response, callback, 200, "text/html; charset=utf-8", html);
      return true;
    }

    response.getHeaders().put(HttpHeader.CONTENT_TYPE, detectWebAssetMime(matched));
    response.getHeaders().put(HttpHeader.CONTENT_LENGTH, Files.size(matched));
    response.setStatus(200);
    try (OutputStream out = Content.Sink.asOutputStream(response)) {
      Files.copy(matched, out);
    }
    callback.succeeded();
    return true;
  }

  private static Path resolvePrimaryWebFile(Path webRoot, String rel) {
    List<String> candidates =
        rel.isEmpty()
            ? List.of("index.html", "index.md")
            : (!rel.contains(".")
                ? List.of(rel + ".html", rel + ".md", rel + "/index.html", rel + "/index.md")
                : List.of(rel));
    for (String c : candidates) {
      Path p = webRoot.resolve(c).normalize();
      if (p.startsWith(webRoot) && Files.isRegularFile(p)) {
        return p;
      }
    }
    return null;
  }

  private String renderPrimaryMarkdownPage(Path webRoot, Path mdFile) throws IOException {
    String rawMd = Files.readString(mdFile, StandardCharsets.UTF_8);
    String heading = extractFirstMarkdownHeading(rawMd);
    boolean isIndex = "index.md".equalsIgnoreCase(mdFile.getFileName().toString());
    String pageTitle =
        heading == null
            ? "ScrapHost"
            : (isIndex || heading.toLowerCase(Locale.ROOT).contains("scraphost")
                ? heading
                : (heading + " — ScrapHost"));

    Node doc = MD_PARSER.parse(rawMd);
    String bodyHtml = MD_RENDERER.render(doc);

    String downloadsBox = buildDownloadsBoxHtml();
    bodyHtml =
        bodyHtml
            .replace("<p>{{DOWNLOADS}}</p>", downloadsBox)
            .replace("{{DOWNLOADS}}", downloadsBox)
            .replace("{{ABUSE_EMAIL}}", escapeHtml(config.abuseEmail()));

    Path tplPath = webRoot.resolve("_template.html");
    String tpl =
        Files.isReadable(tplPath)
            ? Files.readString(tplPath, StandardCharsets.UTF_8)
            : "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>{{PAGE_TITLE}}</title><link rel=\"stylesheet\" href=\"/style.css\">"
                + "</head><body><main>{{CONTENT}}</main></body></html>";

    return tpl.replace("{{PAGE_TITLE}}", escapeHtml(pageTitle))
        .replace("{{ABUSE_EMAIL}}", escapeHtml(config.abuseEmail()))
        .replace("{{CONTENT}}", bodyHtml);
  }

  private static String extractFirstMarkdownHeading(String md) {
    for (String line : md.split("\n")) {
      String t = line.trim();
      if (t.startsWith("# ")) {
        return t.substring(2).trim();
      }
    }
    return null;
  }

  private static String detectWebAssetMime(Path file) {
    String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
    int dot = name.lastIndexOf('.');
    String ext = dot >= 0 ? name.substring(dot + 1) : "";
    return switch (ext) {
      case "html", "htm" -> "text/html; charset=utf-8";
      case "css" -> "text/css; charset=utf-8";
      case "js" -> "application/javascript; charset=utf-8";
      case "svg" -> "image/svg+xml";
      case "png" -> "image/png";
      case "jpg", "jpeg" -> "image/jpeg";
      case "webp" -> "image/webp";
      case "ico" -> "image/x-icon";
      case "txt" -> "text/plain; charset=utf-8";
      default -> {
        try {
          String ct = Files.probeContentType(file);
          yield ct != null ? ct : "application/octet-stream";
        } catch (IOException e) {
          yield "application/octet-stream";
        }
      }
    };
  }

  private String buildDownloadsBoxHtml() {
    StringBuilder downloadsHtml = new StringBuilder();
    if (config.downloadsDir() != null && Files.isDirectory(config.downloadsDir())) {
      try (var stream = Files.list(config.downloadsDir())) {
        List<Path> files =
            stream
                .filter(Files::isRegularFile)
                .filter(p -> !p.getFileName().toString().startsWith("."))
                .sorted(
                    java.util.Comparator.<Path, Boolean>comparing(
                            p -> !p.getFileName().toString().contains("latest"))
                        .thenComparing(p -> p.getFileName().toString()))
                .toList();
        if (!files.isEmpty()) {
          downloadsHtml.append("<div class=\"box downloads-box\"><h2>Downloads</h2><ul>");
          for (Path f : files) {
            String rawName = f.getFileName().toString();
            String name = escapeHtml(rawName);
            long mb = Math.max(1L, Math.round(Files.size(f) / (1024.0 * 1024.0)));
            String note = "";
            if ("ScrapHost-latest.msi".equals(rawName)) {
              note = " <strong>(Windows 10/11 Installer — Recommended, " + mb + " MB)</strong>";
            } else if (rawName.endsWith(".msi")) {
              note = " <span class=\"muted\">(Windows MSI, " + mb + " MB)</span>";
            } else if (rawName.endsWith(".jar")) {
              note = " <span class=\"muted\">(Linux / macOS Java 21+ JAR, " + mb + " MB)</span>";
            }
            downloadsHtml
                .append("<li><a href=\"/downloads/")
                .append(name)
                .append("\">")
                .append(name)
                .append("</a>")
                .append(note)
                .append("</li>");
          }
          downloadsHtml.append("</ul></div>");
        }
      } catch (IOException ignored) {
      }
    }
    if (downloadsHtml.isEmpty()) {
      return "<div class=\"box downloads-box\"><strong>Downloads:</strong> Client installers for Windows, macOS, and Linux will appear here once published.</div>";
    }
    return downloadsHtml.toString();
  }

  private String buildApexHtml(String host, boolean isPrimary, String primaryDomain) {
    String downloadsBox = buildDownloadsBoxHtml();
    String escapedHost = escapeHtml(host);
    String escapedAbuse = escapeHtml(config.abuseEmail());
    String escapedPrimary = escapeHtml(primaryDomain);

    if (isPrimary) {
      return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
          + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
          + "<link rel=\"icon\" type=\"image/png\" sizes=\"32x32\" href=\"/favicon.png\">"
          + "<link rel=\"icon\" href=\"/favicon.ico\">"
          + "<title>ScrapHost — Self-Host Your Own Corner of the Web</title>"
          + "<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:3rem auto;padding:0 1.25rem;line-height:1.6;color:#1f2328;background:#fafaf8}"
          + "code{background:#eee;padding:2px 6px;border-radius:4px}a{color:#0969da}.box{background:#fff;border:1px solid #d0d7de;border-radius:8px;padding:1.25rem;margin:1.5rem 0}.muted{color:#57606a}</style>"
          + "</head><body>"
          + "<h1>ScrapHost</h1>"
          + "<p><strong>Turn your computer into your own web publisher.</strong> ScrapHost is an open-source, "
          + "IPv6-first self-hosting app for artists, writers, and friend groups. Drop files, photos, videos, "
          + "or Markdown posts into a single portable folder and get a live HTTPS site with automatic Let's Encrypt TLS.</p>"
          + downloadsBox
          + "<div class=\"box\"><h3>Dynamic DNS &amp; Abuse Policy</h3>"
          + "<p>ScrapHost provides free Dynamic DNS subdomains. ScrapHost does <strong>not</strong> host, proxy, or cache "
          + "user content—all subdomain traffic connects directly end-to-end to individual users' self-hosted IP addresses.</p>"
          + "<p>To report subdomain phishing or abuse, email <a href=\"mailto:"
          + escapedAbuse
          + "\"><code>"
          + escapedAbuse
          + "</code></a>.</p></div>"
          + "</body></html>";
    } else {
      return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
          + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
          + "<link rel=\"icon\" type=\"image/png\" sizes=\"32x32\" href=\"/favicon.png\">"
          + "<link rel=\"icon\" href=\"/favicon.ico\">"
          + "<title>"
          + escapedHost
          + " — ScrapHost Dynamic DNS Domain</title>"
          + "<style>body{font-family:system-ui,sans-serif;max-width:680px;margin:3rem auto;padding:0 1.25rem;line-height:1.6;color:#1f2328;background:#fafaf8}"
          + ".box{background:#fff;border:1px solid #d0d7de;border-radius:8px;padding:1.25rem;margin:1.5rem 0}code{background:#eee;padding:2px 6px;border-radius:4px}</style>"
          + "</head><body>"
          + "<h1><code>"
          + escapedHost
          + "</code></h1>"
          + "<div class=\"box\">"
          + "<p><strong>Dynamic DNS Notice:</strong> <code>"
          + escapedHost
          + "</code> is a community Dynamic DNS domain powered by "
          + "<a href=\"https://"
          + escapedPrimary
          + "\">ScrapHost</a>.</p>"
          + "<p>Individual subdomains (<code>name."
          + escapedHost
          + "</code>) point directly via DNS <code>A</code>/<code>AAAA</code> records to personal machines self-hosted by independent users. "
          + "This server does not host or proxy subdomain content.</p>"
          + "<p><strong>Want to host your own site?</strong> Download the open-source ScrapHost app at "
          + "<a href=\"https://"
          + escapedPrimary
          + "\">https://"
          + escapedPrimary
          + "</a>.</p>"
          + "<p><strong>Report Subdomain Abuse:</strong> <a href=\"mailto:"
          + escapedAbuse
          + "\"><code>"
          + escapedAbuse
          + "</code></a></p>"
          + "</div></body></html>";
    }
  }

  private void handleDownload(String fileName, Response response, Callback callback)
      throws IOException {
    if (config.downloadsDir() == null
        || fileName.contains("/")
        || fileName.contains("\\")
        || fileName.contains("..")
        || fileName.startsWith(".")) {
      sendText(response, callback, 404, "text/plain; charset=utf-8", "Not Found\n");
      return;
    }
    Path file = config.downloadsDir().resolve(fileName).normalize();
    if (!file.startsWith(config.downloadsDir().normalize()) || !Files.isRegularFile(file)) {
      sendText(response, callback, 404, "text/plain; charset=utf-8", "Not Found\n");
      return;
    }
    response.setStatus(200);
    response.getHeaders().put(HttpHeader.CONTENT_TYPE, "application/octet-stream");
    response.getHeaders().put(HttpHeader.CONTENT_LENGTH, Files.size(file));
    response
        .getHeaders()
        .put("Content-Disposition", "attachment; filename=\"" + fileName + "\"");
    try (OutputStream out = Content.Sink.asOutputStream(response)) {
      Files.copy(file, out);
    }
    callback.succeeded();
  }

  // -------------------------------------------------------------------------
  // Validation & HTTP Helpers
  // -------------------------------------------------------------------------

  private static InetAddress resolveCallerAddress(Request request) {
    String raw = Request.getRemoteAddr(request);
    return IpUtil.parseLiteral(raw)
        .orElseThrow(
            () ->
                new ApiException(
                    400, "INVALID_REQUEST", "Unrecognized remote IP: " + raw));
  }

  private static InetAddress validateAndResolveTargetIp(
      InetAddress callerAddr, String requestedTargetIp) {
    InetAddress targetAddr;
    if (requestedTargetIp == null || requestedTargetIp.isBlank()) {
      targetAddr = callerAddr;
    } else {
      targetAddr =
          IpUtil.parseLiteral(requestedTargetIp)
              .orElseThrow(
                  () ->
                      new ApiException(
                          400,
                          "INVALID_REQUEST",
                          "Invalid targetIp literal: " + requestedTargetIp));
    }
    enforceSourceMatchesTarget(callerAddr, targetAddr);
    return targetAddr;
  }

  private static void enforceSourceMatchesTarget(
      InetAddress callerAddr, InetAddress targetAddr) {
    if (callerAddr instanceof Inet4Address && targetAddr instanceof Inet4Address) {
      if (!callerAddr.equals(targetAddr)) {
        throw new ApiException(
            403,
            "SOURCE_IP_MISMATCH",
            "IPv4 targetIp must match the HTTPS request's source IPv4 address.");
      }
      return;
    }
    if (callerAddr instanceof Inet6Address && targetAddr instanceof Inet6Address) {
      if (!IpUtil.inSameIpv6Prefix(callerAddr, targetAddr, 64)) {
        throw new ApiException(
            403,
            "SOURCE_IP_MISMATCH",
            "IPv6 targetIp must reside within the same /64 subnet as the HTTPS request's source IPv6 address.");
      }
      return;
    }
    throw new ApiException(
        403,
        "SOURCE_IP_MISMATCH",
        "Request IP family ("
            + IpUtil.ipFamily(callerAddr)
            + ") does not match targetIp family ("
            + IpUtil.ipFamily(targetAddr)
            + ").");
  }

  private static ClientTelemetry extractTelemetry(Request request) {
    return new ClientTelemetry(
        trimCap(request.getHeaders().get(ApiModels.HEADER_VERSION), 32),
        trimCap(request.getHeaders().get(ApiModels.HEADER_BUILD), 48),
        trimCap(request.getHeaders().get(ApiModels.HEADER_BOOT_ID), 24),
        trimCap(request.getHeaders().get(ApiModels.HEADER_OS), 48));
  }

  private static String extractBearerToken(Request request) {
    String auth = request.getHeaders().get(HttpHeader.AUTHORIZATION);
    if (auth == null || !auth.regionMatches(true, 0, "Bearer ", 0, 7)) {
      throw new ApiException(401, "UNAUTHORIZED", "Missing Bearer token.");
    }
    return auth.substring(7).trim();
  }

  private static String extractHostWithoutPort(Request request) {
    String host = request.getHeaders().get(HttpHeader.HOST);
    if (host == null || host.isBlank()) {
      host = Request.getServerName(request);
    }
    if (host == null) {
      return "";
    }
    host = host.trim();
    if (host.startsWith("[")) {
      int close = host.indexOf(']');
      if (close > 0) {
        return host.substring(1, close).toLowerCase(Locale.ROOT);
      }
    }
    int colon = host.indexOf(':');
    if (colon > 0) {
      host = host.substring(0, colon);
    }
    return host.trim().toLowerCase(Locale.ROOT);
  }

  private static String sanitizeRouterType(String raw) {
    if (raw == null || raw.isBlank()) {
      return "Unknown Router";
    }
    String cleaned = SAFE_ROUTER_CHARS.matcher(raw.trim()).replaceAll("").trim();
    if (cleaned.isEmpty()) {
      return "Unknown Router";
    }
    return cleaned.length() > 48 ? cleaned.substring(0, 48).trim() : cleaned;
  }

  private static String normalizeEnum(String raw, Set<String> allowed, String fallback) {
    if (raw == null) {
      return fallback;
    }
    String up = raw.trim().toUpperCase(Locale.ROOT);
    return allowed.contains(up) ? up : fallback;
  }

  private static String trimCap(String s, int maxLen) {
    if (s == null) {
      return null;
    }
    String t = s.trim();
    if (t.isEmpty()) {
      return null;
    }
    return t.length() > maxLen ? t.substring(0, maxLen) : t;
  }

  private static Map<String, String> parseQuery(String query) {
    Map<String, String> out = new HashMap<>();
    if (query == null || query.isEmpty()) {
      return out;
    }
    for (String pair : query.split("&")) {
      int eq = pair.indexOf('=');
      if (eq > 0) {
        String k = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
        String v = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
        out.put(k, v);
      }
    }
    return out;
  }

  private static <T> T readJsonBody(Request request, Class<T> type) {
    try {
      String raw = Content.Source.asString(request, StandardCharsets.UTF_8);
      if (raw == null || raw.isBlank()) {
        return null;
      }
      return JsonUtil.fromJson(raw, type);
    } catch (IOException e) {
      throw new ApiException(400, "INVALID_REQUEST", "Invalid JSON request body.");
    }
  }

  private static void sendJson(
      Response response, Callback callback, int status, Object payload) {
    byte[] bytes = (JsonUtil.toJson(payload) + "\n").getBytes(StandardCharsets.UTF_8);
    response.setStatus(status);
    response.getHeaders().put(HttpHeader.CONTENT_TYPE, "application/json; charset=utf-8");
    response.getHeaders().put(HttpHeader.CONTENT_LENGTH, bytes.length);
    response.write(true, ByteBuffer.wrap(bytes), callback);
  }

  private static void sendText(
      Response response, Callback callback, int status, String contentType, String text) {
    byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
    response.setStatus(status);
    response.getHeaders().put(HttpHeader.CONTENT_TYPE, contentType);
    response.getHeaders().put(HttpHeader.CONTENT_LENGTH, bytes.length);
    response.write(true, ByteBuffer.wrap(bytes), callback);
  }

  private static String escapeHtml(String s) {
    if (s == null) {
      return "";
    }
    return s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;");
  }
}
