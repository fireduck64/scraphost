package scraphost.client;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import javax.net.ssl.SSLContext;
import scraphost.common.ApiModels;
import scraphost.common.ApiModels.AcmeChallengeDeleteResponse;
import scraphost.common.ApiModels.AcmeChallengePutRequest;
import scraphost.common.ApiModels.AcmeChallengeStatusResponse;
import scraphost.common.ApiModels.ClaimRequest;
import scraphost.common.ApiModels.ClaimResponse;
import scraphost.common.ApiModels.DnsUpdateRequest;
import scraphost.common.ApiModels.DnsUpdateResponse;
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
import scraphost.common.ApiModels.SubdomainCheckResponse;
import scraphost.common.ApiModels.WhoAmIResponse;
import scraphost.common.CryptoUtil;
import scraphost.common.JsonUtil;

/**
 * Client for talking to the ScrapHost monolith (scraphost.1209k.com, v6., v4.).
 */
public final class BrokerApiClient {
  private static final String PROCESS_BOOT_ID = CryptoUtil.generateBootId();
  private static final String OS_HEADER_VALUE = detectOsHeader();

  public static final class BrokerHttpException extends IOException {
    private final int statusCode;
    private final String errorCode;

    public BrokerHttpException(int statusCode, String errorCode, String message) {
      super(message);
      this.statusCode = statusCode;
      this.errorCode = errorCode;
    }

    public int statusCode() {
      return statusCode;
    }

    public String errorCode() {
      return errorCode;
    }
  }

  private final String serverBaseUrl;
  private final String v6BaseUrl;
  private final String v4BaseUrl;
  private final HttpClient httpClient;

  public BrokerApiClient(String serverBaseUrl, String v6BaseUrl, String v4BaseUrl) {
    this(serverBaseUrl, v6BaseUrl, v4BaseUrl, null);
  }

  public BrokerApiClient(
      String serverBaseUrl, String v6BaseUrl, String v4BaseUrl, SSLContext customSslContext) {
    this.serverBaseUrl = stripTrailingSlash(serverBaseUrl);
    this.v6BaseUrl = stripTrailingSlash(v6BaseUrl);
    this.v4BaseUrl = stripTrailingSlash(v4BaseUrl);
    HttpClient.Builder b =
        HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(8))
            .followRedirects(HttpClient.Redirect.NORMAL);
    if (customSslContext != null) {
      b.sslContext(customSslContext);
    }
    this.httpClient = b.build();
  }

  public static String processBootId() {
    return PROCESS_BOOT_ID;
  }

  public static String detectClientOsEnum() {
    String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
    if (os.contains("win")) {
      return os.contains("11") ? "WINDOWS_11" : "WINDOWS_OTHER";
    }
    if (os.contains("mac") || os.contains("darwin")) {
      return "MACOS";
    }
    if (os.contains("linux")) {
      return "LINUX";
    }
    return "OTHER";
  }

  public WhoAmIResponse whoAmIV6() throws IOException, InterruptedException {
    return request("GET", v6BaseUrl + "/api/v1/whoami", null, null, WhoAmIResponse.class);
  }

  public WhoAmIResponse whoAmIV4() throws IOException, InterruptedException {
    return request("GET", v4BaseUrl + "/api/v1/whoami", null, null, WhoAmIResponse.class);
  }

  /**
   * Executes the full 2-step server-issued challenge + port-test flow for IPv6 or IPv4.
   */
  public PortTestResponse runTwoStepPortTest(
      String ipFamily, String targetIp, MultiSiteWebServer localServer)
      throws IOException, InterruptedException {
    String base = "IPV6".equalsIgnoreCase(ipFamily) ? v6BaseUrl : v4BaseUrl;
    ProbeChallengeResponse ch =
        request(
            "POST",
            base + "/api/v1/probe-challenges",
            new ProbeChallengeRequest(targetIp),
            null,
            ProbeChallengeResponse.class);
    localServer.armProbeChallenge(ch.probeId(), ch.serverNonce());
    return request(
        "POST",
        base + "/api/v1/port-test",
        new PortTestRequest(ch.probeId()),
        null,
        PortTestResponse.class);
  }

  public GetHelpResponse getHelp(GetHelpRequest req)
      throws IOException, InterruptedException {
    return request(
        "POST", serverBaseUrl + "/api/v1/gethelp", req, null, GetHelpResponse.class);
  }

  public DomainsResponse listDomains() throws IOException, InterruptedException {
    return request(
        "GET", serverBaseUrl + "/api/v1/domains", null, null, DomainsResponse.class);
  }

  public SubdomainCheckResponse checkSubdomain(String baseDomain, String subdomain)
      throws IOException, InterruptedException {
    String url =
        serverBaseUrl
            + "/api/v1/domains/"
            + enc(baseDomain)
            + "/check?subdomain="
            + enc(subdomain);
    return request("GET", url, null, null, SubdomainCheckResponse.class);
  }

  public ClaimResponse claimSubdomain(String subdomain, String baseDomain)
      throws IOException, InterruptedException {
    return request(
        "POST",
        serverBaseUrl + "/api/v1/registrations/claim",
        new ClaimRequest(subdomain, baseDomain),
        null,
        ClaimResponse.class);
  }

  public RecoverResponse recoverSubdomain(
      String subdomain, String baseDomain, String recoveryCode)
      throws IOException, InterruptedException {
    return request(
        "POST",
        serverBaseUrl + "/api/v1/registrations/recover",
        new RecoverRequest(subdomain, baseDomain, recoveryCode),
        null,
        RecoverResponse.class);
  }

  public RegistrationStatusResponse getRegistrationStatus(
      String baseDomain, String subdomain, String authToken)
      throws IOException, InterruptedException {
    String url =
        serverBaseUrl
            + "/api/v1/registrations/"
            + enc(baseDomain)
            + "/"
            + enc(subdomain);
    return request("GET", url, null, authToken, RegistrationStatusResponse.class);
  }

  /**
   * Publishes or updates a site's AAAA or A record, performing the 2-step server-issued
   * probe challenge automatically whenever the IP is new/changed (or forceProbe is set).
   */
  public DnsUpdateResponse upsertSiteDnsWithProbe(
      String baseDomain,
      String subdomain,
      String authToken,
      String ipFamily,
      String targetIp,
      boolean ipKnownUnchanged,
      MultiSiteWebServer localServer)
      throws IOException, InterruptedException {
    String base = "IPV6".equalsIgnoreCase(ipFamily) ? v6BaseUrl : v4BaseUrl;
    String probeId = null;
    if (!ipKnownUnchanged) {
      ProbeChallengeResponse ch =
          request(
              "POST",
              base + "/api/v1/probe-challenges",
              new ProbeChallengeRequest(targetIp),
              null,
              ProbeChallengeResponse.class);
      localServer.armProbeChallenge(ch.probeId(), ch.serverNonce());
      probeId = ch.probeId();
    }
    String url =
        base
            + "/api/v1/registrations/"
            + enc(baseDomain)
            + "/"
            + enc(subdomain)
            + "/dns";
    return request(
        "POST",
        url,
        new DnsUpdateRequest(ipFamily, "UPSERT", targetIp, probeId, false),
        authToken,
        DnsUpdateResponse.class);
  }

  public DnsUpdateResponse clearSiteDns(
      String baseDomain, String subdomain, String authToken, String ipFamily)
      throws IOException, InterruptedException {
    String url =
        serverBaseUrl
            + "/api/v1/registrations/"
            + enc(baseDomain)
            + "/"
            + enc(subdomain)
            + "/dns";
    return request(
        "POST",
        url,
        new DnsUpdateRequest(ipFamily, "CLEAR", null, null, false),
        authToken,
        DnsUpdateResponse.class);
  }

  public AcmeChallengeStatusResponse putAcmeTxtAndWaitForSync(
      String baseDomain,
      String subdomain,
      String authToken,
      String txtDigest,
      Duration maxWait)
      throws IOException, InterruptedException {
    String url =
        serverBaseUrl
            + "/api/v1/registrations/"
            + enc(baseDomain)
            + "/"
            + enc(subdomain)
            + "/acme-challenge";
    AcmeChallengeStatusResponse status =
        request(
            "PUT",
            url,
            new AcmeChallengePutRequest(txtDigest),
            authToken,
            AcmeChallengeStatusResponse.class);

    long deadline = System.currentTimeMillis() + maxWait.toMillis();
    while (!"INSYNC".equalsIgnoreCase(status.syncStatus())
        && System.currentTimeMillis() < deadline) {
      Thread.sleep(2500L);
      String pollUrl = url + "/status?changeId=" + enc(status.changeId());
      status =
          request("GET", pollUrl, null, authToken, AcmeChallengeStatusResponse.class);
    }
    return status;
  }

  public AcmeChallengeDeleteResponse deleteAcmeTxt(
      String baseDomain, String subdomain, String authToken)
      throws IOException, InterruptedException {
    String url =
        serverBaseUrl
            + "/api/v1/registrations/"
            + enc(baseDomain)
            + "/"
            + enc(subdomain)
            + "/acme-challenge";
    return request(
        "DELETE", url, null, authToken, AcmeChallengeDeleteResponse.class);
  }

  private <T> T request(
      String method, String url, Object body, String bearerToken, Class<T> responseType)
      throws IOException, InterruptedException {
    HttpRequest.Builder b =
        HttpRequest.newBuilder(URI.create(url))
            .timeout(Duration.ofSeconds(15))
            .header(ApiModels.HEADER_VERSION, ApiModels.VERSION)
            .header(ApiModels.HEADER_BUILD, ApiModels.BUILD)
            .header(ApiModels.HEADER_BOOT_ID, PROCESS_BOOT_ID)
            .header(ApiModels.HEADER_OS, OS_HEADER_VALUE);
    if (bearerToken != null && !bearerToken.isBlank()) {
      b.header("Authorization", "Bearer " + bearerToken);
    }
    if (body != null) {
      b.header("Content-Type", "application/json");
      b.method(method, HttpRequest.BodyPublishers.ofString(JsonUtil.toJson(body)));
    } else {
      b.method(method, HttpRequest.BodyPublishers.noBody());
    }
    HttpResponse<String> resp =
        httpClient.send(b.build(), HttpResponse.BodyHandlers.ofString());
    if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
      try {
        ErrorResponse err = JsonUtil.fromJson(resp.body(), ErrorResponse.class);
        if (err != null && err.error() != null) {
          throw new BrokerHttpException(resp.statusCode(), err.error(), err.message());
        }
      } catch (BrokerHttpException bhe) {
        throw bhe;
      } catch (Exception ignored) {
      }
      throw new BrokerHttpException(
          resp.statusCode(),
          "HTTP_" + resp.statusCode(),
          "Server returned HTTP " + resp.statusCode() + ": " + resp.body());
    }
    return JsonUtil.fromJson(resp.body(), responseType);
  }

  private static String stripTrailingSlash(String s) {
    return (s != null && s.endsWith("/")) ? s.substring(0, s.length() - 1) : s;
  }

  private static String enc(String s) {
    return URLEncoder.encode(s, StandardCharsets.UTF_8);
  }

  private static String detectOsHeader() {
    String name = System.getProperty("os.name", "Unknown").trim();
    String ver = System.getProperty("os.version", "").trim();
    String combined = ver.isEmpty() ? name : (name + " " + ver);
    return combined.length() > 48 ? combined.substring(0, 48) : combined;
  }
}
