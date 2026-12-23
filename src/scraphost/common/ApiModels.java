package scraphost.common;

import java.util.List;

/**
 * Shared v1 Client <-> Server protocol DTOs matching api.md.
 */
public final class ApiModels {
  public static final String HEADER_VERSION = "X-ScrapHost-Version";
  public static final String HEADER_BUILD = "X-ScrapHost-Build";
  public static final String HEADER_BOOT_ID = "X-ScrapHost-Boot-Id";
  public static final String HEADER_OS = "X-ScrapHost-OS";

  public static final String VERSION = loadBundledVersion();
  public static final String BUILD = TimeUtil.todayUtcDate().replace("-", "") + "-" + VERSION;

  private static String loadBundledVersion() {
    try (var in = ApiModels.class.getResourceAsStream("/scraphost-ver.txt")) {
      if (in != null) {
        String v = new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).trim();
        if (!v.isEmpty()) {
          return v;
        }
      }
    } catch (Exception ignored) {
    }
    return "0.1.3";
  }

  private ApiModels() {}

  public record ClientTelemetry(
      String version,
      String build,
      String bootId,
      String os) {}

  public record ErrorResponse(
      String error,
      String message,
      Integer retryAfterSeconds) {}

  // 3. Client-hosted probe response
  public record ProbeResponse(
      String app,
      String nonce) {}

  // 4.1 GET /api/v1/whoami
  public record WhoAmIResponse(
      String observedIp,
      String ipFamily,
      String networkPrefix,
      String ispAsn,
      String ispName,
      String serverTime) {}

  // 4.2 POST /api/v1/probe-challenges
  public record ProbeChallengeRequest(
      String targetIp) {}

  public record ProbeChallengeResponse(
      String probeId,
      String targetIp,
      String ipFamily,
      String serverNonce,
      int expiresInSeconds) {}

  // 4.3 POST /api/v1/port-test
  public record PortTestRequest(
      String probeId) {}

  public record PortTestResponse(
      boolean reachable,
      String targetIp,
      String ipFamily,
      String failureMode,
      String diagnosticMessage,
      long latencyMs) {}

  // 4.4 POST /api/v1/gethelp
  public record GetHelpRequest(
      String clientOs,
      String routerType,
      String ipv4Status,
      String ipv6Status,
      String portFailureMode) {}

  public record GetHelpResponse(
      String cacheResult,
      String detectedSummary,
      String ispAsn,
      String ispName,
      String guideMarkdown) {}

  // 5.1 GET /api/v1/domains
  public record DomainItem(
      String baseDomain,
      boolean isPrimary,
      String description) {}

  public record DomainsResponse(
      List<DomainItem> domains) {}

  // 5.2 GET /api/v1/domains/{baseDomain}/check?subdomain=...
  public record SubdomainCheckResponse(
      String subdomain,
      String baseDomain,
      String fqdn,
      boolean available,
      String reason) {}

  // 5.3 POST /api/v1/registrations/claim
  public record ClaimRequest(
      String subdomain,
      String baseDomain) {}

  public record ClaimResponse(
      String subdomain,
      String baseDomain,
      String fqdn,
      String authToken,
      String recoveryCode,
      String createdAt) {}

  // 5.4 POST /api/v1/registrations/recover
  public record RecoverRequest(
      String subdomain,
      String baseDomain,
      String recoveryCode) {}

  public record RecoverResponse(
      String subdomain,
      String baseDomain,
      String fqdn,
      String authToken,
      String recoveryCode,
      String recoveredAt) {}

  // 6.1 GET /api/v1/registrations/{baseDomain}/{subdomain}
  public record RegistrationStatusResponse(
      String subdomain,
      String baseDomain,
      String fqdn,
      String status,
      String publishedIpv6,
      String publishedIpv4,
      boolean duplicateInstanceWarning) {}

  // 6.2 POST /api/v1/registrations/{baseDomain}/{subdomain}/dns
  public record DnsUpdateRequest(
      String ipFamily,
      String action,
      String targetIp,
      String probeId,
      boolean forceProbe) {}

  public record DnsUpdateResponse(
      String fqdn,
      String publishedIpv6,
      String publishedIpv4,
      boolean route53Changed,
      int ttlSeconds,
      boolean duplicateInstanceWarning) {}

  // 6.3 - 6.5 ACME DNS-01 endpoints
  public record AcmeChallengePutRequest(
      String txtValue) {}

  public record AcmeChallengeStatusResponse(
      String recordName,
      String changeId,
      String syncStatus) {}

  public record AcmeChallengeDeleteResponse(
      boolean deleted) {}
}
