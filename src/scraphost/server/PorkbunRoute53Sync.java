package scraphost.server;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import scraphost.common.JsonUtil;
import scraphost.common.SubdomainValidator;
import scraphost.common.TimeUtil;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.route53.Route53Client;
import software.amazon.awssdk.services.route53.model.CreateHostedZoneRequest;
import software.amazon.awssdk.services.route53.model.CreateHostedZoneResponse;
import software.amazon.awssdk.services.route53.model.GetHostedZoneRequest;
import software.amazon.awssdk.services.route53.model.GetHostedZoneResponse;
import software.amazon.awssdk.services.route53.model.HostedZone;
import software.amazon.awssdk.services.route53.model.ListHostedZonesByNameRequest;
import software.amazon.awssdk.services.route53.model.ListHostedZonesByNameResponse;

/**
 * Idempotently discovers all ACTIVE domains in a Porkbun account, ensures each domain
 * has a public AWS Route 53 Hosted Zone, updates Porkbun's authoritative NS delegation
 * to match Route 53's 4 nameservers, sets apex A/AAAA records pointing to the ScrapHost
 * monolith, and optionally records each domain in a local SQLite ServerDatabase.
 */
public final class PorkbunRoute53Sync {
  private static final String DEFAULT_PORKBUN_BASE = "https://api.porkbun.com/api/json/v3";

  public record SyncedDomain(
      String domain,
      String route53ZoneId,
      List<String> route53NameServers,
      boolean createdZone,
      boolean updatedPorkbunNs,
      boolean primary) {}

  private final String porkbunBaseUrl;
  private final String porkbunApiKey;
  private final String porkbunSecretKey;
  private final HttpClient http;

  public PorkbunRoute53Sync(String porkbunApiKey, String porkbunSecretKey) {
    this(DEFAULT_PORKBUN_BASE, porkbunApiKey, porkbunSecretKey);
  }

  public PorkbunRoute53Sync(
      String porkbunBaseUrl, String porkbunApiKey, String porkbunSecretKey) {
    if (porkbunApiKey == null || porkbunApiKey.isBlank()
        || porkbunSecretKey == null || porkbunSecretKey.isBlank()) {
      throw new IllegalArgumentException("Porkbun API key and secret key are required.");
    }
    this.porkbunBaseUrl =
        porkbunBaseUrl.endsWith("/")
            ? porkbunBaseUrl.substring(0, porkbunBaseUrl.length() - 1)
            : porkbunBaseUrl;
    this.porkbunApiKey = porkbunApiKey.trim();
    this.porkbunSecretKey = porkbunSecretKey.trim();
    this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15)).build();
  }

  public static Route53Client buildRoute53Client(String awsAccessKey, String awsSecretKey) {
    AwsCredentialsProvider provider =
        (awsAccessKey != null && !awsAccessKey.isBlank()
                && awsSecretKey != null && !awsSecretKey.isBlank())
            ? StaticCredentialsProvider.create(
                AwsBasicCredentials.create(awsAccessKey.trim(), awsSecretKey.trim()))
            : DefaultCredentialsProvider.create();
    return Route53Client.builder()
        .region(Region.AWS_GLOBAL)
        .credentialsProvider(provider)
        .build();
  }

  public List<String> listActivePorkbunDomains() throws IOException, InterruptedException {
    Map<String, Object> req = new LinkedHashMap<>();
    req.put("apikey", porkbunApiKey);
    req.put("secretapikey", porkbunSecretKey);
    req.put("start", "0");

    JsonNode root = postPorkbun("/domain/listAll", req);
    return parseActiveDomainsFromListAll(root);
  }

  public static List<String> parseActiveDomainsFromListAll(JsonNode root) {
    List<String> domains = new ArrayList<>();
    JsonNode arr = root.path("domains");
    if (arr.isArray()) {
      for (JsonNode item : arr) {
        String domain = SubdomainValidator.normalizeLabel(item.path("domain").asText(""));
        String status = item.path("status").asText("ACTIVE").trim().toUpperCase(Locale.ROOT);
        if (SubdomainValidator.isValidDomainName(domain) && "ACTIVE".equals(status)) {
          domains.add(domain);
        }
      }
    }
    domains.sort(String::compareTo);
    return domains;
  }

  public List<String> getPorkbunNameservers(String domain)
      throws IOException, InterruptedException {
    Map<String, Object> req =
        Map.of("apikey", porkbunApiKey, "secretapikey", porkbunSecretKey);
    JsonNode root = postPorkbun("/domain/getNs/" + domain, req);
    List<String> ns = new ArrayList<>();
    JsonNode arr = root.path("ns");
    if (arr.isArray()) {
      for (JsonNode n : arr) {
        String s = normalizeNsHost(n.asText(""));
        if (!s.isEmpty()) {
          ns.add(s);
        }
      }
    }
    return ns;
  }

  public void updatePorkbunNameservers(String domain, List<String> nameServers)
      throws IOException, InterruptedException {
    List<String> cleanNs = nameServers.stream().map(PorkbunRoute53Sync::normalizeNsHost).toList();
    Map<String, Object> req = new LinkedHashMap<>();
    req.put("apikey", porkbunApiKey);
    req.put("secretapikey", porkbunSecretKey);
    req.put("ns", cleanNs);
    postPorkbun("/domain/updateNs/" + domain, req);
  }

  public static boolean sameNameserverSet(List<String> a, List<String> b) {
    if (a == null || b == null) {
      return false;
    }
    Set<String> sa = new TreeSet<>();
    for (String s : a) {
      String n = normalizeNsHost(s);
      if (!n.isEmpty()) {
        sa.add(n);
      }
    }
    Set<String> sb = new TreeSet<>();
    for (String s : b) {
      String n = normalizeNsHost(s);
      if (!n.isEmpty()) {
        sb.add(n);
      }
    }
    return !sa.isEmpty() && sa.equals(sb);
  }

  public List<SyncedDomain> syncAll(
      Route53Client r53,
      String primaryDomain,
      String apexIpv4,
      String apexIpv6,
      ServerDatabase optionalLocalDb,
      boolean dryRun)
      throws IOException, InterruptedException {
    List<String> porkbunDomains = listActivePorkbunDomains();
    System.out.println(
        "Found " + porkbunDomains.size() + " active domain(s) in Porkbun: " + porkbunDomains);

    String primaryNorm =
        (primaryDomain == null || primaryDomain.isBlank())
            ? "scraphost.org"
            : SubdomainValidator.normalizeLabel(primaryDomain);

    AwsRoute53DnsProvider r53Records = new AwsRoute53DnsProvider(r53);
    List<SyncedDomain> results = new ArrayList<>();

    for (String domain : porkbunDomains) {
      boolean isPrimary = domain.equalsIgnoreCase(primaryNorm);
      System.out.println("\n--- Provisioning " + domain + (isPrimary ? " (PRIMARY)" : "") + " ---");

      // 1. Find or create Route 53 Hosted Zone
      String dotted = domain + ".";
      ListHostedZonesByNameResponse listResp =
          r53.listHostedZonesByName(
              ListHostedZonesByNameRequest.builder().dnsName(dotted).maxItems("5").build());

      HostedZone matched = null;
      for (HostedZone hz : listResp.hostedZones()) {
        boolean isPrivate = hz.config() != null && Boolean.TRUE.equals(hz.config().privateZone());
        if (!isPrivate && dotted.equalsIgnoreCase(hz.name())) {
          matched = hz;
          break;
        }
      }

      boolean createdZone = false;
      String zoneId;
      List<String> r53Ns;

      if (matched != null) {
        zoneId = matched.id().replace("/hostedzone/", "");
        GetHostedZoneResponse getResp =
            r53.getHostedZone(GetHostedZoneRequest.builder().id(zoneId).build());
        r53Ns =
            getResp.delegationSet().nameServers().stream()
                .map(PorkbunRoute53Sync::normalizeNsHost)
                .toList();
        System.out.println("  Route 53 zone exists: " + zoneId + " -> " + r53Ns);
      } else if (dryRun) {
        System.out.println("  [DRY-RUN] Would create Route 53 Hosted Zone for " + domain);
        results.add(new SyncedDomain(domain, "DRY_RUN", List.of(), true, true, isPrimary));
        continue;
      } else {
        String callerRef = "scraphost-" + domain + "-" + System.currentTimeMillis();
        CreateHostedZoneResponse created =
            r53.createHostedZone(
                CreateHostedZoneRequest.builder()
                    .name(domain)
                    .callerReference(callerRef)
                    .hostedZoneConfig(
                        c -> c.comment("ScrapHost domain pool (" + TimeUtil.todayUtcDate() + ")"))
                    .build());
        createdZone = true;
        zoneId = created.hostedZone().id().replace("/hostedzone/", "");
        r53Ns =
            created.delegationSet().nameServers().stream()
                .map(PorkbunRoute53Sync::normalizeNsHost)
                .toList();
        System.out.println("  Created Route 53 zone: " + zoneId + " -> " + r53Ns);
      }

      // 2. Check & update Porkbun authoritative nameservers
      List<String> currentPorkbunNs = List.of();
      try {
        currentPorkbunNs = getPorkbunNameservers(domain);
      } catch (Exception e) {
        System.out.println("  Note: getNs returned " + e.getMessage() + "; will push NS.");
      }

      boolean updatedNs = false;
      if (sameNameserverSet(currentPorkbunNs, r53Ns)) {
        System.out.println("  Porkbun NS already matches Route 53.");
      } else if (dryRun) {
        System.out.println(
            "  [DRY-RUN] Would update Porkbun NS from " + currentPorkbunNs + " to " + r53Ns);
      } else {
        updatePorkbunNameservers(domain, r53Ns);
        updatedNs = true;
        System.out.println("  Updated Porkbun NS -> " + r53Ns);
      }

      // 3. Upsert apex A / AAAA records (plus v4./v6. single-family records on the primary domain)
      if (!dryRun) {
        if (apexIpv4 != null && !apexIpv4.isBlank()) {
          r53Records.upsertAddressRecord(zoneId, domain, "IPV4", apexIpv4.trim(), 300L);
          if (isPrimary) {
            r53Records.upsertAddressRecord(zoneId, "v4." + domain, "IPV4", apexIpv4.trim(), 300L);
            r53Records.deleteAddressRecordIfPresent(zoneId, "v4." + domain, "IPV6", null, 300L);
          }
        }
        if (apexIpv6 != null && !apexIpv6.isBlank()) {
          r53Records.upsertAddressRecord(zoneId, domain, "IPV6", apexIpv6.trim(), 300L);
          if (isPrimary) {
            r53Records.upsertAddressRecord(zoneId, "v6." + domain, "IPV6", apexIpv6.trim(), 300L);
            r53Records.deleteAddressRecordIfPresent(zoneId, "v6." + domain, "IPV4", null, 300L);
          }
        }
        System.out.println(
            "  Apex records upserted (A="
                + (apexIpv4 == null ? "skip" : apexIpv4)
                + ", AAAA="
                + (apexIpv6 == null ? "skip" : apexIpv6)
                + (isPrimary ? ", plus v4./v6." + domain : "")
                + ")");
      }

      // 4. Upsert into local SQLite DB if provided
      if (!dryRun && optionalLocalDb != null) {
        optionalLocalDb.upsertDomain(domain, zoneId, isPrimary, true, "");
        System.out.println("  Registered in SQLite domains table.");
      }

      results.add(new SyncedDomain(domain, zoneId, r53Ns, createdZone, updatedNs, isPrimary));
      Thread.sleep(350L); // Gentle pacing for Porkbun API rate limits
    }
    return results;
  }

  private JsonNode postPorkbun(String endpointPath, Object payload)
      throws IOException, InterruptedException {
    URI uri = URI.create(porkbunBaseUrl + endpointPath);
    HttpRequest req =
        HttpRequest.newBuilder(uri)
            .timeout(Duration.ofSeconds(20))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(JsonUtil.toJson(payload)))
            .build();
    HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
    JsonNode node = JsonUtil.mapper().readTree(resp.body());
    String status = node.path("status").asText("");
    if (resp.statusCode() != 200 || !"SUCCESS".equalsIgnoreCase(status)) {
      String msg = node.path("message").asText(resp.body());
      throw new IOException(
          "Porkbun API " + endpointPath + " failed (HTTP " + resp.statusCode() + "): " + msg);
    }
    return node;
  }

  private static String normalizeNsHost(String raw) {
    if (raw == null) {
      return "";
    }
    String s = raw.trim().toLowerCase(Locale.ROOT);
    while (s.endsWith(".")) {
      s = s.substring(0, s.length() - 1);
    }
    return s;
  }
}
