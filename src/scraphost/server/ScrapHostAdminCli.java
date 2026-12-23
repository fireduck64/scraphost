package scraphost.server;

import java.nio.file.Files;
import java.nio.file.Path;
import scraphost.common.CryptoUtil;
import scraphost.server.ServerDatabase.DomainRow;
import scraphost.server.ServerDatabase.RegistrationRow;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.route53.Route53Client;
import software.amazon.awssdk.services.route53.model.HostedZone;
import software.amazon.awssdk.services.route53.model.ListHostedZonesResponse;

/**
 * Operator CLI tool for safe mutations against the ScrapHost SQLite DB + Route 53
 * (so raw `sqlite3 -readonly` can remain strictly for inspection).
 */
public final class ScrapHostAdminCli {
  private ScrapHostAdminCli() {}

  public static void main(String[] args) throws Exception {
    if (args.length == 0) {
      printUsage();
      System.exit(1);
    }

    // Utility command that does not touch the DB: generate an operator master recovery code + hash
    if ("gen-operator-code".equals(args[0])) {
      String code = CryptoUtil.generateRecoveryCode();
      String hash = CryptoUtil.hashRecoveryCode(code);
      System.out.println("Save this Operator Master Recovery Code securely:");
      System.out.println("  Code: " + code);
      System.out.println("Set this hash in SCRAPHOST_OPERATOR_RECOVERY_HASH on scraphost.1209k.com:");
      System.out.println("  Hash: " + hash);
      return;
    }

    // Utility command: sync Porkbun domains -> Route 53 (and optionally local SQLite DB if --db given)
    if ("sync-porkbun-remote".equals(args[0]) || "sync-porkbun".equals(args[0])) {
      String primaryDomain = "scraphost.org";
      String apexIpv4 = null;
      String apexIpv6 = null;
      Path optionalDbPath = null;
      boolean dryRun = false;
      for (int i = 1; i < args.length; i++) {
        switch (args[i]) {
          case "--primary" -> primaryDomain = args[++i];
          case "--apex-ipv4" -> apexIpv4 = args[++i];
          case "--apex-ipv6" -> apexIpv6 = args[++i];
          case "--db" -> optionalDbPath = Path.of(args[++i]);
          case "--dry-run" -> dryRun = true;
          default -> throw new IllegalArgumentException("Unknown flag: " + args[i]);
        }
      }
      String pbKey = System.getenv("PORKBUN_API_KEY");
      String pbSecret = System.getenv("PORKBUN_SECRET_KEY");
      String awsKey = System.getenv("AWS_ACCESS_KEY_ID");
      String awsSecret = System.getenv("AWS_SECRET_ACCESS_KEY");
      PorkbunRoute53Sync syncer = new PorkbunRoute53Sync(pbKey, pbSecret);
      try (Route53Client r53 = PorkbunRoute53Sync.buildRoute53Client(awsKey, awsSecret);
          ServerDatabase localDb =
              (optionalDbPath == null ? null : new ServerDatabase(optionalDbPath))) {
        var synced = syncer.syncAll(r53, primaryDomain, apexIpv4, apexIpv6, localDb, dryRun);
        for (var s : synced) {
          System.out.println(
              "SYNCED_ZONE "
                  + s.domain()
                  + " "
                  + s.route53ZoneId()
                  + " "
                  + (s.primary() ? "PRIMARY" : "SECONDARY"));
        }
      }
      return;
    }

    Path dbPath = Path.of(
        System.getenv().getOrDefault("SCRAPHOST_DB", "/var/lib/scraphost/scraphost.db"));
    boolean mockDns = false;
    int idx = 0;
    while (idx < args.length && args[idx].startsWith("--")) {
      switch (args[idx]) {
        case "--db" -> {
          dbPath = Path.of(args[++idx]);
          idx++;
        }
        case "--mock-dns" -> {
          mockDns = true;
          idx++;
        }
        default -> {
          printUsage();
          System.exit(1);
        }
      }
    }

    if (idx >= args.length) {
      printUsage();
      System.exit(1);
    }

    String cmd = args[idx++];
    try (ServerDatabase db = new ServerDatabase(dbPath)) {
      switch (cmd) {
        case "add-domain" -> {
          if (args.length - idx < 2) {
            throw new IllegalArgumentException(
                "Usage: add-domain <baseDomain> <route53ZoneId> [--primary] [description]");
          }
          String domain = args[idx++];
          String zoneId = args[idx++];
          boolean primary = false;
          String description = "";
          while (idx < args.length) {
            if ("--primary".equals(args[idx])) {
              primary = true;
              idx++;
            } else {
              description = args[idx++];
            }
          }
          db.upsertDomain(domain, zoneId, primary, true, description);
          System.out.println(
              "Upserted domain: " + domain + " (zone=" + zoneId + ", primary=" + primary + ")");
        }
        case "remove-domain" -> {
          if (args.length - idx < 1) {
            throw new IllegalArgumentException("Usage: remove-domain <baseDomain>");
          }
          String domain = args[idx];
          boolean removed = db.removeDomain(domain);
          System.out.println("Removed domain '" + domain + "': " + removed);
        }
        case "list-domains" -> {
          for (DomainRow d : db.listAllDomains()) {
            System.out.printf(
                "%-24s zone=%-22s primary=%-5s claimable=%-5s desc=%s%n",
                d.baseDomain(),
                d.route53ZoneId(),
                d.isPrimary(),
                d.allowNewClaims(),
                d.description() == null ? "" : d.description());
          }
        }
        case "sync-route53-zones" -> {
          String primaryDomain = null;
          String apexIpv4 = null;
          String apexIpv6 = null;
          while (idx < args.length) {
            switch (args[idx]) {
              case "--primary" -> {
                primaryDomain = args[++idx];
                idx++;
              }
              case "--apex-ipv4" -> {
                apexIpv4 = args[++idx];
                idx++;
              }
              case "--apex-ipv6" -> {
                apexIpv6 = args[++idx];
                idx++;
              }
              default -> throw new IllegalArgumentException("Unknown flag: " + args[idx]);
            }
          }
          try (Route53Client r53 = Route53Client.builder().region(Region.AWS_GLOBAL).build();
              AwsRoute53DnsProvider r53Provider = new AwsRoute53DnsProvider(r53)) {
            ListHostedZonesResponse resp = r53.listHostedZones();
            for (HostedZone hz : resp.hostedZones()) {
              if (hz.config() != null && Boolean.TRUE.equals(hz.config().privateZone())) {
                continue;
              }
              String name = hz.name();
              if (name.endsWith(".")) {
                name = name.substring(0, name.length() - 1);
              }
              String zoneId = hz.id().replace("/hostedzone/", "");
              boolean isPrim =
                  primaryDomain != null && primaryDomain.equalsIgnoreCase(name);
              var existing = db.getDomain(name);
              boolean keepPrim = isPrim || existing.map(DomainRow::isPrimary).orElse(false);
              String desc = existing.map(DomainRow::description).orElse("");
              db.upsertDomain(name, zoneId, keepPrim, true, desc);
              if (apexIpv4 != null && !apexIpv4.isBlank()) {
                r53Provider.upsertAddressRecord(zoneId, name, "IPV4", apexIpv4, 300L);
              }
              if (apexIpv6 != null && !apexIpv6.isBlank()) {
                r53Provider.upsertAddressRecord(zoneId, name, "IPV6", apexIpv6, 300L);
              }
              System.out.println("Synced Route 53 zone: " + name + " (" + zoneId + ")");
            }
          }
        }
        case "tombstone" -> {
          if (args.length - idx < 2) {
            throw new IllegalArgumentException("Usage: tombstone <fqdn> <reason>");
          }
          String[] split = splitFqdn(args[idx++]);
          String reason = args[idx];
          RegistrationRow old = db.tombstoneSite(split[0], split[1], reason);
          DnsProvider dns = mockDns ? new InMemoryDnsProvider() : new AwsRoute53DnsProvider();
          if (old.currentIpv6() != null) {
            dns.deleteAddressRecordIfPresent(
                old.route53ZoneId(), old.fqdn(), "IPV6", old.currentIpv6(), 60L);
          }
          if (old.currentIpv4() != null) {
            dns.deleteAddressRecordIfPresent(
                old.route53ZoneId(), old.fqdn(), "IPV4", old.currentIpv4(), 60L);
          }
          System.out.println("Tombstoned " + old.fqdn() + " and deleted Route 53 records.");
        }
        case "unsuspend" -> {
          if (args.length - idx < 2) {
            throw new IllegalArgumentException("Usage: unsuspend <fqdn> <note>");
          }
          String[] split = splitFqdn(args[idx++]);
          String note = args[idx];
          RegistrationRow row = db.unsuspendSite(split[0], split[1], note);
          System.out.println("Unsuspended " + row.fqdn() + ".");
        }
        case "reserve-name" -> {
          if (args.length - idx < 2) {
            throw new IllegalArgumentException(
                "Usage: reserve-name <subdomain> <SYSTEM|PHISHING|OPERATOR> [reason]");
          }
          String sub = args[idx++];
          String cat = args[idx++];
          String reason = (idx < args.length) ? args[idx] : "";
          db.addReservedName(sub, cat, reason);
          System.out.println("Reserved global subdomain: " + sub);
        }
        case "unreserve-name" -> {
          if (args.length - idx < 1) {
            throw new IllegalArgumentException("Usage: unreserve-name <subdomain>");
          }
          String sub = args[idx];
          boolean removed = db.removeReservedName(sub);
          System.out.println("Removed reserved name '" + sub + "': " + removed);
        }
        case "pin-guide" -> {
          if (args.length - idx < 7) {
            throw new IllegalArgumentException(
                "Usage: pin-guide <clientOs> <routerType> <ispAsn> <ispName> <ipv4Status> <ipv6Status> <failureMode> <markdownFile>");
          }
          String clientOs = args[idx++].toUpperCase();
          String routerType = args[idx++];
          String ispAsn = args[idx++];
          String ispName = args[idx++];
          String v4 = args[idx++].toUpperCase();
          String v6 = args[idx++].toUpperCase();
          String fail = args[idx++].toUpperCase();
          Path mdFile = Path.of(args[idx]);
          String markdown = Files.readString(mdFile);
          String cacheKey =
              clientOs
                  + "|"
                  + routerType.toLowerCase()
                  + "|"
                  + ispAsn.toLowerCase()
                  + "|"
                  + v4
                  + "|"
                  + v6
                  + "|"
                  + fail;
          long id =
              db.saveHelpGuide(
                  cacheKey,
                  clientOs,
                  routerType,
                  ispAsn,
                  ispName,
                  v4,
                  v6,
                  fail,
                  markdown,
                  "OPERATOR",
                  null,
                  true);
          System.out.println("Pinned curated guide #" + id + " for key: " + cacheKey);
        }
        default -> {
          printUsage();
          System.exit(1);
        }
      }
    }
  }

  private static String[] splitFqdn(String fqdn) {
    int dot = fqdn.indexOf('.');
    if (dot <= 0 || dot == fqdn.length() - 1) {
      throw new IllegalArgumentException("Expected <subdomain>.<baseDomain>, got: " + fqdn);
    }
    return new String[] {fqdn.substring(0, dot), fqdn.substring(dot + 1)};
  }

  private static void printUsage() {
    System.err.println(
        """
        ScrapHost Admin CLI
        Usage:
          ScrapHostAdmin gen-operator-code
          ScrapHostAdmin [--db <path>] [--mock-dns] add-domain <baseDomain> <route53ZoneId> [--primary] [description]
          ScrapHostAdmin [--db <path>] list-domains
          ScrapHostAdmin [--db <path>] [--mock-dns] tombstone <subdomain.baseDomain> <reason>
          ScrapHostAdmin [--db <path>] unsuspend <subdomain.baseDomain> <note>
          ScrapHostAdmin [--db <path>] reserve-name <subdomain> <SYSTEM|PHISHING|OPERATOR> [reason]
          ScrapHostAdmin [--db <path>] unreserve-name <subdomain>
          ScrapHostAdmin [--db <path>] pin-guide <clientOs> <routerType> <ispAsn> <ispName> <ipv4Status> <ipv6Status> <failureMode> <markdownFile>
        """);
  }
}
