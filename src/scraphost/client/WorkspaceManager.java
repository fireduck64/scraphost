package scraphost.client;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import scraphost.common.AtomicFiles;
import scraphost.common.CryptoUtil;
import scraphost.common.JsonUtil;
import scraphost.common.SubdomainValidator;
import scraphost.common.TimeUtil;

/**
 * Manages the single-directory portable ScrapHost workspace ("USB-stick identity"):
 *   <workspace>/
 *     host-config.json
 *     sites/
 *       <fqdn>/
 *         site.json
 *         certs/
 *           fullchain.pem
 *           privkey.pem
 *         content/          <-- Actual web root (strictly jailed)
 */
public final class WorkspaceManager {

  public record HostConfig(
      String serverBaseUrl,
      String v6BaseUrl,
      String v4BaseUrl,
      int httpsPort,
      String acmeDirectoryUrl,
      boolean attemptUpnpIpv4) {
    public static HostConfig defaults() {
      return new HostConfig(
          "https://scraphost.org",
          "https://v6.scraphost.org",
          "https://v4.scraphost.org",
          443,
          "acme://letsencrypt.org",
          true);
    }
  }

  public record SiteConfig(
      String fqdn,
      boolean managedByBroker,
      String subdomain,
      String baseDomain,
      String authToken,
      String adminUsername,
      String adminPasswordHash,
      String inviteTokenHash,
      long quotaBytes,
      String createdAt) {}

  private final Path rootDir;
  private final Path hostConfigPath;
  private final Path sitesDir;
  private volatile HostConfig hostConfig;

  public WorkspaceManager(Path rootDir) throws IOException {
    this.rootDir = rootDir.toAbsolutePath().normalize();
    this.hostConfigPath = this.rootDir.resolve("host-config.json");
    this.sitesDir = this.rootDir.resolve("sites");
    Files.createDirectories(this.sitesDir);
    if (Files.isReadable(this.hostConfigPath)) {
      this.hostConfig = JsonUtil.readFile(this.hostConfigPath, HostConfig.class);
    } else {
      this.hostConfig = HostConfig.defaults();
      JsonUtil.writeFileAtomically(this.hostConfigPath, this.hostConfig);
    }
  }

  public Path rootDir() {
    return rootDir;
  }

  public HostConfig hostConfig() {
    return hostConfig;
  }

  public void saveHostConfig(HostConfig updated) throws IOException {
    JsonUtil.writeFileAtomically(hostConfigPath, updated);
    this.hostConfig = updated;
  }

  public List<SiteConfig> listSites() throws IOException {
    if (!Files.isDirectory(sitesDir)) {
      return List.of();
    }
    List<SiteConfig> list = new ArrayList<>();
    try (var stream = Files.list(sitesDir)) {
      for (Path dir : stream.toList()) {
        Path cfg = dir.resolve("site.json");
        if (Files.isDirectory(dir) && Files.isReadable(cfg)) {
          list.add(JsonUtil.readFile(cfg, SiteConfig.class));
        }
      }
    }
    list.sort(Comparator.comparing(SiteConfig::fqdn));
    return list;
  }

  public Optional<SiteConfig> getSite(String rawFqdn) throws IOException {
    String fqdn = SubdomainValidator.normalizeLabel(rawFqdn);
    if (!SubdomainValidator.isValidDomainName(fqdn)) {
      return Optional.empty();
    }
    Path cfg = siteDir(fqdn).resolve("site.json");
    if (!Files.isReadable(cfg)) {
      return Optional.empty();
    }
    return Optional.of(JsonUtil.readFile(cfg, SiteConfig.class));
  }

  public SiteConfig createOrUpdateBrokerSite(
      String subdomain, String baseDomain, String authToken, long quotaBytes) throws IOException {
    String sub = SubdomainValidator.normalizeLabel(subdomain);
    String dom = SubdomainValidator.normalizeLabel(baseDomain);
    String fqdn = sub + "." + dom;
    Optional<SiteConfig> existing = getSite(fqdn);
    SiteConfig cfg =
        new SiteConfig(
            fqdn,
            true,
            sub,
            dom,
            authToken,
            existing.map(SiteConfig::adminUsername).orElse("admin"),
            existing.map(SiteConfig::adminPasswordHash).orElse(null),
            existing.map(SiteConfig::inviteTokenHash).orElse(null),
            quotaBytes,
            existing.map(SiteConfig::createdAt).orElseGet(TimeUtil::nowUtc));
    persistSiteLayout(cfg);
    return cfg;
  }

  public SiteConfig createCustomDomainSite(String rawFqdn, long quotaBytes) throws IOException {
    String fqdn = SubdomainValidator.normalizeLabel(rawFqdn);
    if (!SubdomainValidator.isValidDomainName(fqdn)) {
      throw new IllegalArgumentException("Invalid domain name: " + rawFqdn);
    }
    SiteConfig cfg =
        new SiteConfig(
            fqdn,
            false,
            null,
            null,
            null,
            "admin",
            null,
            null,
            quotaBytes,
            TimeUtil.nowUtc());
    persistSiteLayout(cfg);
    return cfg;
  }

  private void persistSiteLayout(SiteConfig cfg) throws IOException {
    Path dir = siteDir(cfg.fqdn());
    Files.createDirectories(dir.resolve("certs"));
    Files.createDirectories(dir.resolve("content"));
    JsonUtil.writeFileAtomically(dir.resolve("site.json"), cfg);
  }

  /**
   * Generates a fresh one-time invite token for a remote creative friend to set their
   * /_admin password at https://<fqdn>/_admin/claim?token=<token>.
   */
  public String issueFriendInviteToken(String fqdn) throws IOException {
    SiteConfig existing =
        getSite(fqdn)
            .orElseThrow(() -> new IllegalArgumentException("Unknown site: " + fqdn));
    String plainToken = CryptoUtil.generateInviteToken();
    SiteConfig updated =
        new SiteConfig(
            existing.fqdn(),
            existing.managedByBroker(),
            existing.subdomain(),
            existing.baseDomain(),
            existing.authToken(),
            existing.adminUsername(),
            existing.adminPasswordHash(),
            CryptoUtil.hashAuthToken(plainToken),
            existing.quotaBytes(),
            existing.createdAt());
    JsonUtil.writeFileAtomically(siteDir(existing.fqdn()).resolve("site.json"), updated);
    return plainToken;
  }

  public boolean redeemInviteAndSetPassword(
      String fqdn, String inviteToken, String username, String newPassword) throws IOException {
    Optional<SiteConfig> opt = getSite(fqdn);
    if (opt.isEmpty()) {
      return false;
    }
    SiteConfig site = opt.get();
    if (site.inviteTokenHash() == null
        || !CryptoUtil.verifyAuthToken(inviteToken, site.inviteTokenHash())) {
      return false;
    }
    String cleanUser =
        (username == null || username.isBlank()) ? site.adminUsername() : username.trim();
    SiteConfig updated =
        new SiteConfig(
            site.fqdn(),
            site.managedByBroker(),
            site.subdomain(),
            site.baseDomain(),
            site.authToken(),
            cleanUser,
            CryptoUtil.hashPassword(newPassword),
            null, // consume one-time invite token!
            site.quotaBytes(),
            site.createdAt());
    JsonUtil.writeFileAtomically(siteDir(site.fqdn()).resolve("site.json"), updated);
    return true;
  }

  public void setSiteAdminPassword(String fqdn, String username, String password)
      throws IOException {
    SiteConfig site =
        getSite(fqdn)
            .orElseThrow(() -> new IllegalArgumentException("Unknown site: " + fqdn));
    String cleanUser =
        (username == null || username.isBlank()) ? site.adminUsername() : username.trim();
    SiteConfig updated =
        new SiteConfig(
            site.fqdn(),
            site.managedByBroker(),
            site.subdomain(),
            site.baseDomain(),
            site.authToken(),
            cleanUser,
            CryptoUtil.hashPassword(password),
            null,
            site.quotaBytes(),
            site.createdAt());
    JsonUtil.writeFileAtomically(siteDir(site.fqdn()).resolve("site.json"), updated);
  }

  public Path siteDir(String fqdn) {
    String norm = SubdomainValidator.normalizeLabel(fqdn);
    Path dir = sitesDir.resolve(norm).normalize();
    if (!dir.startsWith(sitesDir)) {
      throw new SecurityException("Invalid site name: " + fqdn);
    }
    return dir;
  }

  public Path certsDir(String fqdn) {
    return siteDir(fqdn).resolve("certs");
  }

  public Path contentDir(String fqdn) {
    return siteDir(fqdn).resolve("content");
  }

  /**
   * Resolves a relative path strictly jailed inside sites/<fqdn>/content/.
   * Rejects `..` escapes, null bytes, and symlinks pointing outside content/.
   */
  public Path resolveJailedContentPath(String fqdn, String relativePath) throws IOException {
    Path contentRoot = contentDir(fqdn);
    if (!Files.isDirectory(contentRoot)) {
      throw new SecurityException("Site content directory does not exist: " + fqdn);
    }
    Path realRoot = contentRoot.toRealPath();

    String rel = (relativePath == null) ? "" : relativePath.trim();
    if (rel.indexOf('\0') >= 0 || rel.indexOf('\\') >= 0) {
      throw new SecurityException("Illegal character in path");
    }
    while (rel.startsWith("/")) {
      rel = rel.substring(1);
    }

    Path candidate = realRoot.resolve(rel).normalize();
    if (!candidate.startsWith(realRoot)) {
      throw new SecurityException("Path traversal blocked: " + relativePath);
    }

    // Verify no symlink along the existing prefix escapes outside realRoot
    Path check = candidate;
    while (check != null && !check.equals(realRoot)) {
      if (Files.exists(check, LinkOption.NOFOLLOW_LINKS)) {
        if (Files.isSymbolicLink(check)) {
          Path target = check.toRealPath();
          if (!target.startsWith(realRoot)) {
            throw new SecurityException("Symlink escape blocked: " + relativePath);
          }
        }
      }
      check = check.getParent();
    }
    return candidate;
  }

  public long computeSiteContentBytes(String fqdn) throws IOException {
    Path root = contentDir(fqdn);
    if (!Files.isDirectory(root)) {
      return 0L;
    }
    long total = 0L;
    try (var walk = Files.walk(root)) {
      for (Path p : walk.toList()) {
        if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)
            && !p.getFileName().toString().contains(".tmp-")) {
          total += Files.size(p);
        }
      }
    }
    return total;
  }

  public long remainingQuotaBytes(SiteConfig site) throws IOException {
    if (site.quotaBytes() <= 0) {
      return 0L; // 0 = unlimited in AtomicFiles.writeStream
    }
    long used = computeSiteContentBytes(site.fqdn());
    long rem = site.quotaBytes() - used;
    if (rem <= 0) {
      throw new AtomicFiles.QuotaExceededException(
          "Site disk quota (" + site.quotaBytes() + " bytes) is full.");
    }
    return rem;
  }
}
