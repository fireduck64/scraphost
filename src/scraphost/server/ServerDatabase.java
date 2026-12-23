package scraphost.server;

import java.io.IOException;
import java.io.InputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import scraphost.common.ApiModels.ClaimResponse;
import scraphost.common.ApiModels.ClientTelemetry;
import scraphost.common.ApiModels.DomainItem;
import scraphost.common.ApiModels.RecoverResponse;
import scraphost.common.ApiModels.SubdomainCheckResponse;
import scraphost.common.CryptoUtil;
import scraphost.common.IpUtil;
import scraphost.common.SubdomainValidator;
import scraphost.common.TimeUtil;

/**
 * SQLite persistence layer for the ScrapHost server monolith.
 * Uses WAL mode so interactive `sqlite3 -readonly` queries run concurrently without locking.
 */
public final class ServerDatabase implements AutoCloseable {
  private static final List<String> DEFAULT_SYSTEM_RESERVED =
      List.of(
          "www", "abuse", "mail", "smtp", "imap", "pop", "pop3", "ftp", "sftp",
          "admin", "administrator", "api", "v4", "v6", "ns", "ns1", "ns2", "ns3", "ns4",
          "dns", "security", "postmaster", "hostmaster", "webmaster", "root", "status",
          "autoconfig", "autodiscover", "mta-sts", "localhost", "download", "downloads",
          "help", "docs", "blog", "cdn", "static", "assets");

  private static final List<String> DEFAULT_PHISHING_RESERVED =
      List.of(
          "login", "signin", "sign-in", "auth", "oauth", "sso", "secure", "verify",
          "verification", "account", "accounts", "billing", "payment", "payments",
          "support", "helpdesk", "password", "reset", "wallet", "crypto", "bank",
          "banking", "paypal", "apple", "icloud", "microsoft", "office365", "google",
          "gmail", "amazon", "aws", "chase", "wellsfargo", "citibank", "coinbase",
          "binance", "stripe", "netflix", "steam", "discord");

  private static final List<String> DEFAULT_OPERATOR_RESERVED =
      List.of("scraphost", "fireduck", "crabshack", "thunk", "wisp", "stuffleupagus");

  public record DomainRow(
      String baseDomain,
      String route53ZoneId,
      boolean isPrimary,
      boolean allowNewClaims,
      String description,
      String createdAt) {}

  public record RegistrationRow(
      long registrationId,
      String subdomain,
      String baseDomain,
      String route53ZoneId,
      String status,
      String statusReason,
      String authTokenHash,
      String recoveryCodeHash,
      boolean claimedViaReservedOverride,
      String currentIpv6,
      String currentIpv4,
      String lastBootId,
      String createdAt,
      String updatedAt,
      String lastSeenAt) {
    public String fqdn() {
      return subdomain + "." + baseDomain;
    }
  }

  public record HelpGuideRow(
      long guideId,
      String cacheKey,
      String clientOs,
      String routerType,
      String ispAsn,
      String ispName,
      String ipv4Status,
      String ipv6Status,
      String portFailureMode,
      String guideMarkdown,
      String source,
      String modelName,
      boolean isPinned,
      int hitCount) {}

  public record DnsMutationOutcome(
      String publishedIpv6,
      String publishedIpv4,
      boolean duplicateInstanceWarning) {}

  private final String jdbcUrl;
  private final Object writeLock = new Object();

  static {
    try {
      Class.forName("org.sqlite.JDBC");
    } catch (ClassNotFoundException e) {
      throw new IllegalStateException("SQLite JDBC driver missing", e);
    }
  }

  public ServerDatabase(Path dbFile) {
    try {
      Path parent = dbFile.toAbsolutePath().getParent();
      if (parent != null) {
        Files.createDirectories(parent);
      }
    } catch (IOException e) {
      throw new IllegalStateException("Failed to create DB directory for " + dbFile, e);
    }
    this.jdbcUrl = "jdbc:sqlite:" + dbFile.toAbsolutePath();
    initializeSchemaAndDefaults();
  }

  private Connection openConnection() throws SQLException {
    Connection conn = DriverManager.getConnection(jdbcUrl);
    try (Statement st = conn.createStatement()) {
      st.execute("PRAGMA foreign_keys = ON;");
      st.execute("PRAGMA busy_timeout = 5000;");
    }
    return conn;
  }

  private void initializeSchemaAndDefaults() {
    synchronized (writeLock) {
      String schemaSql = loadSchemaResource();
      try (Connection conn = openConnection()) {
        try (Statement st = conn.createStatement()) {
          st.execute("PRAGMA journal_mode = WAL;");
          st.execute("PRAGMA synchronous = NORMAL;");
          for (String rawStmt : splitSqlStatements(schemaSql)) {
            st.execute(rawStmt);
          }
        }
        seedDefaultReservedNames(conn);
      } catch (SQLException e) {
        throw new IllegalStateException("Failed to initialize SQLite schema", e);
      }
    }
  }

  private void seedDefaultReservedNames(Connection conn) throws SQLException {
    String now = TimeUtil.nowUtc();
    conn.setAutoCommit(false);
    try (PreparedStatement ps =
        conn.prepareStatement(
            "INSERT OR IGNORE INTO reserved_names (subdomain, category, reason, created_at)"
                + " VALUES (?, ?, ?, ?)")) {
      for (String s : DEFAULT_SYSTEM_RESERVED) {
        ps.setString(1, s);
        ps.setString(2, "SYSTEM");
        ps.setString(3, "Standard infrastructure subdomain");
        ps.setString(4, now);
        ps.addBatch();
      }
      for (String s : DEFAULT_PHISHING_RESERVED) {
        ps.setString(1, s);
        ps.setString(2, "PHISHING");
        ps.setString(3, "Common phishing / brand keyword");
        ps.setString(4, now);
        ps.addBatch();
      }
      for (String s : DEFAULT_OPERATOR_RESERVED) {
        ps.setString(1, s);
        ps.setString(2, "OPERATOR");
        ps.setString(3, "Project / operator reserved handle");
        ps.setString(4, now);
        ps.addBatch();
      }
      ps.executeBatch();
      conn.commit();
    } catch (SQLException e) {
      conn.rollback();
      throw e;
    } finally {
      conn.setAutoCommit(true);
    }
  }

  private static String loadSchemaResource() {
    try (InputStream in = ServerDatabase.class.getResourceAsStream("/createtables.sql")) {
      if (in != null) {
        return new String(in.readAllBytes(), StandardCharsets.UTF_8);
      }
    } catch (IOException e) {
      throw new IllegalStateException("Failed reading /createtables.sql resource", e);
    }
    Path fallback = Path.of("createtables.sql");
    if (Files.isReadable(fallback)) {
      try {
        return Files.readString(fallback, StandardCharsets.UTF_8);
      } catch (IOException e) {
        throw new IllegalStateException("Failed reading createtables.sql", e);
      }
    }
    throw new IllegalStateException("createtables.sql not found on classpath or working dir");
  }

  private static List<String> splitSqlStatements(String sql) {
    StringBuilder cleaned = new StringBuilder();
    for (String line : sql.split("\n")) {
      String trimmed = line.trim();
      if (trimmed.startsWith("--") || trimmed.isEmpty()) {
        continue;
      }
      int commentIdx = line.indexOf("--");
      if (commentIdx >= 0) {
        cleaned.append(line, 0, commentIdx).append('\n');
      } else {
        cleaned.append(line).append('\n');
      }
    }
    List<String> out = new ArrayList<>();
    for (String part : cleaned.toString().split(";")) {
      String s = part.trim();
      if (!s.isEmpty()) {
        out.add(s);
      }
    }
    return out;
  }

  // -------------------------------------------------------------------------
  // Domain Management
  // -------------------------------------------------------------------------

  public void upsertDomain(
      String baseDomain,
      String route53ZoneId,
      boolean isPrimary,
      boolean allowNewClaims,
      String description) {
    String domain = SubdomainValidator.normalizeLabel(baseDomain);
    if (!SubdomainValidator.isValidDomainName(domain)) {
      throw new IllegalArgumentException("Invalid base domain: " + baseDomain);
    }
    synchronized (writeLock) {
      try (Connection conn = openConnection()) {
        conn.setAutoCommit(false);
        try {
          if (isPrimary) {
            try (PreparedStatement clearPrimary =
                conn.prepareStatement("UPDATE domains SET is_primary = 0 WHERE is_primary = 1")) {
              clearPrimary.executeUpdate();
            }
          }
          try (PreparedStatement ps =
              conn.prepareStatement(
                  "INSERT INTO domains (base_domain, route53_zone_id, is_primary, allow_new_claims, description, created_at)"
                      + " VALUES (?, ?, ?, ?, ?, ?)"
                      + " ON CONFLICT(base_domain) DO UPDATE SET"
                      + " route53_zone_id = excluded.route53_zone_id,"
                      + " is_primary = excluded.is_primary,"
                      + " allow_new_claims = excluded.allow_new_claims,"
                      + " description = excluded.description")) {
            ps.setString(1, domain);
            ps.setString(2, route53ZoneId.trim());
            ps.setInt(3, isPrimary ? 1 : 0);
            ps.setInt(4, allowNewClaims ? 1 : 0);
            ps.setString(5, description);
            ps.setString(6, TimeUtil.nowUtc());
            ps.executeUpdate();
          }
          conn.commit();
        } catch (SQLException e) {
          conn.rollback();
          throw e;
        }
      } catch (SQLException e) {
        throw new IllegalStateException("upsertDomain failed", e);
      }
    }
  }

  public List<DomainItem> listClaimableDomains() {
    List<DomainItem> items = new ArrayList<>();
    try (Connection conn = openConnection();
        PreparedStatement ps =
            conn.prepareStatement(
                "SELECT base_domain, is_primary, description FROM domains"
                    + " WHERE allow_new_claims = 1"
                    + " ORDER BY is_primary DESC, base_domain ASC");
        ResultSet rs = ps.executeQuery()) {
      while (rs.next()) {
        items.add(
            new DomainItem(
                rs.getString("base_domain"),
                rs.getInt("is_primary") != 0,
                rs.getString("description")));
      }
    } catch (SQLException e) {
      throw new IllegalStateException("listClaimableDomains failed", e);
    }
    return items;
  }

  public List<DomainRow> listAllDomains() {
    List<DomainRow> rows = new ArrayList<>();
    try (Connection conn = openConnection();
        PreparedStatement ps =
            conn.prepareStatement(
                "SELECT base_domain, route53_zone_id, is_primary, allow_new_claims, description, created_at"
                    + " FROM domains ORDER BY is_primary DESC, base_domain ASC");
        ResultSet rs = ps.executeQuery()) {
      while (rs.next()) {
        rows.add(
            new DomainRow(
                rs.getString("base_domain"),
                rs.getString("route53_zone_id"),
                rs.getInt("is_primary") != 0,
                rs.getInt("allow_new_claims") != 0,
                rs.getString("description"),
                rs.getString("created_at")));
      }
    } catch (SQLException e) {
      throw new IllegalStateException("listAllDomains failed", e);
    }
    return rows;
  }

  public Optional<DomainRow> getDomain(String baseDomain) {
    String norm = SubdomainValidator.normalizeLabel(baseDomain);
    try (Connection conn = openConnection();
        PreparedStatement ps =
            conn.prepareStatement(
                "SELECT base_domain, route53_zone_id, is_primary, allow_new_claims, description, created_at"
                    + " FROM domains WHERE base_domain = ?")) {
      ps.setString(1, norm);
      try (ResultSet rs = ps.executeQuery()) {
        if (rs.next()) {
          return Optional.of(
              new DomainRow(
                  rs.getString("base_domain"),
                  rs.getString("route53_zone_id"),
                  rs.getInt("is_primary") != 0,
                  rs.getInt("allow_new_claims") != 0,
                  rs.getString("description"),
                  rs.getString("created_at")));
        }
      }
    } catch (SQLException e) {
      throw new IllegalStateException("getDomain failed", e);
    }
    return Optional.empty();
  }

  public boolean removeDomain(String baseDomain) {
    String norm = SubdomainValidator.normalizeLabel(baseDomain);
    synchronized (writeLock) {
      try (Connection conn = openConnection();
          PreparedStatement ps =
              conn.prepareStatement("DELETE FROM domains WHERE base_domain = ?")) {
        ps.setString(1, norm);
        return ps.executeUpdate() > 0;
      } catch (SQLException e) {
        throw new IllegalStateException(
            "Cannot remove domain '" + norm + "' (registrations may reference it)", e);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Reserved Names
  // -------------------------------------------------------------------------

  public boolean isReservedName(String subdomain) {
    String norm = SubdomainValidator.normalizeLabel(subdomain);
    try (Connection conn = openConnection();
        PreparedStatement ps =
            conn.prepareStatement("SELECT 1 FROM reserved_names WHERE subdomain = ?")) {
      ps.setString(1, norm);
      try (ResultSet rs = ps.executeQuery()) {
        return rs.next();
      }
    } catch (SQLException e) {
      throw new IllegalStateException("isReservedName failed", e);
    }
  }

  public void addReservedName(String subdomain, String category, String reason) {
    String norm = SubdomainValidator.normalizeLabel(subdomain);
    if (!SubdomainValidator.isValidSubdomainLabel(norm)) {
      throw new IllegalArgumentException("Invalid subdomain label: " + subdomain);
    }
    synchronized (writeLock) {
      try (Connection conn = openConnection();
          PreparedStatement ps =
              conn.prepareStatement(
                  "INSERT INTO reserved_names (subdomain, category, reason, created_at)"
                      + " VALUES (?, ?, ?, ?)"
                      + " ON CONFLICT(subdomain) DO UPDATE SET"
                      + " category = excluded.category, reason = excluded.reason")) {
        ps.setString(1, norm);
        ps.setString(2, category.toUpperCase(Locale.ROOT));
        ps.setString(3, reason);
        ps.setString(4, TimeUtil.nowUtc());
        ps.executeUpdate();
      } catch (SQLException e) {
        throw new IllegalStateException("addReservedName failed", e);
      }
    }
  }

  public boolean removeReservedName(String subdomain) {
    String norm = SubdomainValidator.normalizeLabel(subdomain);
    synchronized (writeLock) {
      try (Connection conn = openConnection();
          PreparedStatement ps =
              conn.prepareStatement("DELETE FROM reserved_names WHERE subdomain = ?")) {
        ps.setString(1, norm);
        return ps.executeUpdate() > 0;
      } catch (SQLException e) {
        throw new IllegalStateException("removeReservedName failed", e);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Availability, Claim, Recover & Tombstone
  // -------------------------------------------------------------------------

  public SubdomainCheckResponse checkAvailability(String rawSubdomain, String rawBaseDomain) {
    String sub = SubdomainValidator.normalizeLabel(rawSubdomain);
    String domain = SubdomainValidator.normalizeLabel(rawBaseDomain);
    String fqdn = sub + "." + domain;

    if (!SubdomainValidator.isValidSubdomainLabel(sub)) {
      return new SubdomainCheckResponse(sub, domain, fqdn, false, "INVALID_SUBDOMAIN");
    }
    Optional<DomainRow> domOpt = getDomain(domain);
    if (domOpt.isEmpty() || !domOpt.get().allowNewClaims()) {
      return new SubdomainCheckResponse(sub, domain, fqdn, false, "DOMAIN_CLOSED");
    }
    if (isReservedName(sub)) {
      return new SubdomainCheckResponse(sub, domain, fqdn, false, "RESERVED_SUBDOMAIN");
    }
    if (findRegistration(sub, domain).isPresent()) {
      return new SubdomainCheckResponse(sub, domain, fqdn, false, "ALREADY_TAKEN");
    }
    return new SubdomainCheckResponse(sub, domain, fqdn, true, null);
  }

  public ClaimResponse claimSubdomain(
      String rawSubdomain,
      String rawBaseDomain,
      String callerIp,
      ClientTelemetry telemetry) {
    String sub = SubdomainValidator.normalizeLabel(rawSubdomain);
    String domain = SubdomainValidator.normalizeLabel(rawBaseDomain);
    if (!SubdomainValidator.isValidSubdomainLabel(sub)) {
      throw new ApiException(
          400, "INVALID_SUBDOMAIN", "Invalid subdomain label: '" + rawSubdomain + "'");
    }
    synchronized (writeLock) {
      try (Connection conn = openConnection()) {
        conn.setAutoCommit(false);
        try {
          DomainRow dom =
              queryDomainInTx(conn, domain)
                  .orElseThrow(
                      () ->
                          new ApiException(
                              400, "DOMAIN_CLOSED", "Domain is not available: " + domain));
          if (!dom.allowNewClaims()) {
            throw new ApiException(
                403, "DOMAIN_CLOSED", "Domain is closed to new registrations: " + domain);
          }
          if (queryIsReservedInTx(conn, sub)) {
            throw new ApiException(
                403,
                "RESERVED_SUBDOMAIN",
                "The name '" + sub + "' is reserved across all domains.");
          }
          if (queryRegistrationInTx(conn, sub, domain).isPresent()) {
            throw new ApiException(
                409, "ALREADY_TAKEN", sub + "." + domain + " is already registered.");
          }

          String authToken = CryptoUtil.generateAuthToken();
          String recoveryCode = CryptoUtil.generateRecoveryCode();
          String now = TimeUtil.nowUtc();

          long regId =
              insertRegistrationInTx(
                  conn,
                  sub,
                  domain,
                  CryptoUtil.hashAuthToken(authToken),
                  CryptoUtil.hashRecoveryCode(recoveryCode),
                  false,
                  telemetry,
                  now);

          insertHistoryInTx(
              conn,
              regId,
              sub,
              domain,
              "CLAIMED",
              callerIp,
              null,
              null,
              null,
              null,
              telemetry,
              "Subdomain claimed",
              now);

          conn.commit();
          return new ClaimResponse(
              sub, domain, sub + "." + domain, authToken, recoveryCode, now);
        } catch (RuntimeException | SQLException e) {
          conn.rollback();
          throw e;
        }
      } catch (SQLException e) {
        throw new IllegalStateException("claimSubdomain failed", e);
      }
    }
  }

  /**
   * Handles both normal recovery of an existing (subdomain, baseDomain) using its site
   * recovery code, AND initial claim/recovery of global reserved names when the server's
   * operatorMasterRecoveryCodeHash matches.
   */
  public RecoverResponse recoverSubdomain(
      String rawSubdomain,
      String rawBaseDomain,
      String providedRecoveryCode,
      String operatorMasterRecoveryCodeHash,
      String callerIp,
      ClientTelemetry telemetry) {
    String sub = SubdomainValidator.normalizeLabel(rawSubdomain);
    String domain = SubdomainValidator.normalizeLabel(rawBaseDomain);
    if (!SubdomainValidator.isValidSubdomainLabel(sub)) {
      throw new ApiException(
          400, "INVALID_SUBDOMAIN", "Invalid subdomain label: '" + rawSubdomain + "'");
    }
    if (providedRecoveryCode == null || providedRecoveryCode.isBlank()) {
      throw new ApiException(401, "UNAUTHORIZED", "Recovery code is required.");
    }

    boolean matchesOperatorMaster =
        operatorMasterRecoveryCodeHash != null
            && !operatorMasterRecoveryCodeHash.isBlank()
            && CryptoUtil.verifyRecoveryCode(providedRecoveryCode, operatorMasterRecoveryCodeHash);

    synchronized (writeLock) {
      try (Connection conn = openConnection()) {
        conn.setAutoCommit(false);
        try {
          queryDomainInTx(conn, domain)
              .orElseThrow(
                  () ->
                      new ApiException(
                          400, "DOMAIN_CLOSED", "Unknown domain: " + domain));

          Optional<RegistrationRow> existingOpt = queryRegistrationInTx(conn, sub, domain);
          String now = TimeUtil.nowUtc();

          if (existingOpt.isPresent()) {
            RegistrationRow existing = existingOpt.get();
            if ("TOMBSTONED".equals(existing.status())) {
              throw new ApiException(
                  403, "TOMBSTONED", existing.fqdn() + " has been suspended.");
            }
            boolean matchesSiteRecovery =
                CryptoUtil.verifyRecoveryCode(providedRecoveryCode, existing.recoveryCodeHash());
            if (!matchesSiteRecovery && !matchesOperatorMaster) {
              throw new ApiException(401, "UNAUTHORIZED", "Invalid recovery code.");
            }

            String newAuthToken = CryptoUtil.generateAuthToken();
            String newRecoveryCode = CryptoUtil.generateRecoveryCode();
            try (PreparedStatement ps =
                conn.prepareStatement(
                    "UPDATE registrations SET"
                        + " auth_token_hash = ?, recovery_code_hash = ?,"
                        + " last_boot_id = ?, last_client_version = ?, last_client_build = ?, last_client_os = ?,"
                        + " updated_at = ?, last_seen_at = ?"
                        + " WHERE registration_id = ?")) {
              ps.setString(1, CryptoUtil.hashAuthToken(newAuthToken));
              ps.setString(2, CryptoUtil.hashRecoveryCode(newRecoveryCode));
              ps.setString(3, telemetry.bootId());
              ps.setString(4, telemetry.version());
              ps.setString(5, telemetry.build());
              ps.setString(6, telemetry.os());
              ps.setString(7, now);
              ps.setString(8, now);
              ps.setLong(9, existing.registrationId());
              ps.executeUpdate();
            }

            insertHistoryInTx(
                conn,
                existing.registrationId(),
                sub,
                domain,
                "RECOVERED",
                callerIp,
                existing.currentIpv6(),
                existing.currentIpv6(),
                existing.currentIpv4(),
                existing.currentIpv4(),
                telemetry,
                matchesOperatorMaster
                    ? "Credentials rotated via operator master recovery code"
                    : "Credentials rotated via site recovery code",
                now);

            conn.commit();
            return new RecoverResponse(
                sub, domain, existing.fqdn(), newAuthToken, newRecoveryCode, now);
          } else {
            // Registration doesn't exist yet: allow operator master recovery code to claim reserved names!
            boolean reserved = queryIsReservedInTx(conn, sub);
            if (!reserved || !matchesOperatorMaster) {
              throw new ApiException(
                  401, "UNAUTHORIZED", "Unknown site or invalid recovery code.");
            }

            String newAuthToken = CryptoUtil.generateAuthToken();
            String newRecoveryCode = CryptoUtil.generateRecoveryCode();
            long regId =
                insertRegistrationInTx(
                    conn,
                    sub,
                    domain,
                    CryptoUtil.hashAuthToken(newAuthToken),
                    CryptoUtil.hashRecoveryCode(newRecoveryCode),
                    true,
                    telemetry,
                    now);

            insertHistoryInTx(
                conn,
                regId,
                sub,
                domain,
                "CLAIMED",
                callerIp,
                null,
                null,
                null,
                null,
                telemetry,
                "Reserved name claimed via operator master recovery code",
                now);

            conn.commit();
            return new RecoverResponse(
                sub, domain, sub + "." + domain, newAuthToken, newRecoveryCode, now);
          }
        } catch (RuntimeException | SQLException e) {
          conn.rollback();
          throw e;
        }
      } catch (SQLException e) {
        throw new IllegalStateException("recoverSubdomain failed", e);
      }
    }
  }

  public RegistrationRow authenticateSite(
      String rawSubdomain, String rawBaseDomain, String bearerToken) {
    String sub = SubdomainValidator.normalizeLabel(rawSubdomain);
    String domain = SubdomainValidator.normalizeLabel(rawBaseDomain);
    RegistrationRow row =
        findRegistration(sub, domain)
            .orElseThrow(
                () -> new ApiException(401, "UNAUTHORIZED", "Unknown registration."));
    if ("TOMBSTONED".equals(row.status())) {
      throw new ApiException(403, "TOMBSTONED", row.fqdn() + " has been suspended.");
    }
    if (!CryptoUtil.verifyAuthToken(bearerToken, row.authTokenHash())) {
      throw new ApiException(401, "UNAUTHORIZED", "Invalid site auth token.");
    }
    return row;
  }

  public Optional<RegistrationRow> findRegistration(String rawSubdomain, String rawBaseDomain) {
    String sub = SubdomainValidator.normalizeLabel(rawSubdomain);
    String domain = SubdomainValidator.normalizeLabel(rawBaseDomain);
    try (Connection conn = openConnection()) {
      return queryRegistrationInTx(conn, sub, domain);
    } catch (SQLException e) {
      throw new IllegalStateException("findRegistration failed", e);
    }
  }

  public DnsMutationOutcome recordDnsState(
      long registrationId,
      String ipFamily,
      String newIpOrNull,
      boolean route53Changed,
      String callerIp,
      ClientTelemetry telemetry,
      String detail) {
    synchronized (writeLock) {
      try (Connection conn = openConnection()) {
        conn.setAutoCommit(false);
        try {
          RegistrationRow row =
              queryRegistrationByIdInTx(conn, registrationId)
                  .orElseThrow(() -> new IllegalStateException("Missing registration " + registrationId));

          String now = TimeUtil.nowUtc();
          boolean isV6 = "IPV6".equalsIgnoreCase(ipFamily);
          String updatedV6 = isV6 ? newIpOrNull : row.currentIpv6();
          String updatedV4 = isV6 ? row.currentIpv4() : newIpOrNull;

          boolean bootIdChanged =
              telemetry.bootId() != null
                  && row.lastBootId() != null
                  && !telemetry.bootId().equals(row.lastBootId());

          try (PreparedStatement ps =
              conn.prepareStatement(
                  "UPDATE registrations SET"
                      + " current_ipv6 = ?, current_ipv4 = ?,"
                      + " ipv6_updated_at = CASE WHEN ? THEN ? ELSE ipv6_updated_at END,"
                      + " ipv4_updated_at = CASE WHEN ? THEN ? ELSE ipv4_updated_at END,"
                      + " last_boot_id = COALESCE(?, last_boot_id),"
                      + " last_client_version = COALESCE(?, last_client_version),"
                      + " last_client_build = COALESCE(?, last_client_build),"
                      + " last_client_os = COALESCE(?, last_client_os),"
                      + " updated_at = CASE WHEN ? THEN ? ELSE updated_at END,"
                      + " last_seen_at = ?"
                      + " WHERE registration_id = ?")) {
            ps.setString(1, updatedV6);
            ps.setString(2, updatedV4);
            ps.setInt(3, (isV6 && route53Changed) ? 1 : 0);
            ps.setString(4, now);
            ps.setInt(5, (!isV6 && route53Changed) ? 1 : 0);
            ps.setString(6, now);
            ps.setString(7, telemetry.bootId());
            ps.setString(8, telemetry.version());
            ps.setString(9, telemetry.build());
            ps.setString(10, telemetry.os());
            ps.setInt(11, route53Changed ? 1 : 0);
            ps.setString(12, now);
            ps.setString(13, now);
            ps.setLong(14, registrationId);
            ps.executeUpdate();
          }

          if (route53Changed || bootIdChanged) {
            String eventType;
            if (route53Changed) {
              if (isV6) {
                eventType = (newIpOrNull == null) ? "IPV6_CLEARED" : "IPV6_PUBLISHED";
              } else {
                eventType = (newIpOrNull == null) ? "IPV4_CLEARED" : "IPV4_PUBLISHED";
              }
            } else {
              eventType = "BOOT_ID_CHANGED";
            }
            insertHistoryInTx(
                conn,
                registrationId,
                row.subdomain(),
                row.baseDomain(),
                eventType,
                callerIp,
                row.currentIpv6(),
                updatedV6,
                row.currentIpv4(),
                updatedV4,
                telemetry,
                detail,
                now);
          }

          boolean duplicateWarning = hasRecentAlternatingBootIdsInTx(conn, registrationId);
          conn.commit();
          return new DnsMutationOutcome(updatedV6, updatedV4, duplicateWarning);
        } catch (RuntimeException | SQLException e) {
          conn.rollback();
          throw e;
        }
      } catch (SQLException e) {
        throw new IllegalStateException("recordDnsState failed", e);
      }
    }
  }

  public void appendRegistrationEvent(
      RegistrationRow row,
      String eventType,
      String callerIp,
      ClientTelemetry telemetry,
      String detail) {
    synchronized (writeLock) {
      try (Connection conn = openConnection()) {
        insertHistoryInTx(
            conn,
            row.registrationId(),
            row.subdomain(),
            row.baseDomain(),
            eventType,
            callerIp,
            row.currentIpv6(),
            row.currentIpv6(),
            row.currentIpv4(),
            row.currentIpv4(),
            telemetry,
            detail,
            TimeUtil.nowUtc());
      } catch (SQLException e) {
        throw new IllegalStateException("appendRegistrationEvent failed", e);
      }
    }
  }

  public boolean hasRecentDuplicateBootIds(long registrationId) {
    try (Connection conn = openConnection()) {
      return hasRecentAlternatingBootIdsInTx(conn, registrationId);
    } catch (SQLException e) {
      throw new IllegalStateException("hasRecentDuplicateBootIds failed", e);
    }
  }

  /**
   * Detects if two machines are fighting over the same site by checking if 2+ distinct
   * boot_ids have alternated (e.g. A -> B -> A) within the last 15 minutes.
   */
  private static boolean hasRecentAlternatingBootIdsInTx(Connection conn, long registrationId)
      throws SQLException {
    String cutoff = TimeUtil.formatUtc(Instant.now().minusSeconds(15 * 60));
    List<String> recentBoots = new ArrayList<>();
    try (PreparedStatement ps =
        conn.prepareStatement(
            "SELECT boot_id FROM registration_history"
                + " WHERE registration_id = ? AND created_at >= ? AND boot_id IS NOT NULL"
                + " ORDER BY event_id DESC LIMIT 8")) {
      ps.setLong(1, registrationId);
      ps.setString(2, cutoff);
      try (ResultSet rs = ps.executeQuery()) {
        while (rs.next()) {
          String b = rs.getString("boot_id");
          if (b != null && !b.isBlank()) {
            recentBoots.add(b);
          }
        }
      }
    }
    if (recentBoots.size() < 3) {
      return false;
    }
    // Check if any boot_id re-appeared after a different boot_id (A -> B -> A)
    Set<String> seen = new HashSet<>();
    String prev = null;
    for (String b : recentBoots) {
      if (prev != null && !b.equals(prev) && seen.contains(b)) {
        return true;
      }
      seen.add(b);
      prev = b;
    }
    return false;
  }

  public RegistrationRow tombstoneSite(
      String rawSubdomain, String rawBaseDomain, String reason) {
    String sub = SubdomainValidator.normalizeLabel(rawSubdomain);
    String domain = SubdomainValidator.normalizeLabel(rawBaseDomain);
    synchronized (writeLock) {
      try (Connection conn = openConnection()) {
        conn.setAutoCommit(false);
        try {
          RegistrationRow existing =
              queryRegistrationInTx(conn, sub, domain)
                  .orElseThrow(
                      () ->
                          new IllegalArgumentException(
                              "No registration found for " + sub + "." + domain));
          String now = TimeUtil.nowUtc();
          try (PreparedStatement ps =
              conn.prepareStatement(
                  "UPDATE registrations SET status = 'TOMBSTONED', status_reason = ?,"
                      + " current_ipv6 = NULL, current_ipv4 = NULL, updated_at = ?"
                      + " WHERE registration_id = ?")) {
            ps.setString(1, reason);
            ps.setString(2, now);
            ps.setLong(3, existing.registrationId());
            ps.executeUpdate();
          }
          insertHistoryInTx(
              conn,
              existing.registrationId(),
              sub,
              domain,
              "TOMBSTONED",
              "operator-cli",
              existing.currentIpv6(),
              null,
              existing.currentIpv4(),
              null,
              new ClientTelemetry(null, null, null, "operator-cli"),
              reason,
              now);
          conn.commit();
          return existing;
        } catch (RuntimeException | SQLException e) {
          conn.rollback();
          throw e;
        }
      } catch (SQLException e) {
        throw new IllegalStateException("tombstoneSite failed", e);
      }
    }
  }

  public RegistrationRow unsuspendSite(String rawSubdomain, String rawBaseDomain, String note) {
    String sub = SubdomainValidator.normalizeLabel(rawSubdomain);
    String domain = SubdomainValidator.normalizeLabel(rawBaseDomain);
    synchronized (writeLock) {
      try (Connection conn = openConnection()) {
        conn.setAutoCommit(false);
        try {
          RegistrationRow existing =
              queryRegistrationInTx(conn, sub, domain)
                  .orElseThrow(
                      () ->
                          new IllegalArgumentException(
                              "No registration found for " + sub + "." + domain));
          String now = TimeUtil.nowUtc();
          try (PreparedStatement ps =
              conn.prepareStatement(
                  "UPDATE registrations SET status = 'ACTIVE', status_reason = ?, updated_at = ?"
                      + " WHERE registration_id = ?")) {
            ps.setString(1, note);
            ps.setString(2, now);
            ps.setLong(3, existing.registrationId());
            ps.executeUpdate();
          }
          insertHistoryInTx(
              conn,
              existing.registrationId(),
              sub,
              domain,
              "UNSUSPENDED",
              "operator-cli",
              existing.currentIpv6(),
              existing.currentIpv6(),
              existing.currentIpv4(),
              existing.currentIpv4(),
              new ClientTelemetry(null, null, null, "operator-cli"),
              note,
              now);
          conn.commit();
          return existing;
        } catch (RuntimeException | SQLException e) {
          conn.rollback();
          throw e;
        }
      } catch (SQLException e) {
        throw new IllegalStateException("unsuspendSite failed", e);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Help Guides & Help Call History (`gethelp`)
  // -------------------------------------------------------------------------

  public Optional<HelpGuideRow> findAndIncrementHelpGuide(String cacheKey) {
    synchronized (writeLock) {
      try (Connection conn = openConnection()) {
        conn.setAutoCommit(false);
        try {
          HelpGuideRow found = null;
          try (PreparedStatement ps =
              conn.prepareStatement(
                  "SELECT guide_id, cache_key, client_os, router_type, isp_asn, isp_name,"
                      + " ipv4_status, ipv6_status, port_failure_mode, guide_markdown,"
                      + " source, model_name, is_pinned, hit_count"
                      + " FROM help_guides WHERE cache_key = ?")) {
            ps.setString(1, cacheKey);
            try (ResultSet rs = ps.executeQuery()) {
              if (rs.next()) {
                found =
                    new HelpGuideRow(
                        rs.getLong("guide_id"),
                        rs.getString("cache_key"),
                        rs.getString("client_os"),
                        rs.getString("router_type"),
                        rs.getString("isp_asn"),
                        rs.getString("isp_name"),
                        rs.getString("ipv4_status"),
                        rs.getString("ipv6_status"),
                        rs.getString("port_failure_mode"),
                        rs.getString("guide_markdown"),
                        rs.getString("source"),
                        rs.getString("model_name"),
                        rs.getInt("is_pinned") != 0,
                        rs.getInt("hit_count") + 1);
              }
            }
          }
          if (found != null) {
            try (PreparedStatement upd =
                conn.prepareStatement(
                    "UPDATE help_guides SET hit_count = hit_count + 1, last_served_at = ?"
                        + " WHERE guide_id = ?")) {
              upd.setString(1, TimeUtil.nowUtc());
              upd.setLong(2, found.guideId());
              upd.executeUpdate();
            }
          }
          conn.commit();
          return Optional.ofNullable(found);
        } catch (SQLException e) {
          conn.rollback();
          throw e;
        }
      } catch (SQLException e) {
        throw new IllegalStateException("findAndIncrementHelpGuide failed", e);
      }
    }
  }

  public long saveHelpGuide(
      String cacheKey,
      String clientOs,
      String routerType,
      String ispAsn,
      String ispName,
      String ipv4Status,
      String ipv6Status,
      String portFailureMode,
      String guideMarkdown,
      String source,
      String modelName,
      boolean isPinned) {
    synchronized (writeLock) {
      String now = TimeUtil.nowUtc();
      try (Connection conn = openConnection()) {
        try (PreparedStatement ps =
            conn.prepareStatement(
                "INSERT INTO help_guides ("
                    + " cache_key, client_os, router_type, isp_asn, isp_name,"
                    + " ipv4_status, ipv6_status, port_failure_mode, guide_markdown,"
                    + " source, model_name, is_pinned, hit_count, created_at, updated_at, last_served_at)"
                    + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)"
                    + " ON CONFLICT(cache_key) DO UPDATE SET"
                    + " guide_markdown = CASE WHEN help_guides.is_pinned = 1 AND excluded.is_pinned = 0"
                    + "   THEN help_guides.guide_markdown ELSE excluded.guide_markdown END,"
                    + " source = CASE WHEN help_guides.is_pinned = 1 AND excluded.is_pinned = 0"
                    + "   THEN help_guides.source ELSE excluded.source END,"
                    + " model_name = CASE WHEN help_guides.is_pinned = 1 AND excluded.is_pinned = 0"
                    + "   THEN help_guides.model_name ELSE excluded.model_name END,"
                    + " is_pinned = MAX(help_guides.is_pinned, excluded.is_pinned),"
                    + " hit_count = help_guides.hit_count + 1,"
                    + " updated_at = excluded.updated_at,"
                    + " last_served_at = excluded.last_served_at")) {
          ps.setString(1, cacheKey);
          ps.setString(2, clientOs);
          ps.setString(3, routerType);
          ps.setString(4, ispAsn);
          ps.setString(5, ispName);
          ps.setString(6, ipv4Status);
          ps.setString(7, ipv6Status);
          ps.setString(8, portFailureMode);
          ps.setString(9, guideMarkdown);
          ps.setString(10, source);
          ps.setString(11, modelName);
          ps.setInt(12, isPinned ? 1 : 0);
          ps.setString(13, now);
          ps.setString(14, now);
          ps.setString(15, now);
          ps.executeUpdate();
        }
        try (PreparedStatement get =
            conn.prepareStatement("SELECT guide_id FROM help_guides WHERE cache_key = ?")) {
          get.setString(1, cacheKey);
          try (ResultSet rs = get.executeQuery()) {
            if (rs.next()) {
              return rs.getLong("guide_id");
            }
          }
        }
        throw new IllegalStateException("Inserted help_guide missing for " + cacheKey);
      } catch (SQLException e) {
        throw new IllegalStateException("saveHelpGuide failed", e);
      }
    }
  }

  public void recordHelpCall(
      Long guideId,
      String cacheResult,
      String clientOs,
      String routerType,
      String ispAsn,
      String ispName,
      String ipv4Status,
      String ipv6Status,
      String portFailureMode,
      ClientTelemetry telemetry,
      Long generationMs,
      String detail) {
    synchronized (writeLock) {
      try (Connection conn = openConnection();
          PreparedStatement ps =
              conn.prepareStatement(
                  "INSERT INTO help_call_history ("
                      + " guide_id, cache_result, client_os, router_type, isp_asn, isp_name,"
                      + " ipv4_status, ipv6_status, port_failure_mode,"
                      + " boot_id, client_version, client_build, generation_ms, detail, created_at)"
                      + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
        if (guideId == null) {
          ps.setNull(1, java.sql.Types.INTEGER);
        } else {
          ps.setLong(1, guideId);
        }
        ps.setString(2, cacheResult);
        ps.setString(3, clientOs);
        ps.setString(4, routerType);
        ps.setString(5, ispAsn);
        ps.setString(6, ispName);
        ps.setString(7, ipv4Status);
        ps.setString(8, ipv6Status);
        ps.setString(9, portFailureMode);
        ps.setString(10, telemetry.bootId());
        ps.setString(11, telemetry.version());
        ps.setString(12, telemetry.build());
        if (generationMs == null) {
          ps.setNull(13, java.sql.Types.INTEGER);
        } else {
          ps.setLong(13, generationMs);
        }
        ps.setString(14, detail);
        ps.setString(15, TimeUtil.nowUtc());
        ps.executeUpdate();
      } catch (SQLException e) {
        throw new IllegalStateException("recordHelpCall failed", e);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Rate Limiting & Daily Budget Caps
  // -------------------------------------------------------------------------

  /**
   * Enforces sliding-window rate limits per IPv4, IPv6 /64, AND IPv6 /48.
   */
  public void enforceRateLimit(
      String action,
      InetAddress callerAddr,
      int windowSeconds,
      int maxPerIpOr64,
      int maxPer48) {
    String cutoff = TimeUtil.formatUtc(Instant.now().minusSeconds(windowSeconds));
    String primaryKey;
    String widerKey = null;
    if (callerAddr instanceof Inet6Address ipv6) {
      primaryKey = "v6_64:" + IpUtil.formatIpv6Prefix(ipv6, 64);
      widerKey = "v6_48:" + IpUtil.formatIpv6Prefix(ipv6, 48);
    } else {
      primaryKey = "v4:" + IpUtil.normalizeIp(callerAddr);
    }

    synchronized (writeLock) {
      try (Connection conn = openConnection()) {
        conn.setAutoCommit(false);
        try {
          int primaryCount = countRateEventsInTx(conn, action, primaryKey, cutoff);
          if (primaryCount >= maxPerIpOr64) {
            throw new ApiException(
                429,
                "RATE_LIMITED",
                "Too many " + action + " requests from your network; try again later.",
                windowSeconds);
          }
          if (widerKey != null) {
            int widerCount = countRateEventsInTx(conn, action, widerKey, cutoff);
            if (widerCount >= maxPer48) {
              throw new ApiException(
                  429,
                  "RATE_LIMITED",
                  "Too many " + action + " requests from your /48 prefix; try again later.",
                  windowSeconds);
            }
          }

          String now = TimeUtil.nowUtc();
          insertRateEventInTx(conn, action, primaryKey, now);
          if (widerKey != null) {
            insertRateEventInTx(conn, action, widerKey, now);
          }
          conn.commit();
        } catch (RuntimeException | SQLException e) {
          conn.rollback();
          throw e;
        }
      } catch (SQLException e) {
        throw new IllegalStateException("enforceRateLimit failed", e);
      }
    }
  }

  public boolean tryConsumeDailyBudget(String metric, int maxPerDay) {
    String today = TimeUtil.todayUtcDate();
    synchronized (writeLock) {
      try (Connection conn = openConnection()) {
        conn.setAutoCommit(false);
        try {
          int current = 0;
          try (PreparedStatement ps =
              conn.prepareStatement(
                  "SELECT count FROM daily_usage_counters WHERE usage_date = ? AND metric = ?")) {
            ps.setString(1, today);
            ps.setString(2, metric);
            try (ResultSet rs = ps.executeQuery()) {
              if (rs.next()) {
                current = rs.getInt("count");
              }
            }
          }
          if (current >= maxPerDay) {
            conn.rollback();
            return false;
          }
          try (PreparedStatement upd =
              conn.prepareStatement(
                  "INSERT INTO daily_usage_counters (usage_date, metric, count)"
                      + " VALUES (?, ?, 1)"
                      + " ON CONFLICT(usage_date, metric) DO UPDATE SET count = count + 1")) {
            upd.setString(1, today);
            upd.setString(2, metric);
            upd.executeUpdate();
          }
          conn.commit();
          return true;
        } catch (SQLException e) {
          conn.rollback();
          throw e;
        }
      } catch (SQLException e) {
        throw new IllegalStateException("tryConsumeDailyBudget failed", e);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Internal Tx Helpers
  // -------------------------------------------------------------------------

  private static int countRateEventsInTx(
      Connection conn, String action, String networkKey, String cutoff) throws SQLException {
    try (PreparedStatement ps =
        conn.prepareStatement(
            "SELECT COUNT(*) FROM rate_limit_events"
                + " WHERE action = ? AND network_key = ? AND created_at >= ?")) {
      ps.setString(1, action);
      ps.setString(2, networkKey);
      ps.setString(3, cutoff);
      try (ResultSet rs = ps.executeQuery()) {
        return rs.next() ? rs.getInt(1) : 0;
      }
    }
  }

  private static void insertRateEventInTx(
      Connection conn, String action, String networkKey, String now) throws SQLException {
    try (PreparedStatement ps =
        conn.prepareStatement(
            "INSERT INTO rate_limit_events (action, network_key, created_at) VALUES (?, ?, ?)")) {
      ps.setString(1, action);
      ps.setString(2, networkKey);
      ps.setString(3, now);
      ps.executeUpdate();
    }
  }

  private static Optional<DomainRow> queryDomainInTx(Connection conn, String domain)
      throws SQLException {
    try (PreparedStatement ps =
        conn.prepareStatement(
            "SELECT base_domain, route53_zone_id, is_primary, allow_new_claims, description, created_at"
                + " FROM domains WHERE base_domain = ?")) {
      ps.setString(1, domain);
      try (ResultSet rs = ps.executeQuery()) {
        if (rs.next()) {
          return Optional.of(
              new DomainRow(
                  rs.getString("base_domain"),
                  rs.getString("route53_zone_id"),
                  rs.getInt("is_primary") != 0,
                  rs.getInt("allow_new_claims") != 0,
                  rs.getString("description"),
                  rs.getString("created_at")));
        }
      }
    }
    return Optional.empty();
  }

  private static boolean queryIsReservedInTx(Connection conn, String sub) throws SQLException {
    try (PreparedStatement ps =
        conn.prepareStatement("SELECT 1 FROM reserved_names WHERE subdomain = ?")) {
      ps.setString(1, sub);
      try (ResultSet rs = ps.executeQuery()) {
        return rs.next();
      }
    }
  }

  private static Optional<RegistrationRow> queryRegistrationInTx(
      Connection conn, String sub, String domain) throws SQLException {
    try (PreparedStatement ps =
        conn.prepareStatement(
            "SELECT r.registration_id, r.subdomain, r.base_domain, d.route53_zone_id,"
                + " r.status, r.status_reason, r.auth_token_hash, r.recovery_code_hash,"
                + " r.claimed_via_reserved_override, r.current_ipv6, r.current_ipv4,"
                + " r.last_boot_id, r.created_at, r.updated_at, r.last_seen_at"
                + " FROM registrations r"
                + " JOIN domains d ON d.base_domain = r.base_domain"
                + " WHERE r.subdomain = ? AND r.base_domain = ?")) {
      ps.setString(1, sub);
      ps.setString(2, domain);
      try (ResultSet rs = ps.executeQuery()) {
        if (rs.next()) {
          return Optional.of(readRegistrationRow(rs));
        }
      }
    }
    return Optional.empty();
  }

  private static Optional<RegistrationRow> queryRegistrationByIdInTx(
      Connection conn, long registrationId) throws SQLException {
    try (PreparedStatement ps =
        conn.prepareStatement(
            "SELECT r.registration_id, r.subdomain, r.base_domain, d.route53_zone_id,"
                + " r.status, r.status_reason, r.auth_token_hash, r.recovery_code_hash,"
                + " r.claimed_via_reserved_override, r.current_ipv6, r.current_ipv4,"
                + " r.last_boot_id, r.created_at, r.updated_at, r.last_seen_at"
                + " FROM registrations r"
                + " JOIN domains d ON d.base_domain = r.base_domain"
                + " WHERE r.registration_id = ?")) {
      ps.setLong(1, registrationId);
      try (ResultSet rs = ps.executeQuery()) {
        if (rs.next()) {
          return Optional.of(readRegistrationRow(rs));
        }
      }
    }
    return Optional.empty();
  }

  private static RegistrationRow readRegistrationRow(ResultSet rs) throws SQLException {
    return new RegistrationRow(
        rs.getLong("registration_id"),
        rs.getString("subdomain"),
        rs.getString("base_domain"),
        rs.getString("route53_zone_id"),
        rs.getString("status"),
        rs.getString("status_reason"),
        rs.getString("auth_token_hash"),
        rs.getString("recovery_code_hash"),
        rs.getInt("claimed_via_reserved_override") != 0,
        rs.getString("current_ipv6"),
        rs.getString("current_ipv4"),
        rs.getString("last_boot_id"),
        rs.getString("created_at"),
        rs.getString("updated_at"),
        rs.getString("last_seen_at"));
  }

  private static long insertRegistrationInTx(
      Connection conn,
      String sub,
      String domain,
      String authTokenHash,
      String recoveryCodeHash,
      boolean reservedOverride,
      ClientTelemetry telemetry,
      String now)
      throws SQLException {
    try (PreparedStatement ps =
        conn.prepareStatement(
            "INSERT INTO registrations ("
                + " subdomain, base_domain, status, auth_token_hash, recovery_code_hash,"
                + " claimed_via_reserved_override,"
                + " last_boot_id, last_client_version, last_client_build, last_client_os,"
                + " created_at, updated_at, last_seen_at)"
                + " VALUES (?, ?, 'ACTIVE', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            Statement.RETURN_GENERATED_KEYS)) {
      ps.setString(1, sub);
      ps.setString(2, domain);
      ps.setString(3, authTokenHash);
      ps.setString(4, recoveryCodeHash);
      ps.setInt(5, reservedOverride ? 1 : 0);
      ps.setString(6, telemetry.bootId());
      ps.setString(7, telemetry.version());
      ps.setString(8, telemetry.build());
      ps.setString(9, telemetry.os());
      ps.setString(10, now);
      ps.setString(11, now);
      ps.setString(12, now);
      ps.executeUpdate();
      try (ResultSet keys = ps.getGeneratedKeys()) {
        if (keys.next()) {
          return keys.getLong(1);
        }
      }
      throw new SQLException("Failed to get generated registration_id");
    }
  }

  private static void insertHistoryInTx(
      Connection conn,
      long registrationId,
      String sub,
      String domain,
      String eventType,
      String callerIp,
      String oldIpv6,
      String newIpv6,
      String oldIpv4,
      String newIpv4,
      ClientTelemetry telemetry,
      String detail,
      String now)
      throws SQLException {
    try (PreparedStatement ps =
        conn.prepareStatement(
            "INSERT INTO registration_history ("
                + " registration_id, subdomain, base_domain, event_type, caller_ip,"
                + " old_ipv6, new_ipv6, old_ipv4, new_ipv4,"
                + " boot_id, client_version, client_build, client_os, detail, created_at)"
                + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
      ps.setLong(1, registrationId);
      ps.setString(2, sub);
      ps.setString(3, domain);
      ps.setString(4, eventType);
      ps.setString(5, callerIp);
      ps.setString(6, oldIpv6);
      ps.setString(7, newIpv6);
      ps.setString(8, oldIpv4);
      ps.setString(9, newIpv4);
      ps.setString(10, telemetry.bootId());
      ps.setString(11, telemetry.version());
      ps.setString(12, telemetry.build());
      ps.setString(13, telemetry.os());
      ps.setString(14, detail);
      ps.setString(15, now);
      ps.executeUpdate();
    }
  }

  @Override
  public void close() {}
}
