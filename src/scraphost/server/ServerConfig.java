package scraphost.server;

import java.nio.file.Path;

public record ServerConfig(
    Path dbPath,
    int httpsPort,
    int httpPort,
    int clientProbePort,
    String operatorMasterRecoveryCodeHash,
    String geminiApiKey,
    String abuseEmail,
    Path staticWebDir,
    Path downloadsDir,
    Path certsDir,
    Path asnTsvPath,
    int maxClaimsPerHourPer64,
    int maxClaimsPerDayPer48,
    int maxRecoveryFailsPerHour,
    int maxGeminiCallsPerDay) {

  public static ServerConfig defaults(Path dataDir) {
    return new ServerConfig(
        dataDir.resolve("scraphost.db"),
        443,
        80,
        443,
        System.getenv().getOrDefault("SCRAPHOST_OPERATOR_RECOVERY_HASH", ""),
        System.getenv().getOrDefault("GEMINI_API_KEY", ""),
        System.getenv().getOrDefault("SCRAPHOST_ABUSE_EMAIL", "abuse@scraphost.org"),
        dataDir.resolve("web"),
        dataDir.resolve("downloads"),
        dataDir.resolve("certs"),
        dataDir.resolve("ip2asn-combined.tsv"),
        5,
        15,
        10,
        50);
  }
}
