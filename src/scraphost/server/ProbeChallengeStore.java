package scraphost.server;

import java.time.Instant;
import java.util.Iterator;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import scraphost.common.CryptoUtil;

/**
 * In-memory 60-second single-use store for server-issued port probe challenges.
 */
public final class ProbeChallengeStore {
  public static final int TTL_SECONDS = 60;

  public record Challenge(
      String probeId,
      String targetIp,
      String ipFamily,
      String serverNonce,
      Instant expiresAt) {}

  private final Map<String, Challenge> pending = new ConcurrentHashMap<>();

  public Challenge issue(String normalizedTargetIp, String ipFamily) {
    pruneExpired();
    String probeId = CryptoUtil.generateProbeId();
    String serverNonce = CryptoUtil.generateNonce();
    Challenge ch =
        new Challenge(
            probeId,
            normalizedTargetIp,
            ipFamily,
            serverNonce,
            Instant.now().plusSeconds(TTL_SECONDS));
    pending.put(probeId, ch);
    return ch;
  }

  /**
   * Consumes a challenge (single-use) if it exists and has not expired.
   */
  public Optional<Challenge> consume(String probeId) {
    if (probeId == null || probeId.isBlank()) {
      return Optional.empty();
    }
    Challenge ch = pending.remove(probeId.trim());
    if (ch == null || Instant.now().isAfter(ch.expiresAt())) {
      return Optional.empty();
    }
    return Optional.of(ch);
  }

  private void pruneExpired() {
    if (pending.size() < 64) {
      return;
    }
    Instant now = Instant.now();
    Iterator<Map.Entry<String, Challenge>> it = pending.entrySet().iterator();
    while (it.hasNext()) {
      if (now.isAfter(it.next().getValue().expiresAt())) {
        it.remove();
      }
    }
  }
}
