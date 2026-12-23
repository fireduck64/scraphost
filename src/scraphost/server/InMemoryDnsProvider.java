package scraphost.server;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Hermetic in-memory DNS provider used for unit/integration tests and local dry runs.
 */
public final class InMemoryDnsProvider implements DnsProvider {
  private final Map<String, String> records = new ConcurrentHashMap<>();
  private final Map<String, String> changeStatuses = new ConcurrentHashMap<>();
  private final AtomicLong changeSeq = new AtomicLong(1000L);

  private static String key(String zoneId, String name, String type) {
    return zoneId + "|" + name.toLowerCase() + "|" + type.toUpperCase();
  }

  @Override
  public void upsertAddressRecord(
      String zoneId, String fqdn, String ipFamily, String ip, long ttlSeconds) {
    String type = "IPV6".equalsIgnoreCase(ipFamily) ? "AAAA" : "A";
    records.put(key(zoneId, fqdn, type), ip);
  }

  @Override
  public void deleteAddressRecordIfPresent(
      String zoneId, String fqdn, String ipFamily, String currentIp, long ttlSeconds) {
    String type = "IPV6".equalsIgnoreCase(ipFamily) ? "AAAA" : "A";
    records.remove(key(zoneId, fqdn, type));
  }

  @Override
  public String upsertAcmeTxtRecord(
      String zoneId, String recordName, String txtValue, long ttlSeconds) {
    records.put(key(zoneId, recordName, "TXT"), txtValue);
    String changeId = "/change/MOCK" + changeSeq.incrementAndGet();
    changeStatuses.put(changeId, "INSYNC");
    return changeId;
  }

  @Override
  public String getChangeSyncStatus(String changeId) {
    return changeStatuses.getOrDefault(changeId, "INSYNC");
  }

  @Override
  public void deleteAcmeTxtRecord(String zoneId, String recordName) {
    records.remove(key(zoneId, recordName, "TXT"));
  }

  public String getRecord(String zoneId, String name, String type) {
    return records.get(key(zoneId, name, type));
  }
}
