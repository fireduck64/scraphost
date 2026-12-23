package scraphost.server;

public interface DnsProvider {
  void upsertAddressRecord(
      String zoneId, String fqdn, String ipFamily, String ip, long ttlSeconds);

  void deleteAddressRecordIfPresent(
      String zoneId, String fqdn, String ipFamily, String currentIp, long ttlSeconds);

  /**
   * Upserts _acme-challenge.<fqdn> TXT record and returns a provider change ID.
   */
  String upsertAcmeTxtRecord(
      String zoneId, String recordName, String txtValue, long ttlSeconds);

  /**
   * Returns "PENDING" or "INSYNC" for a previously returned changeId.
   */
  String getChangeSyncStatus(String changeId);

  /**
   * Idempotently deletes _acme-challenge.<fqdn> TXT record if present.
   */
  void deleteAcmeTxtRecord(String zoneId, String recordName);
}
