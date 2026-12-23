package scraphost.server;

import java.util.List;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.route53.Route53Client;
import software.amazon.awssdk.services.route53.model.Change;
import software.amazon.awssdk.services.route53.model.ChangeAction;
import software.amazon.awssdk.services.route53.model.ChangeBatch;
import software.amazon.awssdk.services.route53.model.ChangeResourceRecordSetsRequest;
import software.amazon.awssdk.services.route53.model.ChangeResourceRecordSetsResponse;
import software.amazon.awssdk.services.route53.model.GetChangeRequest;
import software.amazon.awssdk.services.route53.model.GetChangeResponse;
import software.amazon.awssdk.services.route53.model.InvalidChangeBatchException;
import software.amazon.awssdk.services.route53.model.ListResourceRecordSetsRequest;
import software.amazon.awssdk.services.route53.model.ListResourceRecordSetsResponse;
import software.amazon.awssdk.services.route53.model.RRType;
import software.amazon.awssdk.services.route53.model.ResourceRecord;
import software.amazon.awssdk.services.route53.model.ResourceRecordSet;

/**
 * Production AWS Route 53 DNS implementation.
 */
public final class AwsRoute53DnsProvider implements DnsProvider, AutoCloseable {
  private final Route53Client r53;

  public AwsRoute53DnsProvider() {
    this(Route53Client.builder().region(Region.AWS_GLOBAL).build());
  }

  public AwsRoute53DnsProvider(Route53Client r53) {
    this.r53 = r53;
  }

  @Override
  public void upsertAddressRecord(
      String zoneId, String fqdn, String ipFamily, String ip, long ttlSeconds) {
    RRType type = "IPV6".equalsIgnoreCase(ipFamily) ? RRType.AAAA : RRType.A;
    ResourceRecordSet rrs =
        ResourceRecordSet.builder()
            .name(ensureTrailingDot(fqdn))
            .type(type)
            .ttl(ttlSeconds)
            .resourceRecords(ResourceRecord.builder().value(ip).build())
            .build();
    applyChange(zoneId, ChangeAction.UPSERT, rrs);
  }

  @Override
  public void deleteAddressRecordIfPresent(
      String zoneId, String fqdn, String ipFamily, String currentIp, long ttlSeconds) {
    RRType type = "IPV6".equalsIgnoreCase(ipFamily) ? RRType.AAAA : RRType.A;
    String targetName = ensureTrailingDot(fqdn);
    List<ResourceRecordSet> existing = findMatchingRecordSets(zoneId, targetName, type);
    for (ResourceRecordSet rrs : existing) {
      try {
        applyChange(zoneId, ChangeAction.DELETE, rrs);
      } catch (InvalidChangeBatchException ignored) {
        // Already deleted concurrently -> idempotent success
      }
    }
  }

  @Override
  public String upsertAcmeTxtRecord(
      String zoneId, String recordName, String txtValue, long ttlSeconds) {
    String quotedValue = "\"" + txtValue + "\"";
    ResourceRecordSet rrs =
        ResourceRecordSet.builder()
            .name(ensureTrailingDot(recordName))
            .type(RRType.TXT)
            .ttl(ttlSeconds)
            .resourceRecords(ResourceRecord.builder().value(quotedValue).build())
            .build();
    ChangeResourceRecordSetsResponse resp = applyChange(zoneId, ChangeAction.UPSERT, rrs);
    return resp.changeInfo().id();
  }

  @Override
  public String getChangeSyncStatus(String changeId) {
    GetChangeResponse resp =
        r53.getChange(GetChangeRequest.builder().id(changeId).build());
    return resp.changeInfo().statusAsString();
  }

  @Override
  public void deleteAcmeTxtRecord(String zoneId, String recordName) {
    String targetName = ensureTrailingDot(recordName);
    List<ResourceRecordSet> existing = findMatchingRecordSets(zoneId, targetName, RRType.TXT);
    for (ResourceRecordSet rrs : existing) {
      try {
        applyChange(zoneId, ChangeAction.DELETE, rrs);
      } catch (InvalidChangeBatchException ignored) {
        // Idempotent if already absent
      }
    }
  }

  private List<ResourceRecordSet> findMatchingRecordSets(
      String zoneId, String dottedName, RRType type) {
    ListResourceRecordSetsResponse listResp =
        r53.listResourceRecordSets(
            ListResourceRecordSetsRequest.builder()
                .hostedZoneId(zoneId)
                .startRecordName(dottedName)
                .startRecordType(type)
                .maxItems("5")
                .build());
    return listResp.resourceRecordSets().stream()
        .filter(
            r ->
                r.name().equalsIgnoreCase(dottedName)
                    && r.type() == type)
        .toList();
  }

  private ChangeResourceRecordSetsResponse applyChange(
      String zoneId, ChangeAction action, ResourceRecordSet rrs) {
    Change change = Change.builder().action(action).resourceRecordSet(rrs).build();
    ChangeBatch batch = ChangeBatch.builder().changes(change).build();
    return r53.changeResourceRecordSets(
        ChangeResourceRecordSetsRequest.builder()
            .hostedZoneId(zoneId)
            .changeBatch(batch)
            .build());
  }

  private static String ensureTrailingDot(String domain) {
    return domain.endsWith(".") ? domain : (domain + ".");
  }

  @Override
  public void close() {
    r53.close();
  }
}
