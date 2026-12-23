package scraphost.server;

import java.io.BufferedReader;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import scraphost.common.IpUtil;

/**
 * Lightweight local ASN / ISP resolver using an optional iptoasn.com TSV file
 * (start_ip \t end_ip \t asn_number \t country \t description) with zero external PII leaks.
 */
public final class AsnLookup {
  public record IspInfo(String asn, String name) {}

  private record RangeEntry(BigInteger start, BigInteger end, String asn, String name) {}

  private final List<RangeEntry> ipv4Ranges;
  private final List<RangeEntry> ipv6Ranges;

  public AsnLookup() {
    this.ipv4Ranges = List.of();
    this.ipv6Ranges = List.of();
  }

  private AsnLookup(List<RangeEntry> ipv4Ranges, List<RangeEntry> ipv6Ranges) {
    this.ipv4Ranges = ipv4Ranges;
    this.ipv6Ranges = ipv6Ranges;
  }

  public static AsnLookup loadFromTsvIfPresent(Path tsvPath) throws IOException {
    if (tsvPath == null || !Files.isReadable(tsvPath)) {
      return new AsnLookup();
    }
    List<RangeEntry> v4 = new ArrayList<>();
    List<RangeEntry> v6 = new ArrayList<>();
    try (BufferedReader br = Files.newBufferedReader(tsvPath, StandardCharsets.UTF_8)) {
      String line;
      while ((line = br.readLine()) != null) {
        String trimmed = line.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("#")) {
          continue;
        }
        String[] cols = trimmed.split("\t");
        if (cols.length < 5) {
          continue;
        }
        var startOpt = IpUtil.parseLiteral(cols[0]);
        var endOpt = IpUtil.parseLiteral(cols[1]);
        if (startOpt.isEmpty() || endOpt.isEmpty()) {
          continue;
        }
        long asnNum;
        try {
          asnNum = Long.parseLong(cols[2].trim());
        } catch (NumberFormatException e) {
          continue;
        }
        if (asnNum <= 0) {
          continue;
        }
        String asn = "AS" + asnNum;
        String desc = cols[4].trim();
        RangeEntry entry =
            new RangeEntry(
                toUnsignedBigInt(startOpt.get()),
                toUnsignedBigInt(endOpt.get()),
                asn,
                desc.isEmpty() ? asn : desc);
        if (startOpt.get().getAddress().length == 4) {
          v4.add(entry);
        } else {
          v6.add(entry);
        }
      }
    }
    v4.sort(Comparator.comparing(RangeEntry::start));
    v6.sort(Comparator.comparing(RangeEntry::start));
    return new AsnLookup(List.copyOf(v4), List.copyOf(v6));
  }

  public IspInfo lookup(InetAddress addr) {
    if (addr == null) {
      return new IspInfo("UNKNOWN", "Unknown ISP");
    }
    if (addr.isLoopbackAddress() || addr.isSiteLocalAddress()) {
      return new IspInfo("LOCAL", "Local Network");
    }
    List<RangeEntry> list = (addr.getAddress().length == 4) ? ipv4Ranges : ipv6Ranges;
    if (list.isEmpty()) {
      return new IspInfo("UNKNOWN", "Unknown ISP");
    }
    BigInteger target = toUnsignedBigInt(addr);
    int lo = 0;
    int hi = list.size() - 1;
    while (lo <= hi) {
      int mid = (lo + hi) >>> 1;
      RangeEntry e = list.get(mid);
      if (target.compareTo(e.start()) < 0) {
        hi = mid - 1;
      } else if (target.compareTo(e.end()) > 0) {
        lo = mid + 1;
      } else {
        return new IspInfo(e.asn(), e.name());
      }
    }
    return new IspInfo("UNKNOWN", "Unknown ISP");
  }

  private static BigInteger toUnsignedBigInt(InetAddress addr) {
    return new BigInteger(1, addr.getAddress());
  }
}
