package scraphost.common;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Pure-Java IPv4/IPv6 parsing, subnet/prefix matching (/64, /48), CGNAT detection,
 * and local stable global IPv6 address discovery.
 */
public final class IpUtil {
  private static final int IFA_F_TEMPORARY = 0x01;
  private static final int IFA_F_DEPRECATED = 0x20;
  private static final int IFA_F_TENTATIVE = 0x40;

  private IpUtil() {}

  /**
   * Parses a literal IPv4 or IPv6 address string without ever triggering a DNS lookup.
   */
  public static Optional<InetAddress> parseLiteral(String raw) {
    if (raw == null) {
      return Optional.empty();
    }
    String s = raw.trim();
    if (s.startsWith("[") && s.endsWith("]") && s.length() > 2) {
      s = s.substring(1, s.length() - 1);
    }
    int zoneIdx = s.indexOf('%');
    if (zoneIdx > 0) {
      s = s.substring(0, zoneIdx);
    }
    if (s.isEmpty()) {
      return Optional.empty();
    }
    boolean hasColon = s.indexOf(':') >= 0;
    if (hasColon) {
      for (int i = 0; i < s.length(); i++) {
        char c = s.charAt(i);
        boolean ok =
            (c >= '0' && c <= '9')
                || (c >= 'a' && c <= 'f')
                || (c >= 'A' && c <= 'F')
                || c == ':'
                || c == '.';
        if (!ok) {
          return Optional.empty();
        }
      }
      try {
        InetAddress addr = InetAddress.getByName(s);
        // Reject IPv4-mapped IPv6 converted back to Inet4Address unless actual IPv6
        return (addr instanceof Inet6Address) ? Optional.of(addr) : Optional.empty();
      } catch (Exception e) {
        return Optional.empty();
      }
    } else {
      String[] parts = s.split("\\.", -1);
      if (parts.length != 4) {
        return Optional.empty();
      }
      byte[] octets = new byte[4];
      for (int i = 0; i < 4; i++) {
        String p = parts[i];
        if (p.isEmpty() || p.length() > 3) {
          return Optional.empty();
        }
        if (p.length() > 1 && p.charAt(0) == '0') {
          return Optional.empty();
        }
        for (int j = 0; j < p.length(); j++) {
          char c = p.charAt(j);
          if (c < '0' || c > '9') {
            return Optional.empty();
          }
        }
        int val = Integer.parseInt(p);
        if (val < 0 || val > 255) {
          return Optional.empty();
        }
        octets[i] = (byte) val;
      }
      try {
        return Optional.of(InetAddress.getByAddress(octets));
      } catch (Exception e) {
        return Optional.empty();
      }
    }
  }

  public static String normalizeIp(InetAddress addr) {
    if (addr instanceof Inet6Address ipv6) {
      return formatCanonicalIpv6(ipv6.getAddress());
    }
    return addr.getHostAddress();
  }

  public static String ipFamily(InetAddress addr) {
    return (addr instanceof Inet6Address) ? "IPV6" : "IPV4";
  }

  public static boolean inSameIpv6Prefix(InetAddress a, InetAddress b, int prefixBits) {
    if (!(a instanceof Inet6Address) || !(b instanceof Inet6Address)) {
      return false;
    }
    if (prefixBits < 0 || prefixBits > 128) {
      throw new IllegalArgumentException("Invalid IPv6 prefixBits: " + prefixBits);
    }
    byte[] ba = a.getAddress();
    byte[] bb = b.getAddress();
    int fullBytes = prefixBits / 8;
    int remBits = prefixBits % 8;
    for (int i = 0; i < fullBytes; i++) {
      if (ba[i] != bb[i]) {
        return false;
      }
    }
    if (remBits > 0) {
      int mask = (0xFF << (8 - remBits)) & 0xFF;
      if ((ba[fullBytes] & mask) != (bb[fullBytes] & mask)) {
        return false;
      }
    }
    return true;
  }

  public static String formatIpv6Prefix(Inet6Address addr, int prefixBits) {
    if (prefixBits < 0 || prefixBits > 128) {
      throw new IllegalArgumentException("Invalid IPv6 prefixBits: " + prefixBits);
    }
    byte[] masked = Arrays.copyOf(addr.getAddress(), 16);
    int fullBytes = prefixBits / 8;
    int remBits = prefixBits % 8;
    if (remBits > 0) {
      int mask = (0xFF << (8 - remBits)) & 0xFF;
      masked[fullBytes] = (byte) (masked[fullBytes] & mask);
      fullBytes++;
    }
    for (int i = fullBytes; i < 16; i++) {
      masked[i] = 0;
    }
    return formatCanonicalIpv6(masked) + "/" + prefixBits;
  }

  /**
   * RFC 5952 canonical lowercase compressed IPv6 text representation.
   */
  public static String formatCanonicalIpv6(byte[] bytes) {
    if (bytes.length != 16) {
      throw new IllegalArgumentException("Expected 16 IPv6 bytes");
    }
    int[] groups = new int[8];
    for (int i = 0; i < 8; i++) {
      groups[i] = ((bytes[i * 2] & 0xFF) << 8) | (bytes[i * 2 + 1] & 0xFF);
    }
    int bestStart = -1;
    int bestLen = 0;
    int curStart = -1;
    int curLen = 0;
    for (int i = 0; i < 8; i++) {
      if (groups[i] == 0) {
        if (curStart == -1) {
          curStart = i;
          curLen = 1;
        } else {
          curLen++;
        }
        if (curLen > bestLen && curLen >= 2) {
          bestStart = curStart;
          bestLen = curLen;
        }
      } else {
        curStart = -1;
        curLen = 0;
      }
    }

    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < 8; i++) {
      if (bestStart != -1 && i >= bestStart && i < bestStart + bestLen) {
        if (i == bestStart) {
          sb.append("::");
        }
        continue;
      }
      if (i > 0 && !(bestStart != -1 && i == bestStart + bestLen)) {
        sb.append(':');
      }
      sb.append(Integer.toHexString(groups[i]));
    }
    return sb.toString();
  }

  /**
   * RFC 6598 Carrier-Grade NAT block: 100.64.0.0/10 (100.64.0.0 - 100.127.255.255).
   */
  public static boolean isCgnatIpv4(Inet4Address addr) {
    byte[] b = addr.getAddress();
    int b0 = b[0] & 0xFF;
    int b1 = b[1] & 0xFF;
    return b0 == 100 && (b1 >= 64 && b1 <= 127);
  }

  public static boolean isGlobalPublicIpv4(Inet4Address addr) {
    if (addr.isAnyLocalAddress()
        || addr.isLoopbackAddress()
        || addr.isLinkLocalAddress()
        || addr.isMulticastAddress()
        || addr.isSiteLocalAddress()
        || isCgnatIpv4(addr)) {
      return false;
    }
    byte[] b = addr.getAddress();
    int b0 = b[0] & 0xFF;
    int b1 = b[1] & 0xFF;
    // Documentation / benchmark blocks: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 198.18.0.0/15, 240.0.0.0/4
    if (b0 >= 240 || b0 == 0) {
      return false;
    }
    if (b0 == 198 && (b1 == 18 || b1 == 19)) {
      return false;
    }
    return true;
  }

  /**
   * Checks whether an IPv6 address is global unicast (2000::/3, excluding loopback,
   * link-local fe80::/10, ULA fc00::/7, and multicast ff00::/8).
   */
  public static boolean isGlobalUnicastIpv6(Inet6Address addr) {
    if (addr.isAnyLocalAddress()
        || addr.isLoopbackAddress()
        || addr.isLinkLocalAddress()
        || addr.isMulticastAddress()
        || addr.isSiteLocalAddress()) {
      return false;
    }
    byte[] b = addr.getAddress();
    int first = b[0] & 0xFF;
    // Global Unicast is 2000::/3 -> top 3 bits are 001 (0x20 .. 0x3F)
    return (first & 0xE0) == 0x20;
  }

  /**
   * Returns true if the 64-bit interface identifier uses legacy Modified EUI-64
   * formatting (bytes 11 and 12 equal ff:fe, derived from the NIC's MAC address).
   */
  public static boolean isModifiedEui64(Inet6Address addr) {
    if (addr == null) {
      return false;
    }
    byte[] b = addr.getAddress();
    return b.length == 16 && (b[11] & 0xFF) == 0xFF && (b[12] & 0xFF) == 0xFE;
  }

  /**
   * Discovers global unicast IPv6 addresses on active local network interfaces,
   * prioritizing permanent/stable addresses ahead of temporary privacy addresses
   * and completely excluding deprecated/tentative addresses (using /proc/net/if_inet6
   * on Linux and `netsh interface ipv6 show addresses` on Windows).
   */
  public static List<Inet6Address> discoverLocalGlobalIpv6Candidates() {
    Set<String> temporaryHex = new HashSet<>(readLinuxTemporaryIpv6Hex());
    Set<String> deprecatedHex = new HashSet<>(readLinuxDeprecatedIpv6Hex());
    if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
      WindowsIpv6Flags winFlags = readWindowsNetshIpv6Flags();
      temporaryHex.addAll(winFlags.temporaryHex());
      deprecatedHex.addAll(winFlags.deprecatedHex());
    }

    List<Inet6Address> stable = new ArrayList<>();
    List<Inet6Address> temporary = new ArrayList<>();
    try {
      Enumeration<NetworkInterface> nics = NetworkInterface.getNetworkInterfaces();
      if (nics == null) {
        return List.of();
      }
      for (NetworkInterface nic : Collections.list(nics)) {
        if (!nic.isUp() || nic.isLoopback() || nic.isVirtual()) {
          continue;
        }
        String name = nic.getName().toLowerCase(Locale.ROOT);
        String disp =
            nic.getDisplayName() == null
                ? ""
                : nic.getDisplayName().toLowerCase(Locale.ROOT);
        if (name.startsWith("docker")
            || name.startsWith("veth")
            || name.startsWith("br-")
            || disp.contains("hyper-v")
            || disp.contains("wsl")
            || disp.contains("virtualbox")
            || disp.contains("vmware")) {
          continue;
        }
        for (InetAddress addr : Collections.list(nic.getInetAddresses())) {
          if (addr instanceof Inet6Address ipv6 && isGlobalUnicastIpv6(ipv6)) {
            String rawHex = toHex32(ipv6.getAddress());
            if (deprecatedHex.contains(rawHex)) {
              continue;
            }
            if (temporaryHex.contains(rawHex)) {
              temporary.add(ipv6);
            } else {
              stable.add(ipv6);
            }
          }
        }
      }
    } catch (Exception ignored) {
    }
    List<Inet6Address> combined = new ArrayList<>(stable.size() + temporary.size());
    combined.addAll(stable);
    combined.addAll(temporary);
    return combined;
  }

  public record WindowsIpv6Flags(Set<String> temporaryHex, Set<String> deprecatedHex) {}

  public static WindowsIpv6Flags parseWindowsNetshIpv6Flags(String netshOutput) {
    Set<String> temp = new HashSet<>();
    Set<String> dep = new HashSet<>();
    if (netshOutput == null || netshOutput.isBlank()) {
      return new WindowsIpv6Flags(temp, dep);
    }
    for (String line : netshOutput.split("\r?\n")) {
      String trimmed = line.trim();
      if (trimmed.isEmpty() || !trimmed.contains(":")) {
        continue;
      }
      String[] tokens = trimmed.split("\\s+");
      if (tokens.length < 3) {
        continue;
      }
      String lastToken = tokens[tokens.length - 1];
      Optional<InetAddress> parsed = parseLiteral(lastToken);
      if (parsed.isEmpty() || !(parsed.get() instanceof Inet6Address ipv6)) {
        continue;
      }
      String hex = toHex32(ipv6.getAddress());
      String lowerLine = trimmed.toLowerCase(Locale.ROOT);
      if (lowerLine.contains("deprecated")
          || lowerLine.contains("tentative")
          || lowerLine.contains("invalid")
          || lowerLine.contains("duplicate")) {
        dep.add(hex);
      } else if (lowerLine.contains("temporary")) {
        temp.add(hex);
      }
    }
    return new WindowsIpv6Flags(temp, dep);
  }

  private static WindowsIpv6Flags readWindowsNetshIpv6Flags() {
    try {
      Process p =
          new ProcessBuilder("netsh", "interface", "ipv6", "show", "addresses")
              .redirectErrorStream(true)
              .start();
      byte[] out = p.getInputStream().readAllBytes();
      p.waitFor(3, java.util.concurrent.TimeUnit.SECONDS);
      return parseWindowsNetshIpv6Flags(new String(out, java.nio.charset.StandardCharsets.UTF_8));
    } catch (Exception e) {
      return new WindowsIpv6Flags(Set.of(), Set.of());
    }
  }

  private static Set<String> readLinuxTemporaryIpv6Hex() {
    return readLinuxIpv6HexByMask(IFA_F_TEMPORARY);
  }

  private static Set<String> readLinuxDeprecatedIpv6Hex() {
    return readLinuxIpv6HexByMask(IFA_F_DEPRECATED | IFA_F_TENTATIVE);
  }

  private static Set<String> readLinuxIpv6HexByMask(int mask) {
    Path procPath = Path.of("/proc/net/if_inet6");
    if (!Files.isReadable(procPath)) {
      return Set.of();
    }
    Set<String> flagged = new HashSet<>();
    try {
      for (String line : Files.readAllLines(procPath)) {
        String[] cols = line.trim().split("\\s+");
        if (cols.length >= 5) {
          String hexAddr = cols[0].toLowerCase(Locale.ROOT);
          int flags = Integer.parseInt(cols[4], 16);
          if ((flags & mask) != 0) {
            flagged.add(hexAddr);
          }
        }
      }
    } catch (IOException | NumberFormatException ignored) {
    }
    return flagged;
  }

  private static String toHex32(byte[] bytes) {
    StringBuilder sb = new StringBuilder(32);
    for (byte b : bytes) {
      sb.append(String.format("%02x", b & 0xFF));
    }
    return sb.toString();
  }
}
