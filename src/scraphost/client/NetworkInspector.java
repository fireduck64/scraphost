package scraphost.client;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import scraphost.common.ApiModels.GetHelpRequest;
import scraphost.common.ApiModels.PortTestResponse;
import scraphost.common.ApiModels.WhoAmIResponse;
import scraphost.common.IpUtil;

/**
 * Performs startup network discovery:
 * - Local stable IPv6 & LAN IPv4 discovery
 * - Cross-platform Default Gateway discovery (Linux /proc/net/route, Windows `route print`, macOS `route -n get`)
 * - UPnP IGD SSDP router model fingerprinting (filtering out LAN switches/printers/NAS!) + TCP 443 AddPortMapping
 * - Dual-stack v6/v4 whoami + 2-step live port-443 verification (with automatic retry on first-launch OS firewall prompts)
 */
public final class NetworkInspector {
  private static final Pattern XML_MANUFACTURER =
      Pattern.compile("<manufacturer>([^<]{1,48})</manufacturer>", Pattern.CASE_INSENSITIVE);
  private static final Pattern XML_MODEL =
      Pattern.compile("<modelName>([^<]{1,48})</modelName>", Pattern.CASE_INSENSITIVE);
  private static final Pattern XML_CONTROL_URL =
      Pattern.compile(
          "<serviceType>urn:schemas-upnp-org:service:(WANIPConnection|WANPPPConnection):[12]</serviceType>.*?<controlURL>([^<]+)</controlURL>",
          Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
  private static final Pattern XML_IGD_DEVICE =
      Pattern.compile(
          "urn:schemas-upnp-org:(device:InternetGatewayDevice|device:WANConnectionDevice|service:WANIPConnection|service:WANPPPConnection)",
          Pattern.CASE_INSENSITIVE);
  private static final Pattern XML_EXT_IP =
      Pattern.compile("<NewExternalIPAddress>([^<]+)</NewExternalIPAddress>", Pattern.CASE_INSENSITIVE);
  private static final Pattern HTML_TITLE =
      Pattern.compile("<title>([^<]{1,64})</title>", Pattern.CASE_INSENSITIVE);

  public record UpnpResult(
      String routerFingerprint,
      String wanIpv4,
      boolean portMapped,
      String controlServiceType) {}

  public record StartupNetworkReport(
      String localStableIpv6,
      String localLanIpv4,
      String gatewayUrl,
      String routerFingerprint,
      String ispAsn,
      String ispName,
      String observedPublicIpv6,
      String observedPublicIpv4,
      String ipv4Status, // PUBLIC, NAT, CGNAT, NONE
      String ipv6Status, // PUBLIC, NONE
      boolean upnpPortMapped,
      PortTestResponse ipv6PortTest,
      PortTestResponse ipv4PortTest) {

    public boolean anyReachable() {
      return ipv6Reachable() || ipv4Reachable();
    }

    public boolean ipv6Reachable() {
      return ipv6PortTest != null && ipv6PortTest.reachable();
    }

    public boolean ipv4Reachable() {
      return ipv4PortTest != null && ipv4PortTest.reachable();
    }

    public String primaryFailureMode() {
      if (ipv6PortTest != null && !ipv6PortTest.reachable()) {
        return ipv6PortTest.failureMode();
      }
      if (ipv4PortTest != null && !ipv4PortTest.reachable()) {
        return ipv4PortTest.failureMode();
      }
      return "NO_PUBLIC_IP";
    }

    public GetHelpRequest toGetHelpRequest() {
      return new GetHelpRequest(
          BrokerApiClient.detectClientOsEnum(),
          routerFingerprint == null ? "Home Router" : routerFingerprint,
          ipv4Status,
          ipv6Status,
          primaryFailureMode());
    }

    public String interpolateGuidePlaceholders(String markdown) {
      if (markdown == null) {
        return "";
      }
      return markdown
          .replace(
              "{{LOCAL_IPV6}}",
              localStableIpv6 != null
                  ? localStableIpv6
                  : (observedPublicIpv6 != null ? observedPublicIpv6 : "<your-computer-ipv6>"))
          .replace(
              "{{LOCAL_IPV4}}",
              localLanIpv4 != null ? localLanIpv4 : "<your-computer-lan-ipv4>")
          .replace(
              "{{GATEWAY_URL}}",
              gatewayUrl != null ? gatewayUrl : "your router's admin page");
    }
  }

  private NetworkInspector() {}

  public static StartupNetworkReport runStartupCheck(
      BrokerApiClient broker,
      MultiSiteWebServer localWebServer,
      int externalPort,
      boolean attemptUpnpIpv4,
      Consumer<String> debugLog) {
    Consumer<String> log = debugLog != null ? debugLog : s -> {};

    List<Inet6Address> v6Candidates = IpUtil.discoverLocalGlobalIpv6Candidates();
    log.accept(
        "[NET] Local global IPv6 candidates ("
            + v6Candidates.size()
            + "): "
            + v6Candidates.stream().map(IpUtil::normalizeIp).toList());
    String localStableV6 =
        v6Candidates.isEmpty() ? null : IpUtil.normalizeIp(v6Candidates.get(0));

    String localLanV4 = discoverLocalLanIpv4().orElse(null);
    Optional<String> gatewayIpOpt = discoverDefaultGatewayIpv4();
    String gatewayIp = gatewayIpOpt.orElse(null);
    String gatewayUrl = gatewayIp != null ? ("http://" + gatewayIp) : null;
    log.accept(
        "[NET] Local LAN IPv4="
            + (localLanV4 == null ? "none" : localLanV4)
            + ", Default Gateway="
            + (gatewayIp == null ? "undetected" : gatewayIp));

    // 1. UPnP SSDP router discovery + optional TCP 443 AddPortMapping
    UpnpResult upnp =
        discoverUpnpAndOptionallyMap(
            localLanV4,
            gatewayIp,
            externalPort,
            localWebServer.boundHttpsPort(),
            attemptUpnpIpv4,
            log);

    String routerName = upnp.routerFingerprint();
    if ((routerName == null || routerName.isBlank()) && gatewayUrl != null) {
      routerName = probeGatewayHttpTitle(gatewayUrl, log).orElse(null);
    }
    if (routerName == null || routerName.isBlank()) {
      routerName = "Home Router";
    }
    log.accept("[NET] Selected router fingerprint: '" + routerName + "'");

    // 2. Dual-stack whoami against v6. and v4.
    WhoAmIResponse whoV6 = null;
    try {
      whoV6 = broker.whoAmIV6();
      log.accept(
          "[NET] v6.whoami observedIp="
              + whoV6.observedIp()
              + " prefix="
              + whoV6.networkPrefix()
              + " isp="
              + whoV6.ispName()
              + " ("
              + whoV6.ispAsn()
              + ")");
    } catch (Exception e) {
      log.accept("[NET] v6.whoami unreachable: " + e.getMessage());
    }

    WhoAmIResponse whoV4 = null;
    try {
      whoV4 = broker.whoAmIV4();
      log.accept(
          "[NET] v4.whoami observedIp="
              + whoV4.observedIp()
              + " isp="
              + whoV4.ispName()
              + " ("
              + whoV4.ispAsn()
              + ")");
    } catch (Exception e) {
      log.accept("[NET] v4.whoami unreachable: " + e.getMessage());
    }

    String ispAsn =
        whoV6 != null
            ? whoV6.ispAsn()
            : (whoV4 != null ? whoV4.ispAsn() : "UNKNOWN");
    String ispName =
        whoV6 != null
            ? whoV6.ispName()
            : (whoV4 != null ? whoV4.ispName() : "Unknown ISP");

    String obsV6 = whoV6 == null ? null : whoV6.observedIp();
    String obsV4 = whoV4 == null ? null : whoV4.observedIp();

    // Pick first stable candidate IPv6 within the observed /64
    String targetV6 = localStableV6;
    if (obsV6 != null) {
      Optional<InetAddress> obsAddr = IpUtil.parseLiteral(obsV6);
      if (obsAddr.isPresent()) {
        String matchedCandidate = null;
        for (Inet6Address cand : v6Candidates) {
          if (IpUtil.inSameIpv6Prefix(cand, obsAddr.get(), 64)) {
            matchedCandidate = IpUtil.normalizeIp(cand);
            break;
          }
        }
        targetV6 = (matchedCandidate != null) ? matchedCandidate : obsV6;
      }
    }

    String ipv6Status = (obsV6 != null) ? "PUBLIC" : "NONE";
    String ipv4Status = classifyIpv4Status(localLanV4, obsV4, upnp.wanIpv4());
    log.accept(
        "[NET] Target IPv6="
            + (targetV6 == null ? "none" : targetV6)
            + " (status="
            + ipv6Status
            + "), IPv4 status="
            + ipv4Status);
    if (targetV6 != null) {
      IpUtil.parseLiteral(targetV6)
          .filter(Inet6Address.class::isInstance)
          .map(Inet6Address.class::cast)
          .filter(IpUtil::isModifiedEui64)
          .ifPresent(
              a ->
                  log.accept(
                      "[NET] Note: Your OS is embedding your network card's MAC address in its IPv6 address (EUI-64); enable stable-privacy addressing if you want to hide hardware vendor info."));
    }

    // 3. Live 2-step Port Tests on port 443 (with 1 automatic retry on TIMEOUT in case user is clicking OS firewall popup!)
    PortTestResponse v6Test = null;
    if (obsV6 != null && targetV6 != null) {
      v6Test = runProbeWithSingleTimeoutRetry(broker, localWebServer, "IPV6", targetV6, log);
    }

    PortTestResponse v4Test = null;
    if (obsV4 != null && !"CGNAT".equals(ipv4Status)) {
      // Only pause-retry IPv4 if IPv6 didn't already succeed (keeps startup snappy!)
      if (v6Test != null && v6Test.reachable()) {
        try {
          v4Test = broker.runTwoStepPortTest("IPV4", obsV4, localWebServer);
        } catch (Exception e) {
          v4Test = new PortTestResponse(false, obsV4, "IPV4", "TIMEOUT", e.getMessage(), 0L);
        }
      } else {
        v4Test = runProbeWithSingleTimeoutRetry(broker, localWebServer, "IPV4", obsV4, log);
      }
    }

    return new StartupNetworkReport(
        targetV6,
        localLanV4,
        gatewayUrl,
        routerName,
        ispAsn,
        ispName,
        obsV6,
        obsV4,
        ipv4Status,
        ipv6Status,
        upnp.portMapped(),
        v6Test,
        v4Test);
  }

  private static PortTestResponse runProbeWithSingleTimeoutRetry(
      BrokerApiClient broker,
      MultiSiteWebServer localWebServer,
      String family,
      String targetIp,
      Consumer<String> log) {
    PortTestResponse first;
    try {
      log.accept("[PROBE] Testing " + family + " port " + localWebServer.boundHttpsPort() + " on " + targetIp + "...");
      first = broker.runTwoStepPortTest(family, targetIp, localWebServer);
    } catch (Exception e) {
      first = new PortTestResponse(false, targetIp, family, "TIMEOUT", e.getMessage(), 0L);
    }
    if (first.reachable() || !"TIMEOUT".equals(first.failureMode())) {
      return first;
    }
    log.accept(
        "[PROBE] First "
            + family
            + " probe timed out (waiting 3.5s and retrying once in case OS firewall prompt was open)...");
    try {
      Thread.sleep(3500L);
      return broker.runTwoStepPortTest(family, targetIp, localWebServer);
    } catch (Exception e) {
      return first;
    }
  }

  private static String classifyIpv4Status(
      String localLanV4, String observedPublicV4, String upnpWanV4) {
    if (observedPublicV4 == null) {
      return "NONE";
    }
    if (localLanV4 != null && localLanV4.equals(observedPublicV4)) {
      return "PUBLIC";
    }
    if (upnpWanV4 != null && !upnpWanV4.isBlank()) {
      Optional<InetAddress> parsed = IpUtil.parseLiteral(upnpWanV4);
      if (parsed.isPresent() && parsed.get() instanceof Inet4Address v4) {
        if (IpUtil.isCgnatIpv4(v4) || !upnpWanV4.equals(observedPublicV4)) {
          return "CGNAT";
        }
      }
    }
    return "NAT";
  }

  /**
   * Returns true ONLY if the UPnP device description XML actually exposes a WAN connection
   * control service (WANIPConnection / WANPPPConnection) AND, whenever the machine's Default
   * Gateway IP is known, lives at that Default Gateway IP.
   *
   * Filters out managed LAN switches (such as NETGEAR GS110EMX at 10.3.0.22/.23 whose firmware
   * falsely advertises <deviceType>InternetGatewayDevice</deviceType>!), printers, and NAS boxes.
   */
  public static boolean isGatewayUpnpDevice(
      String xml, String responderHostIp, String defaultGatewayIp) {
    if (xml == null || xml.isBlank()) {
      return false;
    }
    if (defaultGatewayIp != null
        && !defaultGatewayIp.isBlank()
        && responderHostIp != null
        && !defaultGatewayIp.equals(responderHostIp)) {
      return false;
    }
    return XML_CONTROL_URL.matcher(xml).find()
        || (defaultGatewayIp != null && defaultGatewayIp.equals(responderHostIp));
  }

  /**
   * Sends a UDP SSDP M-SEARCH and collects ALL responses within the discovery window,
   * selecting only genuine InternetGatewayDevice routers (ignoring LAN switches/printers).
   */
  public static UpnpResult discoverUpnpAndOptionallyMap(
      String localLanIpv4,
      String defaultGatewayIp,
      int externalPort,
      int internalPort,
      boolean attemptPortMap,
      Consumer<String> log) {
    String ssdpQuery =
        "M-SEARCH * HTTP/1.1\r\n"
            + "HOST: 239.255.255.250:1900\r\n"
            + "MAN: \"ssdp:discover\"\r\n"
            + "MX: 1\r\n"
            + "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";

    Set<String> locationUrls = new LinkedHashSet<>();
    try (DatagramSocket sock = new DatagramSocket()) {
      byte[] out = ssdpQuery.getBytes(StandardCharsets.US_ASCII);
      DatagramPacket pkt =
          new DatagramPacket(
              out, out.length, new InetSocketAddress("239.255.255.250", 1900));
      sock.send(pkt);

      long deadline = System.currentTimeMillis() + 1300L;
      byte[] buf = new byte[2048];
      while (System.currentTimeMillis() < deadline && locationUrls.size() < 8) {
        int rem = (int) Math.max(100L, deadline - System.currentTimeMillis());
        sock.setSoTimeout(rem);
        DatagramPacket resp = new DatagramPacket(buf, buf.length);
        try {
          sock.receive(resp);
        } catch (SocketTimeoutException done) {
          break;
        }
        String headers =
            new String(resp.getData(), 0, resp.getLength(), StandardCharsets.UTF_8);
        for (String line : headers.split("\r?\n")) {
          if (line.toLowerCase(Locale.ROOT).startsWith("location:")) {
            String loc = line.substring("location:".length()).trim();
            if (!loc.isEmpty()) {
              locationUrls.add(loc);
            }
          }
        }
      }
    } catch (Exception e) {
      log.accept("[UPnP] SSDP discovery skipped/error: " + e.getMessage());
      return new UpnpResult(null, null, false, null);
    }

    if (locationUrls.isEmpty()) {
      log.accept("[UPnP] No SSDP responses received on LAN.");
      return new UpnpResult(null, null, false, null);
    }

    HttpClient http =
        HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
    for (String locationUrl : locationUrls) {
      try {
        URI descUri = URI.create(locationUrl);
        String responderHost = descUri.getHost();
        HttpResponse<String> descResp =
            http.send(
                HttpRequest.newBuilder(descUri).timeout(Duration.ofSeconds(2)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        if (descResp.statusCode() != 200) {
          continue;
        }
        String xml = descResp.body();
        String mfg = extractFirst(XML_MANUFACTURER, xml);
        String model = extractFirst(XML_MODEL, xml);
        String fingerprint = combineVendorModel(mfg, model);

        if (!isGatewayUpnpDevice(xml, responderHost, defaultGatewayIp)) {
          log.accept(
              "[UPnP] Ignoring non-gateway LAN device '"
                  + fingerprint
                  + "' at "
                  + responderHost
                  + " (not an InternetGatewayDevice and not default gateway "
                  + defaultGatewayIp
                  + ")");
          continue;
        }

        log.accept("[UPnP] Found gateway device '" + fingerprint + "' at " + locationUrl);
        Matcher ctrl = XML_CONTROL_URL.matcher(xml);
        if (!ctrl.find()) {
          return new UpnpResult(fingerprint, null, false, null);
        }
        String serviceType =
            "urn:schemas-upnp-org:service:" + ctrl.group(1) + ":1";
        URI controlUri = descUri.resolve(ctrl.group(2).trim());

        String wanIp = queryUpnpExternalIp(http, controlUri, serviceType);
        boolean mapped = false;
        if (attemptPortMap && localLanIpv4 != null && externalPort > 0 && internalPort > 0) {
          mapped =
              requestUpnpPortMapping(
                  http, controlUri, serviceType, externalPort, localLanIpv4, internalPort);
          log.accept(
              "[UPnP] AddPortMapping TCP "
                  + externalPort
                  + " -> "
                  + localLanIpv4
                  + ":"
                  + internalPort
                  + " result="
                  + mapped
                  + ", wanIp="
                  + wanIp);
        }
        return new UpnpResult(fingerprint, wanIp, mapped, serviceType);
      } catch (Exception e) {
        log.accept("[UPnP] Failed reading " + locationUrl + ": " + e.getMessage());
      }
    }
    return new UpnpResult(null, null, false, null);
  }

  private static String queryUpnpExternalIp(
      HttpClient http, URI controlUri, String serviceType) {
    String soap =
        "<?xml version=\"1.0\"?>"
            + "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
            + "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
            + "<s:Body><u:GetExternalIPAddress xmlns:u=\""
            + serviceType
            + "\"/></s:Body></s:Envelope>";
    try {
      HttpResponse<String> resp =
          http.send(
              HttpRequest.newBuilder(controlUri)
                  .timeout(Duration.ofSeconds(2))
                  .header("Content-Type", "text/xml; charset=\"utf-8\"")
                  .header("SOAPAction", "\"" + serviceType + "#GetExternalIPAddress\"")
                  .POST(HttpRequest.BodyPublishers.ofString(soap))
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      if (resp.statusCode() == 200) {
        return extractFirst(XML_EXT_IP, resp.body());
      }
    } catch (Exception ignored) {
    }
    return null;
  }

  private static boolean requestUpnpPortMapping(
      HttpClient http,
      URI controlUri,
      String serviceType,
      int extPort,
      String internalClientIp,
      int intPort) {
    String soap =
        "<?xml version=\"1.0\"?>"
            + "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
            + "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
            + "<s:Body><u:AddPortMapping xmlns:u=\""
            + serviceType
            + "\">"
            + "<NewRemoteHost></NewRemoteHost>"
            + "<NewExternalPort>"
            + extPort
            + "</NewExternalPort>"
            + "<NewProtocol>TCP</NewProtocol>"
            + "<NewInternalPort>"
            + intPort
            + "</NewInternalPort>"
            + "<NewInternalClient>"
            + internalClientIp
            + "</NewInternalClient>"
            + "<NewEnabled>1</NewEnabled>"
            + "<NewPortMappingDescription>ScrapHost HTTPS</NewPortMappingDescription>"
            + "<NewLeaseDuration>3600</NewLeaseDuration>"
            + "</u:AddPortMapping></s:Body></s:Envelope>";
    try {
      HttpResponse<String> resp =
          http.send(
              HttpRequest.newBuilder(controlUri)
                  .timeout(Duration.ofSeconds(3))
                  .header("Content-Type", "text/xml; charset=\"utf-8\"")
                  .header("SOAPAction", "\"" + serviceType + "#AddPortMapping\"")
                  .POST(HttpRequest.BodyPublishers.ofString(soap))
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      return resp.statusCode() == 200;
    } catch (Exception ignored) {
      return false;
    }
  }

  private static Optional<String> probeGatewayHttpTitle(
      String gatewayUrl, Consumer<String> log) {
    try {
      HttpClient http =
          HttpClient.newBuilder().connectTimeout(Duration.ofMillis(900)).build();
      HttpResponse<String> resp =
          http.send(
              HttpRequest.newBuilder(URI.create(gatewayUrl))
                  .timeout(Duration.ofMillis(1200))
                  .GET()
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      String title = extractFirst(HTML_TITLE, resp.body());
      log.accept(
          "[NET] Gateway HTTP probe "
              + gatewayUrl
              + " -> HTTP "
              + resp.statusCode()
              + ", title='"
              + (title == null ? "" : title)
              + "'");
      if (title != null
          && !title.isBlank()
          && !title.equalsIgnoreCase("Login")
          && !title.equalsIgnoreCase("Web Management")) {
        return Optional.of(title.trim());
      }
      Optional<String> srv = resp.headers().firstValue("Server");
      if (srv.isPresent() && !srv.get().isBlank()) {
        return Optional.of(srv.get().trim());
      }
    } catch (Exception e) {
      log.accept("[NET] Gateway HTTP probe " + gatewayUrl + " skipped: " + e.getMessage());
    }
    return Optional.empty();
  }

  public static Optional<String> discoverLocalLanIpv4() {
    try (DatagramSocket s = new DatagramSocket()) {
      s.connect(InetAddress.getByAddress(new byte[] {1, 1, 1, 1}), 53);
      InetAddress local = s.getLocalAddress();
      if (local instanceof Inet4Address v4 && !v4.isLoopbackAddress() && !v4.isAnyLocalAddress()) {
        return Optional.of(v4.getHostAddress());
      }
    } catch (Exception ignored) {
    }
    try {
      var nics = NetworkInterface.getNetworkInterfaces();
      if (nics != null) {
        for (NetworkInterface nic : Collections.list(nics)) {
          if (!nic.isUp() || nic.isLoopback()) {
            continue;
          }
          for (InetAddress addr : Collections.list(nic.getInetAddresses())) {
            if (addr instanceof Inet4Address v4 && !v4.isLoopbackAddress()) {
              return Optional.of(v4.getHostAddress());
            }
          }
        }
      }
    } catch (Exception ignored) {
    }
    return Optional.empty();
  }

  /**
   * Discovers the actual IPv4 default gateway across Linux, Windows, and macOS
   * (never guessing a fake 192.168.1.1 address if the user is on 10.x.x.x or 172.16.x.x).
   */
  public static Optional<String> discoverDefaultGatewayIpv4() {
    // 1. Linux: /proc/net/route
    Path procRoute = Path.of("/proc/net/route");
    if (Files.isReadable(procRoute)) {
      try {
        for (String line : Files.readAllLines(procRoute)) {
          String[] cols = line.trim().split("\\s+");
          if (cols.length >= 3 && "00000000".equals(cols[1]) && !"00000000".equals(cols[2])) {
            long hex = Long.parseLong(cols[2], 16);
            String gw =
                (hex & 0xFF)
                    + "."
                    + ((hex >> 8) & 0xFF)
                    + "."
                    + ((hex >> 16) & 0xFF)
                    + "."
                    + ((hex >> 24) & 0xFF);
            return Optional.of(gw);
          }
        }
      } catch (IOException | NumberFormatException ignored) {
      }
    }

    String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);

    // 2. Windows: `route print -4 0.0.0.0`
    if (os.contains("win")) {
      try {
        Process p =
            new ProcessBuilder("route", "print", "-4", "0.0.0.0")
                .redirectErrorStream(true)
                .start();
        byte[] out = p.getInputStream().readAllBytes();
        p.waitFor(3, TimeUnit.SECONDS);
        Optional<String> gw =
            parseWindowsRoutePrintGateway(new String(out, StandardCharsets.UTF_8));
        if (gw.isPresent()) {
          return gw;
        }
      } catch (Exception ignored) {
      }
    }

    // 3. macOS / BSD: `route -n get default`
    if (os.contains("mac") || os.contains("darwin")) {
      try {
        Process p =
            new ProcessBuilder("route", "-n", "get", "default")
                .redirectErrorStream(true)
                .start();
        byte[] out = p.getInputStream().readAllBytes();
        p.waitFor(3, TimeUnit.SECONDS);
        Optional<String> gw =
            parseMacRouteGetGateway(new String(out, StandardCharsets.UTF_8));
        if (gw.isPresent()) {
          return gw;
        }
      } catch (Exception ignored) {
      }
    }

    return Optional.empty();
  }

  public static Optional<String> parseWindowsRoutePrintGateway(String routeOutput) {
    if (routeOutput == null) {
      return Optional.empty();
    }
    for (String line : routeOutput.split("\r?\n")) {
      String[] cols = line.trim().split("\\s+");
      // Active Routes row: 0.0.0.0   0.0.0.0   <GatewayIP>   <InterfaceIP>   <Metric>
      if (cols.length >= 4 && "0.0.0.0".equals(cols[0]) && "0.0.0.0".equals(cols[1])) {
        Optional<InetAddress> gw = IpUtil.parseLiteral(cols[2]);
        if (gw.isPresent() && gw.get() instanceof Inet4Address v4 && !v4.isAnyLocalAddress()) {
          return Optional.of(v4.getHostAddress());
        }
      }
    }
    return Optional.empty();
  }

  public static Optional<String> parseMacRouteGetGateway(String routeOutput) {
    if (routeOutput == null) {
      return Optional.empty();
    }
    for (String line : routeOutput.split("\r?\n")) {
      String t = line.trim();
      if (t.toLowerCase(Locale.ROOT).startsWith("gateway:")) {
        String candidate = t.substring("gateway:".length()).trim();
        Optional<InetAddress> gw = IpUtil.parseLiteral(candidate);
        if (gw.isPresent() && gw.get() instanceof Inet4Address v4) {
          return Optional.of(v4.getHostAddress());
        }
      }
    }
    return Optional.empty();
  }

  private static String extractFirst(Pattern p, String input) {
    if (input == null) {
      return null;
    }
    Matcher m = p.matcher(input);
    return m.find() ? m.group(1).trim() : null;
  }

  private static String combineVendorModel(String mfg, String model) {
    if ((mfg == null || mfg.isBlank()) && (model == null || model.isBlank())) {
      return null;
    }
    if (mfg == null || mfg.isBlank()) {
      return model;
    }
    if (model == null || model.isBlank()) {
      return mfg;
    }
    if (model.toLowerCase(Locale.ROOT).startsWith(mfg.toLowerCase(Locale.ROOT))) {
      return model;
    }
    return mfg + " " + model;
  }
}
