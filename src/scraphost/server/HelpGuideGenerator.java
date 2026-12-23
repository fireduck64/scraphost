package scraphost.server;

import com.fasterxml.jackson.databind.JsonNode;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import scraphost.common.JsonUtil;

/**
 * Generates non-PII router/ISP port-443 setup guides using Gemini (with Google Search
 * grounding enabled) when configured, or falls back cleanly to a structured template.
 */
public interface HelpGuideGenerator {
  record GeneratedGuide(String markdown, String modelName) {}

  GeneratedGuide generate(
      String clientOs,
      String routerType,
      String ispAsn,
      String ispName,
      String ipv4Status,
      String ipv6Status,
      String portFailureMode)
      throws Exception;

  final class GeminiOrFallbackGenerator implements HelpGuideGenerator {
    public static final String DEFAULT_MODEL = "gemini-4-neon";
    private final String geminiApiKey;
    private final String modelName;
    private final HttpClient httpClient;

    public GeminiOrFallbackGenerator(String geminiApiKey) {
      this(
          geminiApiKey,
          System.getenv().getOrDefault("SCRAPHOST_GEMINI_MODEL", DEFAULT_MODEL));
    }

    public GeminiOrFallbackGenerator(String geminiApiKey, String modelName) {
      this.geminiApiKey = geminiApiKey == null ? "" : geminiApiKey.trim();
      this.modelName =
          (modelName == null || modelName.isBlank()) ? DEFAULT_MODEL : modelName.trim();
      this.httpClient =
          HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15)).build();
    }

    @Override
    public GeneratedGuide generate(
        String clientOs,
        String routerType,
        String ispAsn,
        String ispName,
        String ipv4Status,
        String ipv6Status,
        String portFailureMode)
        throws Exception {
      if (geminiApiKey.isEmpty()) {
        return new GeneratedGuide(
            buildFallbackGuide(
                clientOs, routerType, ispAsn, ispName, ipv4Status, ipv6Status, portFailureMode),
            "builtin-fallback");
      }

      String prompt =
          "Write a concise, crafty, accurate step-by-step guide in Markdown helping a home user "
              + "open inbound HTTPS TCP port 443 for a self-hosted web server.\n"
              + "Use Google Search to check the real admin UI menu names for this specific router model "
              + "and any known IPv6/CGNAT quirks for this ISP.\n\n"
              + "Detected setup (non-PII):\n"
              + "- Client OS: " + clientOs + "\n"
              + "- Router Model/Brand: " + routerType + "\n"
              + "- ISP: " + ispName + " (" + ispAsn + ")\n"
              + "- IPv4 State: " + ipv4Status + "\n"
              + "- IPv6 State: " + ipv6Status + "\n"
              + "- Port 443 Test Result: " + portFailureMode + "\n\n"
              + "Rules:\n"
              + "1. Use exact placeholders {{GATEWAY_URL}}, {{LOCAL_IPV6}}, and {{LOCAL_IPV4}} wherever the user "
              + "needs to open their router admin page or paste their machine's address (the client UI substitutes these locally).\n"
              + "2. If IPv6 State is PUBLIC, prioritize opening an IPv6 Firewall Pinhole / Access Rule allowing inbound TCP port 443 to {{LOCAL_IPV6}}.\n"
              + "3. If IPv4 State is CGNAT, explicitly warn that IPv4 port forwarding cannot work behind ISP CGNAT, so IPv6 (or asking the ISP to opt out of CGNAT) is the path.\n"
              + "4. Include a quick OS host-firewall check for " + clientOs + " if Port 443 Test Result is CONN_REFUSED.\n"
              + "5. Keep it practical, friendly, plain-English, and under 400 words.";

      Map<String, Object> payload = new LinkedHashMap<>();
      payload.put(
          "contents",
          List.of(
              Map.of(
                  "role", "user",
                  "parts", List.of(Map.of("text", prompt)))));
      payload.put("tools", List.of(Map.of("google_search", Map.of())));

      URI uri =
          URI.create(
              "https://generativelanguage.googleapis.com/v1beta/models/"
                  + modelName
                  + ":generateContent?key="
                  + geminiApiKey);

      HttpRequest req =
          HttpRequest.newBuilder(uri)
              .timeout(Duration.ofSeconds(60))
              .header("Content-Type", "application/json")
              .POST(HttpRequest.BodyPublishers.ofString(JsonUtil.toJson(payload)))
              .build();

      HttpResponse<String> resp =
          httpClient.send(req, HttpResponse.BodyHandlers.ofString());
      if (resp.statusCode() != 200) {
        throw new IllegalStateException(
            "Gemini API (" + modelName + ") returned HTTP " + resp.statusCode() + ": " + resp.body());
      }
      JsonNode root = JsonUtil.mapper().readTree(resp.body());
      String text = extractGroundedMarkdown(root);
      if (text.isEmpty()) {
        throw new IllegalStateException("Gemini API returned empty text");
      }
      return new GeneratedGuide(text, modelName);
    }

    /**
     * Extracts final non-thought Markdown text parts from a Gemini response and appends
     * any Google Search grounding citation links.
     */
    public static String extractGroundedMarkdown(JsonNode root) {
      JsonNode candidate = root.path("candidates").path(0);
      JsonNode parts = candidate.path("content").path("parts");
      StringBuilder text = new StringBuilder();
      if (parts.isArray()) {
        for (JsonNode part : parts) {
          if (part.path("thought").asBoolean(false)) {
            continue;
          }
          String chunk = part.path("text").asText("");
          if (!chunk.isEmpty()) {
            text.append(chunk);
          }
        }
      }
      String body = text.toString().trim();
      if (body.isEmpty()) {
        return "";
      }

      JsonNode chunks = candidate.path("groundingMetadata").path("groundingChunks");
      Map<String, String> uniqueSources = new LinkedHashMap<>();
      if (chunks.isArray()) {
        for (JsonNode ch : chunks) {
          JsonNode web = ch.path("web");
          String uri = web.path("uri").asText("").trim();
          String title = web.path("title").asText("").trim();
          if (!uri.isEmpty() && (uri.startsWith("https://") || uri.startsWith("http://"))) {
            uniqueSources.putIfAbsent(uri, title.isEmpty() ? uri : title);
          }
          if (uniqueSources.size() >= 4) {
            break;
          }
        }
      }

      if (!uniqueSources.isEmpty()) {
        StringBuilder refs = new StringBuilder(body).append("\n\n#### Sources\n");
        for (var entry : uniqueSources.entrySet()) {
          refs.append("- [")
              .append(entry.getValue().replace("[", "(").replace("]", ")"))
              .append("](")
              .append(entry.getKey())
              .append(")\n");
        }
        return refs.toString();
      }
      return body;
    }

    public static String buildFallbackGuide(
        String clientOs,
        String routerType,
        String ispAsn,
        String ispName,
        String ipv4Status,
        String ipv6Status,
        String portFailureMode) {
      StringBuilder sb = new StringBuilder();
      sb.append("### Opening Port 443 on ").append(routerType)
          .append(" (").append(ispName).append(")\n\n");

      if ("PUBLIC".equals(ipv6Status)) {
        sb.append("Your computer has working public IPv6! Home routers block unsolicited inbound IPv6 ")
            .append("connections by default even without NAT.\n\n")
            .append("1. Open your router settings at **{{GATEWAY_URL}}**.\n")
            .append("2. Look under **Security / Firewall / IPv6 Firewall** (sometimes called *IPv6 Pinholes* or *Access Control*).\n")
            .append("3. Add an **Allow Inbound** rule:\n")
            .append("   - **Protocol:** TCP\n")
            .append("   - **Destination Port:** `443`\n")
            .append("   - **Destination IPv6 Address:** `{{LOCAL_IPV6}}`\n");
      } else if ("CGNAT".equals(ipv4Status)) {
        sb.append("- **Heads up:** ").append(ispName)
            .append(" currently places your IPv4 connection behind **Carrier-Grade NAT (CGNAT)**, ")
            .append("and no public IPv6 address was detected.\n")
            .append("- Check **{{GATEWAY_URL}}** under **WAN / Internet / IPv6** and make sure **IPv6 (DHCPv6-PD / SLAAC)** is enabled.\n")
            .append("- If your ISP does not route IPv6 yet, call ").append(ispName)
            .append(" support to ask for working IPv6 or a public non-CGNAT IPv4 address.\n");
      } else {
        sb.append("1. Open your router settings at **{{GATEWAY_URL}}**.\n")
            .append("2. Open **Port Forwarding / Virtual Server**.\n")
            .append("3. Forward external **TCP port 443** to internal IP **`{{LOCAL_IPV4}}`** port **`443`**.\n");
      }

      if ("CONN_REFUSED".equals(portFailureMode)) {
        sb.append("\n**Local Firewall Note (").append(clientOs).append("):** ")
            .append("Packets reached your network, so your router may already be open—verify your ")
            .append(clientOs).append(" host firewall allows ScrapHost on TCP 443.\n");
      }
      sb.append("\nOnce saved, click **Re-test Connection** below.");
      return sb.toString();
    }
  }
}
