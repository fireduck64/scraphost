package scraphost.server;

import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Locale;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import scraphost.common.ApiModels.PortTestResponse;
import scraphost.common.ApiModels.ProbeResponse;
import scraphost.common.CryptoUtil;
import scraphost.common.JsonUtil;
import scraphost.server.ProbeChallengeStore.Challenge;

/**
 * Probes https://<targetIp>:443/.well-known/scraphost-probe/<probeId> and verifies
 * that the running ScrapHost client returns the exact server-issued nonce.
 */
public final class PortProber {
  private static final Duration TIMEOUT = Duration.ofSeconds(4);

  private final int targetPort;
  private final HttpClient httpClient;

  public PortProber() {
    this(443);
  }

  public PortProber(int targetPort) {
    this.targetPort = targetPort;
    this.httpClient =
        HttpClient.newBuilder()
            .sslContext(buildTrustAllSslContext())
            .connectTimeout(TIMEOUT)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
  }

  public int targetPort() {
    return targetPort;
  }

  public PortTestResponse probe(Challenge challenge) {
    long startNanos = System.nanoTime();
    String hostLiteral =
        "IPV6".equals(challenge.ipFamily())
            ? "[" + challenge.targetIp() + "]"
            : challenge.targetIp();
    URI uri =
        URI.create(
            "https://"
                + hostLiteral
                + ":"
                + targetPort
                + "/.well-known/scraphost-probe/"
                + challenge.probeId());

    HttpRequest req =
        HttpRequest.newBuilder(uri)
            .timeout(TIMEOUT)
            .header("User-Agent", "ScrapHost-PortProber/1.0")
            .GET()
            .build();

    try {
      HttpResponse<String> resp =
          httpClient.send(req, HttpResponse.BodyHandlers.ofString());
      long latencyMs = (System.nanoTime() - startNanos) / 1_000_000L;

      if (resp.statusCode() != 200) {
        return new PortTestResponse(
            false,
            challenge.targetIp(),
            challenge.ipFamily(),
            "NONCE_MISMATCH",
            "Port "
                + targetPort
                + " answered HTTP "
                + resp.statusCode()
                + " instead of the expected ScrapHost probe challenge (another service may be using port "
                + targetPort
                + ").",
            latencyMs);
      }

      ProbeResponse body = JsonUtil.fromJson(resp.body(), ProbeResponse.class);
      if (body == null
          || !"scraphost".equals(body.app())
          || !CryptoUtil.constantTimeEquals(challenge.serverNonce(), body.nonce())) {
        return new PortTestResponse(
            false,
            challenge.targetIp(),
            challenge.ipFamily(),
            "NONCE_MISMATCH",
            "A service answered on port "
                + targetPort
                + ", but did not return the matching ScrapHost challenge nonce.",
            latencyMs);
      }

      return new PortTestResponse(
          true,
          challenge.targetIp(),
          challenge.ipFamily(),
          "NONE",
          "Port " + targetPort + " is reachable and verified!",
          latencyMs);
    } catch (Exception e) {
      long latencyMs = (System.nanoTime() - startNanos) / 1_000_000L;
      return classifyException(challenge, e, latencyMs);
    }
  }

  private PortTestResponse classifyException(
      Challenge ch, Throwable err, long latencyMs) {
    Throwable root = err;
    while (root.getCause() != null && root.getCause() != root) {
      root = root.getCause();
    }
    String msg =
        ((err.getMessage() == null ? "" : err.getMessage())
                + " "
                + (root.getMessage() == null ? "" : root.getMessage()))
            .toLowerCase(Locale.ROOT);

    if (root instanceof SSLException || err instanceof SSLException) {
      return new PortTestResponse(
          false,
          ch.targetIp(),
          ch.ipFamily(),
          "TLS_ERROR",
          "Reached TCP port "
              + targetPort
              + ", but TLS handshake failed ("
              + root.getMessage()
              + ").",
          latencyMs);
    }

    if (root instanceof NoRouteToHostException) {
      if ("IPV6".equals(ch.ipFamily())
          && (msg.contains("prohibited") || msg.contains("permission denied"))) {
        return new PortTestResponse(
            false,
            ch.targetIp(),
            ch.ipFamily(),
            "IPV6_ICMP_PROHIBITED",
            "Outbound IPv6 works, but a firewall (likely your home router) actively rejected inbound TCP "
                + targetPort
                + " (ICMPv6 Administratively Prohibited).",
            latencyMs);
      }
      return new PortTestResponse(
          false,
          ch.targetIp(),
          ch.ipFamily(),
          "NO_ROUTE",
          "No route to " + ch.targetIp() + " from the public internet (ISP routing or router firewall block).",
          latencyMs);
    }

    if (root instanceof ConnectException) {
      if (msg.contains("prohibited")) {
        return new PortTestResponse(
            false,
            ch.targetIp(),
            ch.ipFamily(),
            "IPV6_ICMP_PROHIBITED",
            "A firewall actively rejected inbound TCP " + targetPort + " (Administratively Prohibited).",
            latencyMs);
      }
      if (msg.contains("timed out")) {
        return timeoutResponse(ch, latencyMs);
      }
      return new PortTestResponse(
          false,
          ch.targetIp(),
          ch.ipFamily(),
          "CONN_REFUSED",
          "Traffic reached your network, but TCP port "
              + targetPort
              + " refused the connection (check OS firewall or confirm ScrapHost is listening).",
          latencyMs);
    }

    if (err instanceof HttpConnectTimeoutException
        || err instanceof HttpTimeoutException
        || root instanceof SocketTimeoutException) {
      return timeoutResponse(ch, latencyMs);
    }

    return new PortTestResponse(
        false,
        ch.targetIp(),
        ch.ipFamily(),
        "TIMEOUT",
        "Could not connect to " + ch.targetIp() + ":" + targetPort + " (" + root.getClass().getSimpleName() + ").",
        latencyMs);
  }

  private PortTestResponse timeoutResponse(Challenge ch, long latencyMs) {
    String hint =
        "IPV6".equals(ch.ipFamily())
            ? "Connection timed out reaching ["
                + ch.targetIp()
                + "]:"
                + targetPort
                + " (home router IPv6 firewall silently dropping packets, or ISP prefix blackhole)."
            : "Connection timed out reaching "
                + ch.targetIp()
                + ":"
                + targetPort
                + " (home router NAT port forward missing, or ISP CGNAT).";
    return new PortTestResponse(false, ch.targetIp(), ch.ipFamily(), "TIMEOUT", hint, latencyMs);
  }

  private static SSLContext buildTrustAllSslContext() {
    TrustManager trustAll =
        new X509ExtendedTrustManager() {
          @Override
          public void checkClientTrusted(X509Certificate[] chain, String authType) {}

          @Override
          public void checkServerTrusted(X509Certificate[] chain, String authType) {}

          @Override
          public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
          }

          @Override
          public void checkClientTrusted(
              X509Certificate[] chain, String authType, Socket socket) {}

          @Override
          public void checkServerTrusted(
              X509Certificate[] chain, String authType, Socket socket) {}

          @Override
          public void checkClientTrusted(
              X509Certificate[] chain, String authType, SSLEngine engine) {}

          @Override
          public void checkServerTrusted(
              X509Certificate[] chain, String authType, SSLEngine engine) {}
        };
    try {
      SSLContext ctx = SSLContext.getInstance("TLS");
      ctx.init(null, new TrustManager[] {trustAll}, new SecureRandom());
      return ctx;
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Failed building probe SSLContext", e);
    }
  }
}
