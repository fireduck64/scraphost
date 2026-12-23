package scraphost.common;

import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.StandardConstants;
import javax.net.ssl.X509ExtendedKeyManager;
import scraphost.common.CryptoUtil.CertMaterial;

/**
 * Hot-reloadable TLS SNI KeyManager supporting multiple hosted domains/subdomains
 * on a single port 443 socket, falling back cleanly to a self-signed certificate
 * for pre-ACME IP probes or unknown SNI names.
 */
public final class DynamicSniKeyManager extends X509ExtendedKeyManager {
  private static final String DEFAULT_ALIAS = "__default__";

  private final Map<String, CertMaterial> certsByHost = new ConcurrentHashMap<>();
  private volatile CertMaterial defaultCert;

  public DynamicSniKeyManager(CertMaterial defaultCert) {
    this.defaultCert = defaultCert;
  }

  public void putSiteCert(String fqdn, CertMaterial material) {
    certsByHost.put(normalizeHost(fqdn), material);
  }

  public void removeSiteCert(String fqdn) {
    certsByHost.remove(normalizeHost(fqdn));
  }

  public void setDefaultCert(CertMaterial defaultCert) {
    this.defaultCert = defaultCert;
  }

  public boolean hasSiteCert(String fqdn) {
    return certsByHost.containsKey(normalizeHost(fqdn));
  }

  public SSLContext buildServerSslContext() {
    try {
      SSLContext ctx = SSLContext.getInstance("TLS");
      ctx.init(new KeyManager[] {this}, null, null);
      return ctx;
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Failed to initialize TLS SSLContext", e);
    }
  }

  @Override
  public String chooseEngineServerAlias(
      String keyType, Principal[] issuers, SSLEngine engine) {
    String requestedHost = extractSniHost(engine);
    String matched = matchAlias(requestedHost, keyType);
    return matched;
  }

  @Override
  public String chooseServerAlias(
      String keyType, Principal[] issuers, Socket socket) {
    String requestedHost = null;
    if (socket instanceof SSLSocket sslSocket
        && sslSocket.getHandshakeSession() instanceof ExtendedSSLSession extSession) {
      requestedHost = extractSniFromSession(extSession);
    }
    return matchAlias(requestedHost, keyType);
  }

  private String matchAlias(String requestedHost, String keyType) {
    if (requestedHost != null) {
      String host = normalizeHost(requestedHost);
      CertMaterial exact = certsByHost.get(host);
      if (exact != null && keyMatchesType(exact.privateKey(), keyType)) {
        return host;
      }
      int dot = host.indexOf('.');
      if (dot > 0) {
        String wildcard = "*." + host.substring(dot + 1);
        CertMaterial wild = certsByHost.get(wildcard);
        if (wild != null && keyMatchesType(wild.privateKey(), keyType)) {
          return wildcard;
        }
      }
    }
    if (keyMatchesType(defaultCert.privateKey(), keyType)) {
      return DEFAULT_ALIAS;
    }
    return null;
  }

  private static boolean keyMatchesType(PrivateKey key, String keyType) {
    if (keyType == null) {
      return true;
    }
    String alg = key.getAlgorithm();
    if (keyType.equalsIgnoreCase(alg)) {
      return true;
    }
    return ("EC".equalsIgnoreCase(keyType) && "ECDSA".equalsIgnoreCase(alg))
        || ("ECDSA".equalsIgnoreCase(keyType) && "EC".equalsIgnoreCase(alg));
  }

  private static String extractSniHost(SSLEngine engine) {
    if (engine != null && engine.getHandshakeSession() instanceof ExtendedSSLSession ext) {
      return extractSniFromSession(ext);
    }
    return null;
  }

  private static String extractSniFromSession(ExtendedSSLSession session) {
    for (SNIServerName name : session.getRequestedServerNames()) {
      if (name.getType() == StandardConstants.SNI_HOST_NAME
          && name instanceof SNIHostName hostName) {
        return hostName.getAsciiName();
      }
    }
    return null;
  }

  @Override
  public X509Certificate[] getCertificateChain(String alias) {
    CertMaterial mat = resolveMaterial(alias);
    return mat == null ? null : mat.chain().clone();
  }

  @Override
  public PrivateKey getPrivateKey(String alias) {
    CertMaterial mat = resolveMaterial(alias);
    return mat == null ? null : mat.privateKey();
  }

  @Override
  public String[] getClientAliases(String keyType, Principal[] issuers) {
    return null;
  }

  @Override
  public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
    return null;
  }

  @Override
  public String[] getServerAliases(String keyType, Principal[] issuers) {
    return new String[] {DEFAULT_ALIAS};
  }

  private CertMaterial resolveMaterial(String alias) {
    if (alias == null) {
      return null;
    }
    if (DEFAULT_ALIAS.equals(alias)) {
      return defaultCert;
    }
    return certsByHost.getOrDefault(alias, defaultCert);
  }

  private static String normalizeHost(String host) {
    String h = host.trim().toLowerCase(Locale.ROOT);
    while (h.endsWith(".")) {
      h = h.substring(0, h.length() - 1);
    }
    return h;
  }
}
