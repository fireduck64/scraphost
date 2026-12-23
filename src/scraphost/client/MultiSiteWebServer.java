package scraphost.client;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import org.eclipse.jetty.alpn.server.ALPNServerConnectionFactory;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http2.server.HTTP2ServerConnectionFactory;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.SecureRequestCustomizer;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.SslConnectionFactory;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.ssl.SslContextFactory;
import org.eclipse.jetty.util.thread.QueuedThreadPool;
import scraphost.client.WorkspaceManager.SiteConfig;
import scraphost.common.ApiModels.ProbeResponse;
import scraphost.common.AtomicFiles;
import scraphost.common.CryptoUtil;
import scraphost.common.DynamicSniKeyManager;
import scraphost.common.JsonUtil;
import scraphost.common.TimeUtil;

/**
 * Multi-site HTTPS + HTTP/2 server for the ScrapHost client box:
 * - Dynamic TLS SNI certificate routing across multiple domains/subdomains
 * - Server-issued port-443 probe responder (/.well-known/scraphost-probe/<probeId>)
 * - Static file serving with full HTTP Range video/audio streaming & media auto-index
 * - Minimal folder-based Markdown blog & RSS rendering
 * - Per-site /_admin web interface with invite-link onboarding & sandboxed file CRUD
 */
public final class MultiSiteWebServer implements AutoCloseable {
  private static final String SESSION_COOKIE = "scraphost_admin_sid";
  private static final long SESSION_TTL_SECONDS = 12 * 3600L;

  private record ArmedProbe(String serverNonce, Instant expiresAt) {}

  private record AdminSession(String fqdn, String username, Instant expiresAt) {}

  public record AdminFileItem(
      String name, boolean directory, long sizeBytes, String modifiedAt) {}

  public record AdminListResponse(
      String fqdn,
      String path,
      boolean isBlog,
      long usedBytes,
      long quotaBytes,
      List<AdminFileItem> items) {}

  public record AdminTextPayload(String path, String content) {}

  public record AdminRenamePayload(String path, String newName) {}

  public record AdminBlogInitPayload(String path, String title, String description) {}

  public record AdminNewPostPayload(String path, String title, String markdown) {}

  private final WorkspaceManager workspace;
  private final DynamicSniKeyManager sniKeyManager;
  private final Server jetty;
  private final ServerConnector httpsConnector;
  private final Map<String, ArmedProbe> armedProbes = new ConcurrentHashMap<>();
  private final Map<String, String> acmeHttp01Tokens = new ConcurrentHashMap<>();
  private final Map<String, AdminSession> adminSessions = new ConcurrentHashMap<>();

  public MultiSiteWebServer(WorkspaceManager workspace, int httpsPort) {
    this.workspace = workspace;
    this.sniKeyManager =
        new DynamicSniKeyManager(CryptoUtil.generateSelfSignedCert("scraphost.local"));
    reloadAllSiteCerts();

    QueuedThreadPool pool = new QueuedThreadPool();
    pool.setVirtualThreadsExecutor(Executors.newVirtualThreadPerTaskExecutor());
    this.jetty = new Server(pool);

    HttpConfiguration httpCfg = new HttpConfiguration();
    httpCfg.setSendServerVersion(false);
    httpCfg.addCustomizer(new SecureRequestCustomizer(false));

    SslContextFactory.Server ssl = new SslContextFactory.Server();
    ssl.setSslContext(sniKeyManager.buildServerSslContext());

    HTTP2ServerConnectionFactory h2 = new HTTP2ServerConnectionFactory(httpCfg);
    ALPNServerConnectionFactory alpn = new ALPNServerConnectionFactory();
    alpn.setDefaultProtocol("http/1.1");
    SslConnectionFactory tls = new SslConnectionFactory(ssl, alpn.getProtocol());

    this.httpsConnector =
        new ServerConnector(
            jetty, tls, alpn, h2, new HttpConnectionFactory(httpCfg));
    this.httpsConnector.setPort(httpsPort);
    jetty.addConnector(httpsConnector);
    jetty.setHandler(new SiteRouterHandler());
  }

  public void start() throws Exception {
    jetty.start();
  }

  public int boundHttpsPort() {
    return httpsConnector.getLocalPort();
  }

  public DynamicSniKeyManager sniKeyManager() {
    return sniKeyManager;
  }

  public void armProbeChallenge(String probeId, String serverNonce) {
    armedProbes.put(
        probeId, new ArmedProbe(serverNonce, Instant.now().plusSeconds(90)));
  }

  public void putAcmeHttp01Challenge(String token, String content) {
    acmeHttp01Tokens.put(token, content);
  }

  public void removeAcmeHttp01Challenge(String token) {
    acmeHttp01Tokens.remove(token);
  }

  public void reloadAllSiteCerts() {
    try {
      for (SiteConfig site : workspace.listSites()) {
        reloadSiteCert(site.fqdn());
      }
    } catch (IOException ignored) {
    }
  }

  public boolean reloadSiteCert(String fqdn) {
    Path chain = workspace.certsDir(fqdn).resolve("fullchain.pem");
    Path key = workspace.certsDir(fqdn).resolve("privkey.pem");
    if (Files.isReadable(chain) && Files.isReadable(key)) {
      try {
        sniKeyManager.putSiteCert(fqdn, CryptoUtil.loadPemCertMaterial(chain, key));
        return true;
      } catch (Exception e) {
        System.err.println("Failed loading cert for " + fqdn + ": " + e.getMessage());
      }
    }
    return false;
  }

  @Override
  public void close() throws Exception {
    jetty.stop();
  }

  private final class SiteRouterHandler extends Handler.Abstract {
    @Override
    public boolean handle(Request request, Response response, Callback callback) {
      String rawPath = Request.getPathInContext(request);
      String path = URLDecoder.decode(rawPath, StandardCharsets.UTF_8);
      String method = request.getMethod();

      try {
        // 1. Port Probe endpoint (/.well-known/scraphost-probe/<probeId>)
        String probePrefix = "/.well-known/scraphost-probe/";
        if (path.startsWith(probePrefix) && "GET".equalsIgnoreCase(method)) {
          String probeId = path.substring(probePrefix.length());
          ArmedProbe armed = armedProbes.remove(probeId);
          if (armed != null && Instant.now().isBefore(armed.expiresAt())) {
            sendJson(
                response,
                callback,
                200,
                new ProbeResponse("scraphost", armed.serverNonce()));
          } else {
            sendText(response, callback, 404, "text/plain; charset=utf-8", "Unknown probe\n");
          }
          return true;
        }

        // 2. Optional ACME HTTP-01 challenge for custom domains
        String acmePrefix = "/.well-known/acme-challenge/";
        if (path.startsWith(acmePrefix) && "GET".equalsIgnoreCase(method)) {
          String tok = path.substring(acmePrefix.length());
          String val = acmeHttp01Tokens.get(tok);
          if (val != null) {
            sendText(response, callback, 200, "text/plain; charset=utf-8", val);
            return true;
          }
        }

        // 3. Resolve target site from Host header
        String host = extractHost(request);
        Optional<SiteConfig> siteOpt = workspace.getSite(host);
        if (siteOpt.isEmpty()) {
          sendText(
              response,
              callback,
              404,
              "text/html; charset=utf-8",
              "<!DOCTYPE html><html><body style=\"font-family:system-ui;margin:3rem auto;max-width:540px\">"
                  + "<h2>No site configured for <code>"
                  + escapeHtml(host)
                  + "</code></h2>"
                  + "<p>ScrapHost is running on this machine, but no site matching this hostname has been added yet.</p>"
                  + "</body></html>");
          return true;
        }

        SiteConfig site = siteOpt.get();

        // 4. Per-site Remote Admin UI & API (/ _admin)
        if ("/_admin".equals(path) || path.startsWith("/_admin/")) {
          handleSiteAdmin(site, method, path, request, response, callback);
          return true;
        }

        // 5. Public Visitor Content Serving
        if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
          sendText(response, callback, 405, "text/plain; charset=utf-8", "Method Not Allowed\n");
          return true;
        }
        handleVisitorContent(
            site, "HEAD".equalsIgnoreCase(method), rawPath, path, request, response, callback);
      } catch (SecurityException secErr) {
        sendText(response, callback, 403, "text/plain; charset=utf-8", "Forbidden\n");
      } catch (AtomicFiles.QuotaExceededException quotaErr) {
        sendJson(
            response,
            callback,
            413,
            Map.of("error", "QUOTA_EXCEEDED", "message", quotaErr.getMessage()));
      } catch (Exception e) {
        e.printStackTrace();
        sendText(response, callback, 500, "text/plain; charset=utf-8", "Internal Server Error\n");
      }
      return true;
    }
  }

  // -------------------------------------------------------------------------
  // Visitor Static / Blog / Auto-Index / Range Serving
  // -------------------------------------------------------------------------

  private void handleVisitorContent(
      SiteConfig site,
      boolean headOnly,
      String rawPath,
      String decodedPath,
      Request request,
      Response response,
      Callback callback)
      throws IOException {
    // Block hidden dotfiles & internal blog template/config from raw listing if desired,
    // except /.well-known which is allowed for standard web verification files
    String fileNameOnly = Path.of(decodedPath.equals("/") ? "root" : decodedPath.substring(1)).getFileName().toString();
    if (fileNameOnly.contains(".tmp-")) {
      sendText(response, callback, 404, "text/plain; charset=utf-8", "Not Found\n");
      return;
    }

    Path resolved = workspace.resolveJailedContentPath(site.fqdn(), decodedPath);
    if (!Files.exists(resolved)) {
      sendText(response, callback, 404, "text/plain; charset=utf-8", "Not Found\n");
      return;
    }

    if (Files.isDirectory(resolved)) {
      if (!rawPath.endsWith("/")) {
        response.setStatus(302);
        response.getHeaders().put(HttpHeader.LOCATION, rawPath + "/");
        callback.succeeded();
        return;
      }

      Path indexHtml = resolved.resolve("index.html");
      if (Files.isRegularFile(indexHtml)) {
        serveStaticFileWithRange(indexHtml, headOnly, request, response, callback);
        return;
      }

      if (BlogGenerator.isBlogDirectory(resolved)) {
        String siteBaseUrl = "https://" + site.fqdn() + decodedPath;
        String html = BlogGenerator.renderBlogIndexHtml(resolved, decodedPath, siteBaseUrl);
        sendHtmlOrHead(response, callback, 200, html, headOnly);
        return;
      }

      String autoIndex = renderAutoIndexHtml(site.fqdn(), decodedPath, resolved);
      sendHtmlOrHead(response, callback, 200, autoIndex, headOnly);
      return;
    }

    // Regular file
    Path parent = resolved.getParent();
    String nameLower = resolved.getFileName().toString().toLowerCase(Locale.ROOT);

    if (BlogGenerator.BLOG_RSS_FILE.equals(nameLower)
        && parent != null
        && BlogGenerator.isBlogDirectory(parent)) {
      String dirUrl = decodedPath.substring(0, decodedPath.lastIndexOf('/') + 1);
      BlogGenerator.refreshRssIfNeeded(parent, "https://" + site.fqdn() + dirUrl, false);
    }

    Map<String, String> query = parseQuery(request.getHttpURI().getQuery());
    if (nameLower.endsWith(".md") && !"1".equals(query.get("raw"))) {
      String dirUrl = decodedPath.substring(0, decodedPath.lastIndexOf('/') + 1);
      String html = BlogGenerator.renderMarkdownFileHtml(resolved, dirUrl);
      sendHtmlOrHead(response, callback, 200, html, headOnly);
      return;
    }

    serveStaticFileWithRange(resolved, headOnly, request, response, callback);
  }

  private void serveStaticFileWithRange(
      Path file, boolean headOnly, Request request, Response response, Callback callback)
      throws IOException {
    long fileSize = Files.size(file);
    String contentType = detectMimeType(file);
    response.getHeaders().put(HttpHeader.CONTENT_TYPE, contentType);
    response.getHeaders().put("Accept-Ranges", "bytes");

    String rangeHeader = request.getHeaders().get(HttpHeader.RANGE);
    long start = 0L;
    long end = fileSize - 1;
    boolean partial = false;

    if (rangeHeader != null && rangeHeader.startsWith("bytes=") && fileSize > 0) {
      String spec = rangeHeader.substring("bytes=".length()).trim();
      int comma = spec.indexOf(',');
      if (comma < 0) { // Single byte range
        int dash = spec.indexOf('-');
        if (dash >= 0) {
          try {
            String left = spec.substring(0, dash).trim();
            String right = spec.substring(dash + 1).trim();
            if (left.isEmpty() && !right.isEmpty()) {
              long suffixLen = Long.parseLong(right);
              start = Math.max(0L, fileSize - suffixLen);
              end = fileSize - 1;
              partial = true;
            } else if (!left.isEmpty()) {
              start = Long.parseLong(left);
              end = right.isEmpty() ? (fileSize - 1) : Math.min(fileSize - 1, Long.parseLong(right));
              partial = true;
            }
          } catch (NumberFormatException badRange) {
            partial = false;
          }
        }
      }
      if (partial && (start < 0 || start >= fileSize || start > end)) {
        response.setStatus(416);
        response.getHeaders().put("Content-Range", "bytes */" + fileSize);
        callback.succeeded();
        return;
      }
    }

    long contentLength = (fileSize == 0) ? 0 : (end - start + 1);
    if (partial) {
      response.setStatus(206);
      response
          .getHeaders()
          .put("Content-Range", "bytes " + start + "-" + end + "/" + fileSize);
    } else {
      response.setStatus(200);
    }
    response.getHeaders().put(HttpHeader.CONTENT_LENGTH, contentLength);

    if (headOnly || contentLength == 0) {
      callback.succeeded();
      return;
    }

    try (FileChannel ch = FileChannel.open(file, StandardOpenOption.READ);
        OutputStream out = Content.Sink.asOutputStream(response)) {
      ByteBuffer buf = ByteBuffer.allocate(64 * 1024);
      long pos = start;
      long remaining = contentLength;
      while (remaining > 0) {
        buf.clear();
        if (remaining < buf.capacity()) {
          buf.limit((int) remaining);
        }
        int read = ch.read(buf, pos);
        if (read <= 0) {
          break;
        }
        out.write(buf.array(), 0, read);
        pos += read;
        remaining -= read;
      }
      out.flush();
    }
    callback.succeeded();
  }

  private static String renderAutoIndexHtml(String fqdn, String urlPath, Path dir)
      throws IOException {
    List<Path> entries = new ArrayList<>();
    try (var stream = Files.list(dir)) {
      for (Path p : stream.toList()) {
        String name = p.getFileName().toString();
        if (!name.startsWith(".") && !name.startsWith("_")) {
          entries.add(p);
        }
      }
    }
    entries.sort(
        Comparator.<Path, Boolean>comparing(p -> !Files.isDirectory(p))
            .thenComparing(p -> p.getFileName().toString().toLowerCase(Locale.ROOT)));

    StringBuilder rows = new StringBuilder();
    if (!"/".equals(urlPath)) {
      rows.append("<tr><td><a href=\"../\">&#128193; ..</a></td><td>—</td><td>—</td></tr>\n");
    }
    for (Path p : entries) {
      boolean isDir = Files.isDirectory(p);
      String name = p.getFileName().toString();
      String href = encodeUrlSegment(name) + (isDir ? "/" : "");
      String icon = isDir ? "&#128193;" : iconForFile(name);
      String size = isDir ? "—" : formatBytes(Files.size(p));
      String mtime = TimeUtil.formatUtcDate(Files.getLastModifiedTime(p).toInstant());
      rows.append("<tr><td><a href=\"")
          .append(href)
          .append("\">")
          .append(icon)
          .append(" ")
          .append(escapeHtml(name))
          .append(isDir ? "/" : "")
          .append("</a></td><td>")
          .append(size)
          .append("</td><td>")
          .append(mtime)
          .append("</td></tr>\n");
    }

    return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        + "<title>Index of "
        + escapeHtml(urlPath)
        + " — "
        + escapeHtml(fqdn)
        + "</title>"
        + "<style>body{font-family:system-ui,sans-serif;max-width:780px;margin:2.5rem auto;padding:0 1.25rem;color:#1f2328;background:#fcfcfa}"
        + "h1{font-size:1.3rem;border-bottom:1px solid #d8dee4;padding-bottom:.6rem}"
        + "table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:.55rem .4rem;border-bottom:1px solid #eef1f4}"
        + "th{color:#57606a;font-weight:600;font-size:.9rem}a{color:#0969da;text-decoration:none}a:hover{text-decoration:underline}"
        + "td:nth-child(2),td:nth-child(3){color:#57606a;font-family:ui-monospace,monospace;font-size:.88rem;white-space:nowrap;width:1%}</style>"
        + "</head><body>"
        + "<h1>Index of <code>"
        + escapeHtml(urlPath)
        + "</code></h1>"
        + "<table><thead><tr><th>Name</th><th>Size</th><th>Modified</th></tr></thead><tbody>\n"
        + rows
        + "</tbody></table></body></html>";
  }

  // -------------------------------------------------------------------------
  // Per-Site Remote Friend /_admin UI & API
  // -------------------------------------------------------------------------

  private void handleSiteAdmin(
      SiteConfig site,
      String method,
      String path,
      Request request,
      Response response,
      Callback callback)
      throws IOException {
    Map<String, String> query = parseQuery(request.getHttpURI().getQuery());

    // 1. One-time Invite Claim flow: /_admin/claim?token=...
    if ("/_admin/claim".equals(path)) {
      if ("GET".equalsIgnoreCase(method)) {
        String tok = query.getOrDefault("token", "");
        sendText(
            response,
            callback,
            200,
            "text/html; charset=utf-8",
            renderClaimHtml(site.fqdn(), tok, null));
        return;
      }
      if ("POST".equalsIgnoreCase(method)) {
        Map<String, String> form =
            parseQuery(Content.Source.asString(request, StandardCharsets.UTF_8));
        String tok = form.getOrDefault("token", "");
        String user = form.getOrDefault("username", "admin");
        String pw = form.getOrDefault("password", "");
        if (pw.length() < 8) {
          sendText(
              response,
              callback,
              400,
              "text/html; charset=utf-8",
              renderClaimHtml(site.fqdn(), tok, "Password must be at least 8 characters."));
          return;
        }
        if (!workspace.redeemInviteAndSetPassword(site.fqdn(), tok, user, pw)) {
          sendText(
              response,
              callback,
              403,
              "text/html; charset=utf-8",
              renderClaimHtml(
                  site.fqdn(), tok, "This invite link is invalid or has already been used."));
          return;
        }
        issueSessionCookie(response, site.fqdn(), user);
        redirect(response, callback, "/_admin/");
        return;
      }
    }

    // 2. Login / Logout
    if ("/_admin/login".equals(path)) {
      if ("GET".equalsIgnoreCase(method)) {
        sendText(
            response,
            callback,
            200,
            "text/html; charset=utf-8",
            renderLoginHtml(site.fqdn(), null));
        return;
      }
      if ("POST".equalsIgnoreCase(method)) {
        Map<String, String> form =
            parseQuery(Content.Source.asString(request, StandardCharsets.UTF_8));
        String user = form.getOrDefault("username", "").trim();
        String pw = form.getOrDefault("password", "");
        if (site.adminPasswordHash() != null
            && site.adminUsername().equals(user)
            && CryptoUtil.verifyPassword(pw, site.adminPasswordHash())) {
          issueSessionCookie(response, site.fqdn(), user);
          redirect(response, callback, "/_admin/");
        } else {
          sendText(
              response,
              callback,
              401,
              "text/html; charset=utf-8",
              renderLoginHtml(site.fqdn(), "Invalid username or password."));
        }
        return;
      }
    }

    if ("/_admin/logout".equals(path) && "POST".equalsIgnoreCase(method)) {
      String sid = extractCookie(request, SESSION_COOKIE);
      if (sid != null) {
        adminSessions.remove(sid);
      }
      response
          .getHeaders()
          .put(
              HttpHeader.SET_COOKIE,
              SESSION_COOKIE + "=; Path=/_admin; Max-Age=0; HttpOnly; Secure; SameSite=Strict");
      redirect(response, callback, "/_admin/login");
      return;
    }

    // 3. Require valid session scoped strictly to site.fqdn()
    AdminSession session = verifyAdminSession(request, site.fqdn());
    if (session == null) {
      if (path.startsWith("/_admin/api/")) {
        sendJson(response, callback, 401, Map.of("error", "UNAUTHORIZED"));
      } else {
        redirect(response, callback, "/_admin/login");
      }
      return;
    }

    if ("/_admin".equals(path)) {
      redirect(response, callback, "/_admin/");
      return;
    }

    if ("/_admin/".equals(path) && "GET".equalsIgnoreCase(method)) {
      sendText(
          response,
          callback,
          200,
          "text/html; charset=utf-8",
          renderAdminAppHtml(site.fqdn(), session.username()));
      return;
    }

    // 4. Authenticated /_admin/api/* CRUD endpoints
    if (!"GET".equalsIgnoreCase(method)) {
      if (!"1".equals(request.getHeaders().get("X-ScrapHost-Admin"))) {
        sendJson(
            response,
            callback,
            403,
            Map.of("error", "CSRF_BLOCKED", "message", "Missing X-ScrapHost-Admin header"));
        return;
      }
    }

    if ("/_admin/api/list".equals(path) && "GET".equalsIgnoreCase(method)) {
      String relPath = query.getOrDefault("path", "");
      Path dir = workspace.resolveJailedContentPath(site.fqdn(), relPath);
      if (!Files.isDirectory(dir)) {
        sendJson(response, callback, 404, Map.of("error", "NOT_FOUND"));
        return;
      }
      List<AdminFileItem> items = new ArrayList<>();
      try (var stream = Files.list(dir)) {
        for (Path p : stream.toList()) {
          String name = p.getFileName().toString();
          if (name.contains(".tmp-")) {
            continue;
          }
          boolean isDir = Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS);
          long sz = isDir ? 0L : Files.size(p);
          String mod = TimeUtil.formatUtc(Files.getLastModifiedTime(p).toInstant());
          items.add(new AdminFileItem(name, isDir, sz, mod));
        }
      }
      items.sort(
          Comparator.comparing(AdminFileItem::directory)
              .reversed()
              .thenComparing(i -> i.name().toLowerCase(Locale.ROOT)));
      long used = workspace.computeSiteContentBytes(site.fqdn());
      sendJson(
          response,
          callback,
          200,
          new AdminListResponse(
              site.fqdn(),
              relPath,
              BlogGenerator.isBlogDirectory(dir),
              used,
              site.quotaBytes(),
              items));
      return;
    }

    if ("/_admin/api/upload".equals(path) && "POST".equalsIgnoreCase(method)) {
      String relPath = query.getOrDefault("path", "");
      if (relPath.isBlank() || relPath.endsWith("/")) {
        sendJson(response, callback, 400, Map.of("error", "INVALID_PATH"));
        return;
      }
      Path target = workspace.resolveJailedContentPath(site.fqdn(), relPath);
      long maxBytes = workspace.remainingQuotaBytes(site);
      long existingSize = Files.isRegularFile(target) ? Files.size(target) : 0L;
      long effectiveLimit = (maxBytes == 0L) ? 0L : (maxBytes + existingSize);
      long written;
      try (InputStream in = Content.Source.asInputStream(request)) {
        written = AtomicFiles.writeStream(target, in, effectiveLimit);
      }
      refreshParentBlogIfApplicable(site, target.getParent(), relPath);
      sendJson(response, callback, 200, Map.of("uploaded", true, "bytes", written));
      return;
    }

    if ("/_admin/api/read".equals(path) && "GET".equalsIgnoreCase(method)) {
      String relPath = query.getOrDefault("path", "");
      Path target = workspace.resolveJailedContentPath(site.fqdn(), relPath);
      if (!Files.isRegularFile(target)) {
        sendJson(response, callback, 404, Map.of("error", "NOT_FOUND"));
        return;
      }
      if (Files.size(target) > 2 * 1024 * 1024) {
        sendJson(
            response,
            callback,
            413,
            Map.of("error", "TOO_LARGE", "message", "File too large for browser text editor."));
        return;
      }
      String text = Files.readString(target, StandardCharsets.UTF_8);
      sendJson(response, callback, 200, new AdminTextPayload(relPath, text));
      return;
    }

    if ("/_admin/api/write".equals(path) && "POST".equalsIgnoreCase(method)) {
      AdminTextPayload body =
          JsonUtil.fromJson(
              Content.Source.asString(request, StandardCharsets.UTF_8), AdminTextPayload.class);
      Path target = workspace.resolveJailedContentPath(site.fqdn(), body.path());
      byte[] data =
          (body.content() == null ? "" : body.content()).getBytes(StandardCharsets.UTF_8);
      long maxBytes = workspace.remainingQuotaBytes(site);
      long existing = Files.isRegularFile(target) ? Files.size(target) : 0L;
      if (maxBytes > 0 && data.length > maxBytes + existing) {
        throw new AtomicFiles.QuotaExceededException("Quota exceeded.");
      }
      AtomicFiles.writeBytes(target, data);
      refreshParentBlogIfApplicable(site, target.getParent(), body.path());
      sendJson(response, callback, 200, Map.of("saved", true));
      return;
    }

    if ("/_admin/api/mkdir".equals(path) && "POST".equalsIgnoreCase(method)) {
      AdminTextPayload body =
          JsonUtil.fromJson(
              Content.Source.asString(request, StandardCharsets.UTF_8), AdminTextPayload.class);
      Path dir = workspace.resolveJailedContentPath(site.fqdn(), body.path());
      Files.createDirectories(dir);
      sendJson(response, callback, 200, Map.of("created", true));
      return;
    }

    if ("/_admin/api/rename".equals(path) && "POST".equalsIgnoreCase(method)) {
      AdminRenamePayload body =
          JsonUtil.fromJson(
              Content.Source.asString(request, StandardCharsets.UTF_8), AdminRenamePayload.class);
      if (body.newName() == null
          || body.newName().isBlank()
          || body.newName().contains("/")
          || body.newName().contains("\\")
          || "..".equals(body.newName())) {
        sendJson(response, callback, 400, Map.of("error", "INVALID_NAME"));
        return;
      }
      Path src = workspace.resolveJailedContentPath(site.fqdn(), body.path());
      if (src.equals(workspace.contentDir(site.fqdn()).toRealPath())) {
        throw new SecurityException("Cannot rename content root");
      }
      Path dst = src.resolveSibling(body.newName().trim()).normalize();
      if (!dst.startsWith(workspace.contentDir(site.fqdn()).toRealPath())) {
        throw new SecurityException("Invalid rename destination");
      }
      Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING);
      refreshParentBlogIfApplicable(site, dst.getParent(), body.path());
      sendJson(response, callback, 200, Map.of("renamed", true));
      return;
    }

    if ("/_admin/api/delete".equals(path) && "POST".equalsIgnoreCase(method)) {
      AdminTextPayload body =
          JsonUtil.fromJson(
              Content.Source.asString(request, StandardCharsets.UTF_8), AdminTextPayload.class);
      Path target = workspace.resolveJailedContentPath(site.fqdn(), body.path());
      if (target.equals(workspace.contentDir(site.fqdn()).toRealPath())) {
        throw new SecurityException("Cannot delete content root");
      }
      Path parent = target.getParent();
      deleteRecursively(target);
      refreshParentBlogIfApplicable(site, parent, body.path());
      sendJson(response, callback, 200, Map.of("deleted", true));
      return;
    }

    if ("/_admin/api/blog/init".equals(path) && "POST".equalsIgnoreCase(method)) {
      AdminBlogInitPayload body =
          JsonUtil.fromJson(
              Content.Source.asString(request, StandardCharsets.UTF_8),
              AdminBlogInitPayload.class);
      String relDir = body.path() == null ? "" : body.path().trim();
      Path blogDir = workspace.resolveJailedContentPath(site.fqdn(), relDir);
      String baseUrl =
          "https://"
              + site.fqdn()
              + (relDir.isEmpty() ? "/" : ("/" + relDir.replaceAll("^/+|/+$", "") + "/"));
      BlogGenerator.initBlogDirectory(blogDir, body.title(), body.description(), baseUrl);
      sendJson(response, callback, 200, Map.of("blogCreated", true));
      return;
    }

    if ("/_admin/api/blog/new-post".equals(path) && "POST".equalsIgnoreCase(method)) {
      AdminNewPostPayload body =
          JsonUtil.fromJson(
              Content.Source.asString(request, StandardCharsets.UTF_8),
              AdminNewPostPayload.class);
      String relDir = body.path() == null ? "" : body.path().trim();
      Path blogDir = workspace.resolveJailedContentPath(site.fqdn(), relDir);
      String baseUrl =
          "https://"
              + site.fqdn()
              + (relDir.isEmpty() ? "/" : ("/" + relDir.replaceAll("^/+|/+$", "") + "/"));
      Path postFile =
          BlogGenerator.createNewPost(blogDir, body.title(), body.markdown(), baseUrl);
      sendJson(
          response,
          callback,
          200,
          Map.of("created", true, "fileName", postFile.getFileName().toString()));
      return;
    }

    sendJson(response, callback, 404, Map.of("error", "NOT_FOUND"));
  }

  private static void refreshParentBlogIfApplicable(
      SiteConfig site, Path parentDir, String relPath) throws IOException {
    if (parentDir != null && BlogGenerator.isBlogDirectory(parentDir)) {
      int slash = relPath == null ? -1 : relPath.lastIndexOf('/');
      String dirPrefix =
          (slash <= 0) ? "/" : ("/" + relPath.substring(0, slash).replaceAll("^/+", "") + "/");
      BlogGenerator.refreshRssIfNeeded(
          parentDir, "https://" + site.fqdn() + dirPrefix, true);
    }
  }

  private void issueSessionCookie(Response response, String fqdn, String username) {
    String sid = CryptoUtil.generateSessionToken();
    adminSessions.put(
        sid,
        new AdminSession(fqdn, username, Instant.now().plusSeconds(SESSION_TTL_SECONDS)));
    response
        .getHeaders()
        .put(
            HttpHeader.SET_COOKIE,
            SESSION_COOKIE
                + "="
                + sid
                + "; Path=/_admin; Max-Age="
                + SESSION_TTL_SECONDS
                + "; HttpOnly; Secure; SameSite=Strict");
  }

  private AdminSession verifyAdminSession(Request request, String fqdn) {
    String sid = extractCookie(request, SESSION_COOKIE);
    if (sid == null) {
      return null;
    }
    AdminSession s = adminSessions.get(sid);
    if (s == null || Instant.now().isAfter(s.expiresAt()) || !s.fqdn().equals(fqdn)) {
      if (s != null && Instant.now().isAfter(s.expiresAt())) {
        adminSessions.remove(sid);
      }
      return null;
    }
    return s;
  }

  private static String extractCookie(Request request, String name) {
    List<String> headers = request.getHeaders().getValuesList(HttpHeader.COOKIE);
    for (String header : headers) {
      for (String part : header.split(";")) {
        String trimmed = part.trim();
        int eq = trimmed.indexOf('=');
        if (eq > 0 && trimmed.substring(0, eq).trim().equals(name)) {
          return trimmed.substring(eq + 1).trim();
        }
      }
    }
    return null;
  }

  private static String renderClaimHtml(String fqdn, String token, String err) {
    return "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Set Up "
        + escapeHtml(fqdn)
        + "</title>"
        + "<style>body{font-family:system-ui,sans-serif;max-width:420px;margin:4rem auto;padding:0 1rem;background:#fafaf8}"
        + "input,button{width:100%;box-sizing:border-box;padding:.6rem;margin:.4rem 0 1rem;font-size:1rem}"
        + "button{background:#1f883d;color:#fff;border:0;border-radius:6px;cursor:pointer;font-weight:600}"
        + ".err{background:#ffebe9;border:1px solid #ff8182;padding:.6rem;border-radius:6px;margin-bottom:1rem}</style></head><body>"
        + "<h2>Claim <code>"
        + escapeHtml(fqdn)
        + "</code></h2>"
        + "<p>Pick a username and password to manage files and posts on your site.</p>"
        + (err == null ? "" : "<div class=\"err\">" + escapeHtml(err) + "</div>")
        + "<form method=\"POST\" action=\"/_admin/claim\">"
        + "<input type=\"hidden\" name=\"token\" value=\""
        + escapeHtml(token)
        + "\">"
        + "<label>Username</label><input name=\"username\" value=\"admin\" required>"
        + "<label>Password (8+ chars)</label><input type=\"password\" name=\"password\" minlength=\"8\" required>"
        + "<button type=\"submit\">Save Password &amp; Open Admin</button></form></body></html>";
  }

  private static String renderLoginHtml(String fqdn, String err) {
    return "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Admin Login — "
        + escapeHtml(fqdn)
        + "</title>"
        + "<style>body{font-family:system-ui,sans-serif;max-width:400px;margin:4rem auto;padding:0 1rem;background:#fafaf8}"
        + "input,button{width:100%;box-sizing:border-box;padding:.6rem;margin:.4rem 0 1rem;font-size:1rem}"
        + "button{background:#0969da;color:#fff;border:0;border-radius:6px;cursor:pointer;font-weight:600}"
        + ".err{background:#ffebe9;border:1px solid #ff8182;padding:.6rem;border-radius:6px;margin-bottom:1rem}</style></head><body>"
        + "<h2>Sign in to <code>"
        + escapeHtml(fqdn)
        + "</code></h2>"
        + (err == null ? "" : "<div class=\"err\">" + escapeHtml(err) + "</div>")
        + "<form method=\"POST\" action=\"/_admin/login\">"
        + "<label>Username</label><input name=\"username\" value=\"admin\" required autofocus>"
        + "<label>Password</label><input type=\"password\" name=\"password\" required>"
        + "<button type=\"submit\">Sign In</button></form></body></html>";
  }

  private static String renderAdminAppHtml(String fqdn, String username) {
    return """
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>ScrapHost Admin — """
        + escapeHtml(fqdn)
        + """
          </title>
          <style>
            body { font-family: system-ui, -apple-system, sans-serif; max-width: 920px; margin: 1.5rem auto; padding: 0 1rem; color: #1f2328; background: #fafaf8; }
            header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #d0d7de; padding-bottom: .75rem; margin-bottom: 1rem; flex-wrap: wrap; gap: .5rem; }
            .toolbar { display: flex; gap: .5rem; flex-wrap: wrap; margin-bottom: 1rem; align-items: center; }
            button, .btn { padding: .45rem .8rem; border: 1px solid #d0d7de; border-radius: 6px; background: #fff; cursor: pointer; font-size: .9rem; }
            button.primary { background: #1f883d; color: #fff; border-color: #1f883d; font-weight: 600; }
            .dropzone { border: 2px dashed #8c959f; border-radius: 8px; padding: 1.2rem; text-align: center; background: #fff; margin-bottom: 1rem; }
            .dropzone.drag { border-color: #0969da; background: #ddf4ff; }
            table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #d0d7de; border-radius: 6px; }
            th, td { padding: .55rem .7rem; border-bottom: 1px solid #eef1f4; text-align: left; font-size: .92rem; }
            a { color: #0969da; text-decoration: none; cursor: pointer; }
            a:hover { text-decoration: underline; }
            dialog { width: min(760px, 92vw); border: 1px solid #d0d7de; border-radius: 8px; padding: 1.2rem; }
            textarea { width: 100%; height: 340px; font-family: ui-monospace, monospace; font-size: .9rem; margin: .5rem 0; box-sizing: border-box; }
            input[type=text] { width: 100%; padding: .45rem; box-sizing: border-box; margin: .3rem 0 .75rem; }
            #progress { font-size: .88rem; color: #0969da; margin-top: .4rem; }
          </style>
        </head>
        <body>
          <header>
            <div>
              <strong><code>"""
        + escapeHtml(fqdn)
        + """
              </code></strong> &middot; <a href="/" target="_blank">View Live Site &nearr;</a>
              <span id="quotaInfo" style="margin-left:.75rem;color:#57606a;font-size:.85rem"></span>
            </div>
            <form method="POST" action="/_admin/logout" style="margin:0">
              <span style="font-size:.85rem;color:#57606a;margin-right:.5rem">Signed in as """
        + escapeHtml(username)
        + """
              </span>
              <button type="submit">Sign Out</button>
            </form>
          </header>

          <div class="toolbar">
            <strong id="crumb">/</strong>
            <span style="flex:1"></span>
            <button onclick="newFolder()">+ Folder</button>
            <button onclick="openEditor('', '')">+ Text / HTML File</button>
            <button id="btnBlogInit" onclick="createBlog()">Create Blog Here</button>
            <button id="btnNewPost" class="primary" style="display:none" onclick="openPostModal()">+ New Blog Post</button>
          </div>

          <div id="dropzone" class="dropzone">
            Drag &amp; drop photos, videos, audio, or HTML files here — or
            <label style="color:#0969da;cursor:pointer;text-decoration:underline">
              choose files<input id="fileInput" type="file" multiple style="display:none">
            </label>
            <div id="progress"></div>
          </div>

          <table>
            <thead><tr><th>Name</th><th>Size</th><th>Modified</th><th>Actions</th></tr></thead>
            <tbody id="rows"></tbody>
          </table>

          <dialog id="editorDlg">
            <h3 id="editorTitle" style="margin-top:0">Edit File</h3>
            <label>Filename</label>
            <input type="text" id="editName" placeholder="index.html">
            <textarea id="editContent"></textarea>
            <div style="display:flex;justify-content:flex-end;gap:.5rem">
              <button onclick="document.getElementById('editorDlg').close()">Cancel</button>
              <button class="primary" onclick="saveEditor()">Save File</button>
            </div>
          </dialog>

          <dialog id="postDlg">
            <h3 style="margin-top:0">New Markdown Blog Post</h3>
            <label>Post Title</label>
            <input type="text" id="postTitle" placeholder="My Latest Project">
            <label>Markdown Content</label>
            <textarea id="postBody" placeholder="Write your post in Markdown..."></textarea>
            <div style="display:flex;justify-content:flex-end;gap:.5rem">
              <button onclick="document.getElementById('postDlg').close()">Cancel</button>
              <button class="primary" onclick="saveNewPost()">Publish Post</button>
            </div>
          </dialog>

          <script>
            let curPath = "";
            const H = { "X-ScrapHost-Admin": "1", "Content-Type": "application/json" };

            function joinPath(base, name) { return base ? (base + "/" + name) : name; }
            function fmtSize(b) {
              if (b < 1024) return b + " B";
              if (b < 1048576) return (b/1024).toFixed(1) + " KB";
              if (b < 1073741824) return (b/1048576).toFixed(1) + " MB";
              return (b/1073741824).toFixed(2) + " GB";
            }

            async function loadDir(p) {
              curPath = p;
              document.getElementById("crumb").textContent = "/" + p;
              const r = await fetch("/_admin/api/list?path=" + encodeURIComponent(p));
              const d = await r.json();
              document.getElementById("btnBlogInit").style.display = d.isBlog ? "none" : "";
              document.getElementById("btnNewPost").style.display = d.isBlog ? "" : "none";
              document.getElementById("quotaInfo").textContent = d.quotaBytes > 0
                ? ("(" + fmtSize(d.usedBytes) + " / " + fmtSize(d.quotaBytes) + ")")
                : ("(" + fmtSize(d.usedBytes) + " used)");

              const tbody = document.getElementById("rows");
              tbody.innerHTML = "";
              if (p) {
                const up = p.includes("/") ? p.substring(0, p.lastIndexOf("/")) : "";
                const tr = document.createElement("tr");
                tr.innerHTML = `<td colspan="4"><a onclick="loadDir('${up}')">&#128193; .. (Up)</a></td>`;
                tbody.appendChild(tr);
              }
              for (const it of d.items) {
                const full = joinPath(p, it.name);
                const tr = document.createElement("tr");
                const isEditable = !it.directory && /\\.(html?|css|js|md|txt|json|xml|svg)$/i.test(it.name);
                const linkHtml = it.directory
                  ? `<a onclick="loadDir('${full.replace(/'/g,"\\\\'")}')">&#128193; ${esc(it.name)}/</a>`
                  : `<a href="/${full}" target="_blank">${esc(it.name)}</a>`;
                tr.innerHTML = `<td>${linkHtml}</td>
                  <td>${it.directory ? "—" : fmtSize(it.sizeBytes)}</td>
                  <td>${it.modifiedAt.substring(0, 19).replace('T',' ')}</td>
                  <td>
                    ${isEditable ? `<button onclick="editExisting('${full.replace(/'/g,"\\\\'")}')">Edit</button>` : ""}
                    <button onclick="renameItem('${full.replace(/'/g,"\\\\'")}', '${it.name.replace(/'/g,"\\\\'")}')">Rename</button>
                    <button onclick="deleteItem('${full.replace(/'/g,"\\\\'")}')">Delete</button>
                  </td>`;
                tbody.appendChild(tr);
              }
            }

            function esc(s) { return s.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"); }

            async function newFolder() {
              const name = prompt("New folder name:");
              if (!name) return;
              await fetch("/_admin/api/mkdir", { method: "POST", headers: H, body: JSON.stringify({ path: joinPath(curPath, name) }) });
              loadDir(curPath);
            }

            function openEditor(name, content) {
              document.getElementById("editName").value = name;
              document.getElementById("editName").disabled = !!name;
              document.getElementById("editContent").value = content;
              document.getElementById("editorDlg").showModal();
            }

            async function editExisting(fullPath) {
              const r = await fetch("/_admin/api/read?path=" + encodeURIComponent(fullPath));
              if (!r.ok) { alert("Cannot open file in text editor."); return; }
              const d = await r.json();
              const baseName = fullPath.includes("/") ? fullPath.substring(fullPath.lastIndexOf("/") + 1) : fullPath;
              openEditor(baseName, d.content);
            }

            async function saveEditor() {
              const name = document.getElementById("editName").value.trim();
              if (!name) return;
              const content = document.getElementById("editContent").value;
              await fetch("/_admin/api/write", { method: "POST", headers: H, body: JSON.stringify({ path: joinPath(curPath, name), content }) });
              document.getElementById("editorDlg").close();
              loadDir(curPath);
            }

            async function renameItem(fullPath, oldName) {
              const newName = prompt("Rename to:", oldName);
              if (!newName || newName === oldName) return;
              await fetch("/_admin/api/rename", { method: "POST", headers: H, body: JSON.stringify({ path: fullPath, newName }) });
              loadDir(curPath);
            }

            async function deleteItem(fullPath) {
              if (!confirm("Delete " + fullPath + "?")) return;
              await fetch("/_admin/api/delete", { method: "POST", headers: H, body: JSON.stringify({ path: fullPath }) });
              loadDir(curPath);
            }

            async function createBlog() {
              const title = prompt("Blog Title:", "My Blog");
              if (!title) return;
              const description = prompt("Short Description:", "Posts & updates") || "";
              await fetch("/_admin/api/blog/init", { method: "POST", headers: H, body: JSON.stringify({ path: curPath, title, description }) });
              loadDir(curPath);
            }

            function openPostModal() {
              document.getElementById("postTitle").value = "";
              document.getElementById("postBody").value = "";
              document.getElementById("postDlg").showModal();
            }

            async function saveNewPost() {
              const title = document.getElementById("postTitle").value.trim();
              const markdown = document.getElementById("postBody").value;
              if (!title) { alert("Please enter a post title."); return; }
              await fetch("/_admin/api/blog/new-post", { method: "POST", headers: H, body: JSON.stringify({ path: curPath, title, markdown }) });
              document.getElementById("postDlg").close();
              loadDir(curPath);
            }

            async function uploadFiles(files) {
              const prog = document.getElementById("progress");
              for (let i = 0; i < files.length; i++) {
                const f = files[i];
                const dest = joinPath(curPath, f.name);
                await new Promise((resolve, reject) => {
                  const xhr = new XMLHttpRequest();
                  xhr.open("POST", "/_admin/api/upload?path=" + encodeURIComponent(dest));
                  xhr.setRequestHeader("X-ScrapHost-Admin", "1");
                  xhr.upload.onprogress = (e) => {
                    if (e.lengthComputable) {
                      prog.textContent = `Uploading ${f.name} (${i+1}/${files.length}): ${Math.round(e.loaded*100/e.total)}%`;
                    }
                  };
                  xhr.onload = () => (xhr.status < 300 ? resolve() : reject(xhr.responseText));
                  xhr.onerror = () => reject("Network error");
                  xhr.send(f);
                }).catch(err => alert("Upload failed for " + f.name + ": " + err));
              }
              prog.textContent = "";
              loadDir(curPath);
            }

            const dz = document.getElementById("dropzone");
            dz.ondragover = (e) => { e.preventDefault(); dz.classList.add("drag"); };
            dz.ondragleave = () => dz.classList.remove("drag");
            dz.ondrop = (e) => { e.preventDefault(); dz.classList.remove("drag"); uploadFiles(e.dataTransfer.files); };
            document.getElementById("fileInput").onchange = (e) => uploadFiles(e.target.files);

            loadDir("");
          </script>
        </body>
        </html>
        """;
  }

  // -------------------------------------------------------------------------
  // MIME, URL & Filesystem Utilities
  // -------------------------------------------------------------------------

  private static String detectMimeType(Path file) {
    String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
    int dot = name.lastIndexOf('.');
    String ext = dot >= 0 ? name.substring(dot + 1) : "";
    return switch (ext) {
      case "html", "htm" -> "text/html; charset=utf-8";
      case "css" -> "text/css; charset=utf-8";
      case "js", "mjs" -> "application/javascript; charset=utf-8";
      case "json" -> "application/json; charset=utf-8";
      case "xml" -> (name.equals("rss.xml") ? "application/rss+xml; charset=utf-8" : "application/xml; charset=utf-8");
      case "txt", "md" -> "text/plain; charset=utf-8";
      case "png" -> "image/png";
      case "jpg", "jpeg" -> "image/jpeg";
      case "gif" -> "image/gif";
      case "webp" -> "image/webp";
      case "svg" -> "image/svg+xml";
      case "ico" -> "image/x-icon";
      case "mp4", "m4v" -> "video/mp4";
      case "webm" -> "video/webm";
      case "mov" -> "video/quicktime";
      case "mkv" -> "video/x-matroska";
      case "mp3" -> "audio/mpeg";
      case "m4a", "m4b" -> "audio/mp4";
      case "flac" -> "audio/flac";
      case "ogg", "opus" -> "audio/ogg";
      case "wav" -> "audio/wav";
      case "pdf" -> "application/pdf";
      default -> {
        try {
          String probed = Files.probeContentType(file);
          yield probed != null ? probed : "application/octet-stream";
        } catch (IOException e) {
          yield "application/octet-stream";
        }
      }
    };
  }

  private static String iconForFile(String name) {
    String lower = name.toLowerCase(Locale.ROOT);
    if (lower.endsWith(".mp4") || lower.endsWith(".webm") || lower.endsWith(".mov") || lower.endsWith(".mkv")) {
      return "&#127916;";
    }
    if (lower.endsWith(".mp3") || lower.endsWith(".m4a") || lower.endsWith(".m4b") || lower.endsWith(".flac") || lower.endsWith(".wav") || lower.endsWith(".opus")) {
      return "&#127925;";
    }
    if (lower.endsWith(".png") || lower.endsWith(".jpg") || lower.endsWith(".jpeg") || lower.endsWith(".gif") || lower.endsWith(".webp") || lower.endsWith(".svg")) {
      return "&#128444;";
    }
    return "&#128196;";
  }

  private static String formatBytes(long b) {
    if (b < 1024) {
      return b + " B";
    }
    if (b < 1024 * 1024) {
      return String.format(Locale.ROOT, "%.1f KB", b / 1024.0);
    }
    if (b < 1024L * 1024 * 1024) {
      return String.format(Locale.ROOT, "%.1f MB", b / (1024.0 * 1024.0));
    }
    return String.format(Locale.ROOT, "%.2f GB", b / (1024.0 * 1024.0 * 1024.0));
  }

  private static String encodeUrlSegment(String seg) {
    return URLEncoder.encode(seg, StandardCharsets.UTF_8).replace("+", "%20");
  }

  private static void deleteRecursively(Path root) throws IOException {
    if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) {
      return;
    }
    if (Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
      try (var stream = Files.list(root)) {
        for (Path child : stream.toList()) {
          deleteRecursively(child);
        }
      }
    }
    Files.deleteIfExists(root);
  }

  private static String extractHost(Request request) {
    String h = request.getHeaders().get(HttpHeader.HOST);
    if (h == null || h.isBlank()) {
      h = Request.getServerName(request);
    }
    if (h == null) {
      return "";
    }
    h = h.trim();
    if (h.startsWith("[")) {
      int close = h.indexOf(']');
      if (close > 0) {
        return h.substring(1, close).toLowerCase(Locale.ROOT);
      }
    }
    int colon = h.indexOf(':');
    if (colon > 0) {
      h = h.substring(0, colon);
    }
    return h.trim().toLowerCase(Locale.ROOT);
  }

  private static Map<String, String> parseQuery(String query) {
    Map<String, String> out = new HashMap<>();
    if (query == null || query.isEmpty()) {
      return out;
    }
    for (String pair : query.split("&")) {
      int eq = pair.indexOf('=');
      if (eq > 0) {
        String k = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
        String v = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
        out.put(k, v);
      }
    }
    return out;
  }

  private static void redirect(Response response, Callback callback, String location) {
    response.setStatus(302);
    response.getHeaders().put(HttpHeader.LOCATION, location);
    callback.succeeded();
  }

  private static void sendHtmlOrHead(
      Response response, Callback callback, int status, String html, boolean headOnly) {
    byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
    response.setStatus(status);
    response.getHeaders().put(HttpHeader.CONTENT_TYPE, "text/html; charset=utf-8");
    response.getHeaders().put(HttpHeader.CONTENT_LENGTH, bytes.length);
    if (headOnly) {
      callback.succeeded();
    } else {
      response.write(true, ByteBuffer.wrap(bytes), callback);
    }
  }

  private static void sendJson(
      Response response, Callback callback, int status, Object payload) {
    byte[] bytes = (JsonUtil.toJson(payload) + "\n").getBytes(StandardCharsets.UTF_8);
    response.setStatus(status);
    response.getHeaders().put(HttpHeader.CONTENT_TYPE, "application/json; charset=utf-8");
    response.getHeaders().put(HttpHeader.CONTENT_LENGTH, bytes.length);
    response.write(true, ByteBuffer.wrap(bytes), callback);
  }

  private static void sendText(
      Response response, Callback callback, int status, String contentType, String text) {
    byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
    response.setStatus(status);
    response.getHeaders().put(HttpHeader.CONTENT_TYPE, contentType);
    response.getHeaders().put(HttpHeader.CONTENT_LENGTH, bytes.length);
    response.write(true, ByteBuffer.wrap(bytes), callback);
  }

  private static String escapeHtml(String s) {
    if (s == null) {
      return "";
    }
    return s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;");
  }
}
