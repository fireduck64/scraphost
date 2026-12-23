package scraphost.client;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.commonmark.node.Node;
import org.commonmark.parser.Parser;
import org.commonmark.renderer.html.HtmlRenderer;
import scraphost.common.AtomicFiles;
import scraphost.common.JsonUtil;
import scraphost.common.TimeUtil;

/**
 * Minimal Built-In Blog + RSS support ("Create Blog" & "New Post" ceiling).
 * Everything lives visibly as plain, editable files right in the target directory:
 *   _blog.json       - Blog title & description
 *   _template.html   - Plain HTML layout with {{PAGE_TITLE}}, {{BLOG_TITLE}}, {{CONTENT}}, {{RSS_HREF}}
 *   style.css        - Editable stylesheet
 *   YYYY-MM-DD-*.md  - Plain Markdown blog posts
 *   rss.xml          - Real RSS 2.0 feed file written atomically on disk
 */
public final class BlogGenerator {
  public static final String BLOG_CONFIG_FILE = "_blog.json";
  public static final String BLOG_TEMPLATE_FILE = "_template.html";
  public static final String BLOG_STYLE_FILE = "style.css";
  public static final String BLOG_RSS_FILE = "rss.xml";

  private static final Pattern DATE_PREFIX =
      Pattern.compile("^(\\d{4}-\\d{2}-\\d{2})-(.+)$");
  private static final Parser MD_PARSER = Parser.builder().build();
  private static final HtmlRenderer MD_RENDERER = HtmlRenderer.builder().build();

  public record BlogConfig(String title, String description) {}

  public record PostSummary(
      String fileName,
      String title,
      String dateLabel,
      Instant publishedInstant,
      String renderedHtml) {}

  private BlogGenerator() {}

  public static boolean isBlogDirectory(Path dir) {
    return Files.isDirectory(dir) && Files.isReadable(dir.resolve(BLOG_CONFIG_FILE));
  }

  /**
   * "Create Blog" action: writes visible _blog.json, style.css, _template.html,
   * a welcome .md post (if none exist yet), and rss.xml directly into blogDir.
   */
  public static void initBlogDirectory(
      Path blogDir, String title, String description, String siteBaseUrl) throws IOException {
    Files.createDirectories(blogDir);
    String cleanTitle = (title == null || title.isBlank()) ? "My Blog" : title.trim();
    String cleanDesc =
        (description == null || description.isBlank())
            ? "Self-hosted posts & notes"
            : description.trim();

    BlogConfig cfg = new BlogConfig(cleanTitle, cleanDesc);
    JsonUtil.writeFileAtomically(blogDir.resolve(BLOG_CONFIG_FILE), cfg);

    Path cssPath = blogDir.resolve(BLOG_STYLE_FILE);
    if (!Files.exists(cssPath)) {
      AtomicFiles.writeString(cssPath, defaultStyleCss());
    }

    Path tplPath = blogDir.resolve(BLOG_TEMPLATE_FILE);
    if (!Files.exists(tplPath)) {
      AtomicFiles.writeString(tplPath, defaultTemplateHtml());
    }

    if (listMarkdownFiles(blogDir).isEmpty()) {
      String today = TimeUtil.todayUtcDate();
      Path welcome = blogDir.resolve(today + "-welcome.md");
      AtomicFiles.writeString(
          welcome,
          "# Welcome to "
              + cleanTitle
              + "\n\n"
              + "This blog is hosted directly from a plain folder of Markdown files.\n\n"
              + "Drop `.md` files into this directory or click **New Post** in `/_admin`.\n");
    }

    refreshRssIfNeeded(blogDir, siteBaseUrl, true);
  }

  /**
   * "New Post" action: creates YYYY-MM-DD-slug.md atomically and updates rss.xml on disk.
   */
  public static Path createNewPost(
      Path blogDir, String postTitle, String markdownBody, String siteBaseUrl) throws IOException {
    if (!isBlogDirectory(blogDir)) {
      initBlogDirectory(blogDir, "My Blog", "Self-hosted posts", siteBaseUrl);
    }
    String cleanTitle =
        (postTitle == null || postTitle.isBlank()) ? "Untitled Post" : postTitle.trim();
    String slug = slugify(cleanTitle);
    String date = TimeUtil.todayUtcDate();
    String fileName = date + "-" + slug + ".md";
    Path target = blogDir.resolve(fileName);
    int suffix = 2;
    while (Files.exists(target)) {
      fileName = date + "-" + slug + "-" + (suffix++) + ".md";
      target = blogDir.resolve(fileName);
    }

    String body = (markdownBody == null) ? "" : markdownBody.trim();
    String fullMd =
        body.startsWith("# ")
            ? (body + "\n")
            : ("# " + cleanTitle + "\n\n" + body + "\n");
    AtomicFiles.writeString(target, fullMd);
    refreshRssIfNeeded(blogDir, siteBaseUrl, true);
    return target;
  }

  /**
   * Keeps rss.xml on disk synchronized with the .md files in blogDir
   * (so local file drops in Finder/Explorer automatically update rss.xml too).
   */
  public static void refreshRssIfNeeded(Path blogDir, String siteBaseUrl, boolean force)
      throws IOException {
    if (!isBlogDirectory(blogDir)) {
      return;
    }
    Path rssPath = blogDir.resolve(BLOG_RSS_FILE);
    List<Path> mdFiles = listMarkdownFiles(blogDir);

    if (!force && Files.isRegularFile(rssPath)) {
      FileTime rssTime = Files.getLastModifiedTime(rssPath);
      boolean stale =
          Files.getLastModifiedTime(blogDir.resolve(BLOG_CONFIG_FILE)).compareTo(rssTime) > 0;
      if (!stale) {
        for (Path md : mdFiles) {
          if (Files.getLastModifiedTime(md).compareTo(rssTime) > 0) {
            stale = true;
            break;
          }
        }
      }
      if (!stale) {
        return;
      }
    }

    BlogConfig cfg = JsonUtil.readFile(blogDir.resolve(BLOG_CONFIG_FILE), BlogConfig.class);
    List<PostSummary> posts = loadPosts(mdFiles);
    String base =
        siteBaseUrl.endsWith("/")
            ? siteBaseUrl.substring(0, siteBaseUrl.length() - 1)
            : siteBaseUrl;

    StringBuilder rss = new StringBuilder();
    rss.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    rss.append("<rss version=\"2.0\">\n  <channel>\n");
    rss.append("    <title>").append(escapeXml(cfg.title())).append("</title>\n");
    rss.append("    <link>").append(escapeXml(base + "/")).append("</link>\n");
    rss.append("    <description>").append(escapeXml(cfg.description())).append("</description>\n");
    for (PostSummary post : posts) {
      String postUrl = base + "/" + post.fileName();
      String pubDate =
          DateTimeFormatter.RFC_1123_DATE_TIME.format(
              ZonedDateTime.ofInstant(post.publishedInstant(), ZoneOffset.UTC));
      rss.append("    <item>\n");
      rss.append("      <title>").append(escapeXml(post.title())).append("</title>\n");
      rss.append("      <link>").append(escapeXml(postUrl)).append("</link>\n");
      rss.append("      <guid>").append(escapeXml(postUrl)).append("</guid>\n");
      rss.append("      <pubDate>").append(escapeXml(pubDate)).append("</pubDate>\n");
      rss.append("      <description>")
          .append(escapeXml(post.renderedHtml()))
          .append("</description>\n");
      rss.append("    </item>\n");
    }
    rss.append("  </channel>\n</rss>\n");
    AtomicFiles.writeString(rssPath, rss.toString());
  }

  public static String renderBlogIndexHtml(Path blogDir, String urlDirectoryPrefix, String siteBaseUrl)
      throws IOException {
    refreshRssIfNeeded(blogDir, siteBaseUrl, false);
    BlogConfig cfg = JsonUtil.readFile(blogDir.resolve(BLOG_CONFIG_FILE), BlogConfig.class);
    List<PostSummary> posts = loadPosts(listMarkdownFiles(blogDir));

    StringBuilder content = new StringBuilder();
    if (cfg.description() != null && !cfg.description().isBlank()) {
      content.append("<p class=\"blog-desc\">").append(escapeHtml(cfg.description())).append("</p>\n");
    }
    if (posts.isEmpty()) {
      content.append("<p>No posts yet.</p>");
    } else {
      content.append("<ul class=\"post-list\">\n");
      for (PostSummary post : posts) {
        content
            .append("  <li><span class=\"post-date\">")
            .append(escapeHtml(post.dateLabel()))
            .append("</span> <a href=\"")
            .append(escapeHtml(urlDirectoryPrefix + post.fileName()))
            .append("\">")
            .append(escapeHtml(post.title()))
            .append("</a></li>\n");
      }
      content.append("</ul>\n");
    }
    return applyTemplate(
        blogDir, cfg.title(), cfg.title(), content.toString(), urlDirectoryPrefix + BLOG_RSS_FILE);
  }

  public static String renderMarkdownFileHtml(Path mdFile, String urlDirectoryPrefix)
      throws IOException {
    String rawMd = Files.readString(mdFile, StandardCharsets.UTF_8);
    String title = extractTitle(rawMd, mdFile.getFileName().toString());
    Node doc = MD_PARSER.parse(rawMd);
    String bodyHtml = MD_RENDERER.render(doc);

    Path parent = mdFile.getParent();
    if (parent != null && isBlogDirectory(parent)) {
      BlogConfig cfg = JsonUtil.readFile(parent.resolve(BLOG_CONFIG_FILE), BlogConfig.class);
      String nav =
          "<p class=\"back-link\"><a href=\""
              + escapeHtml(urlDirectoryPrefix)
              + "\">&larr; All posts</a></p>\n";
      return applyTemplate(
          parent,
          title + " — " + cfg.title(),
          cfg.title(),
          nav + "<article class=\"post-body\">\n" + bodyHtml + "</article>\n",
          urlDirectoryPrefix + BLOG_RSS_FILE);
    }

    return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        + "<title>"
        + escapeHtml(title)
        + "</title>"
        + "<style>"
        + defaultStyleCss()
        + "</style></head><body><main>"
        + bodyHtml
        + "</main></body></html>";
  }

  public static String markdownToHtmlFragment(String markdown) {
    Node doc = MD_PARSER.parse(markdown == null ? "" : markdown);
    return MD_RENDERER.render(doc);
  }

  private static String applyTemplate(
      Path blogDir, String pageTitle, String blogTitle, String contentHtml, String rssHref)
      throws IOException {
    Path tplFile = blogDir.resolve(BLOG_TEMPLATE_FILE);
    String tpl =
        Files.isReadable(tplFile)
            ? Files.readString(tplFile, StandardCharsets.UTF_8)
            : defaultTemplateHtml();
    return tpl.replace("{{PAGE_TITLE}}", escapeHtml(pageTitle))
        .replace("{{BLOG_TITLE}}", escapeHtml(blogTitle))
        .replace("{{RSS_HREF}}", escapeHtml(rssHref))
        .replace("{{CONTENT}}", contentHtml);
  }

  private static List<Path> listMarkdownFiles(Path dir) throws IOException {
    List<Path> list = new ArrayList<>();
    try (var stream = Files.list(dir)) {
      for (Path p : stream.toList()) {
        String name = p.getFileName().toString();
        if (Files.isRegularFile(p)
            && !name.startsWith(".")
            && !name.startsWith("_")
            && name.toLowerCase(Locale.ROOT).endsWith(".md")) {
          list.add(p);
        }
      }
    }
    return list;
  }

  private static List<PostSummary> loadPosts(List<Path> mdFiles) throws IOException {
    List<PostSummary> posts = new ArrayList<>(mdFiles.size());
    for (Path p : mdFiles) {
      String fileName = p.getFileName().toString();
      String raw = Files.readString(p, StandardCharsets.UTF_8);
      String title = extractTitle(raw, fileName);
      String stem = fileName.substring(0, fileName.length() - 3);
      Matcher m = DATE_PREFIX.matcher(stem);
      Instant pubInstant;
      String dateLabel;
      if (m.matches()) {
        dateLabel = m.group(1);
        try {
          pubInstant =
              LocalDate.parse(dateLabel)
                  .atStartOfDay(ZoneOffset.UTC)
                  .toInstant();
        } catch (Exception e) {
          pubInstant = Files.getLastModifiedTime(p).toInstant();
        }
      } else {
        pubInstant = Files.getLastModifiedTime(p).toInstant();
        dateLabel = TimeUtil.formatUtcDate(pubInstant);
      }
      String html = MD_RENDERER.render(MD_PARSER.parse(raw));
      posts.add(new PostSummary(fileName, title, dateLabel, pubInstant, html));
    }
    posts.sort(
        Comparator.comparing(PostSummary::publishedInstant)
            .reversed()
            .thenComparing(PostSummary::fileName, Comparator.reverseOrder()));
    return posts;
  }

  private static String extractTitle(String markdown, String fallbackFileName) {
    for (String line : markdown.split("\n")) {
      String t = line.trim();
      if (t.startsWith("# ")) {
        return t.substring(2).trim();
      }
    }
    String stem =
        fallbackFileName.endsWith(".md")
            ? fallbackFileName.substring(0, fallbackFileName.length() - 3)
            : fallbackFileName;
    Matcher m = DATE_PREFIX.matcher(stem);
    return m.matches() ? m.group(2).replace('-', ' ') : stem;
  }

  private static String slugify(String title) {
    String s =
        title
            .toLowerCase(Locale.ROOT)
            .replaceAll("[^a-z0-9]+", "-")
            .replaceAll("(^-|-$)", "");
    if (s.isEmpty()) {
      return "post";
    }
    return s.length() > 48 ? s.substring(0, 48).replaceAll("-$", "") : s;
  }

  private static String defaultTemplateHtml() {
    return """
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>{{PAGE_TITLE}}</title>
          <link rel="stylesheet" href="style.css">
          <link rel="alternate" type="application/rss+xml" title="{{BLOG_TITLE}} RSS" href="{{RSS_HREF}}">
        </head>
        <body>
          <header class="site-header">
            <h1><a href="./">{{BLOG_TITLE}}</a></h1>
            <a class="rss-link" href="{{RSS_HREF}}">RSS</a>
          </header>
          <main>
            {{CONTENT}}
          </main>
        </body>
        </html>
        """;
  }

  private static String defaultStyleCss() {
    return """
        body {
          font-family: system-ui, -apple-system, sans-serif;
          max-width: 700px;
          margin: 2.5rem auto;
          padding: 0 1.25rem;
          line-height: 1.65;
          color: #1f2328;
          background: #fcfcfa;
        }
        .site-header {
          display: flex;
          justify-content: space-between;
          align-items: baseline;
          border-bottom: 1px solid #d8dee4;
          padding-bottom: 0.75rem;
          margin-bottom: 2rem;
        }
        .site-header h1 { margin: 0; font-size: 1.5rem; }
        .site-header a { text-decoration: none; color: inherit; }
        .rss-link {
          font-size: 0.85rem;
          padding: 2px 8px;
          border: 1px solid #d0d7de;
          border-radius: 4px;
        }
        .post-list { list-style: none; padding: 0; }
        .post-list li { margin: 0.75rem 0; }
        .post-date {
          font-family: ui-monospace, monospace;
          color: #57606a;
          margin-right: 0.75rem;
        }
        img, video { max-width: 100%; height: auto; border-radius: 6px; }
        pre { background: #f3f4f6; padding: 1rem; overflow-x: auto; border-radius: 6px; }
        code { font-family: ui-monospace, monospace; }
        """;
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

  private static String escapeXml(String s) {
    return escapeHtml(s).replace("'", "&apos;");
  }
}
