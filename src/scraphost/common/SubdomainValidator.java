package scraphost.common;

import java.util.Locale;
import java.util.regex.Pattern;

public final class SubdomainValidator {
  private static final Pattern LABEL_PATTERN =
      Pattern.compile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$");

  private static final Pattern DOMAIN_PATTERN =
      Pattern.compile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$");

  private SubdomainValidator() {}

  public static String normalizeLabel(String raw) {
    if (raw == null) {
      return "";
    }
    return raw.trim().toLowerCase(Locale.ROOT);
  }

  public static boolean isValidSubdomainLabel(String raw) {
    String label = normalizeLabel(raw);
    if (label.isEmpty() || label.length() > 63) {
      return false;
    }
    if (label.startsWith("xn--")) {
      return false;
    }
    return LABEL_PATTERN.matcher(label).matches();
  }

  public static boolean isValidDomainName(String raw) {
    String domain = normalizeLabel(raw);
    if (domain.isEmpty() || domain.length() > 253) {
      return false;
    }
    return DOMAIN_PATTERN.matcher(domain).matches();
  }
}
