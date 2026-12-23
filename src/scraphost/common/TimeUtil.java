package scraphost.common;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

/**
 * Fixed-width UTC ISO-8601 timestamps ('yyyy-MM-ddTHH:mm:ss.SSSZ', always 24 chars)
 * so SQLite TEXT columns sort identically lexicographically and chronologically,
 * avoiding Instant.toString()'s omission of '.000' on exact whole seconds.
 */
public final class TimeUtil {
  private static final DateTimeFormatter UTC_MILLIS_FMT =
      DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

  private static final DateTimeFormatter UTC_DATE_FMT =
      DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);

  private TimeUtil() {}

  public static String nowUtc() {
    return formatUtc(Instant.now());
  }

  public static String formatUtc(Instant instant) {
    return UTC_MILLIS_FMT.format(instant);
  }

  public static Instant parseUtc(String text) {
    return Instant.parse(text);
  }

  public static String todayUtcDate() {
    return formatUtcDate(Instant.now());
  }

  public static String formatUtcDate(Instant instant) {
    return UTC_DATE_FMT.format(instant);
  }
}
