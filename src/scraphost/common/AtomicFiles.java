package scraphost.common;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.UUID;

/**
 * Atomic file output helpers: always write to a sibling temporary file first
 * and move into the target path on completion so partial writes are never visible.
 */
public final class AtomicFiles {
  public static final class QuotaExceededException extends IOException {
    public QuotaExceededException(String message) {
      super(message);
    }
  }

  private AtomicFiles() {}

  public static void writeString(Path target, String content) throws IOException {
    writeBytes(target, content.getBytes(StandardCharsets.UTF_8));
  }

  public static void writeBytes(Path target, byte[] bytes) throws IOException {
    Path parent = target.toAbsolutePath().getParent();
    if (parent != null) {
      Files.createDirectories(parent);
    }
    Path tmp = siblingTemp(target);
    boolean moved = false;
    try {
      Files.write(
          tmp,
          bytes,
          StandardOpenOption.CREATE_NEW,
          StandardOpenOption.WRITE);
      moveIntoPlace(tmp, target);
      moved = true;
    } finally {
      if (!moved) {
        Files.deleteIfExists(tmp);
      }
    }
  }

  public static long writeStream(Path target, InputStream in, long maxBytes) throws IOException {
    Path parent = target.toAbsolutePath().getParent();
    if (parent != null) {
      Files.createDirectories(parent);
    }
    Path tmp = siblingTemp(target);
    boolean moved = false;
    long total = 0L;
    try {
      try (OutputStream out =
          Files.newOutputStream(
              tmp, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
        byte[] buf = new byte[64 * 1024];
        int read;
        while ((read = in.read(buf)) != -1) {
          total += read;
          if (maxBytes > 0 && total > maxBytes) {
            throw new QuotaExceededException(
                "Upload exceeds limit of " + maxBytes + " bytes");
          }
          out.write(buf, 0, read);
        }
        out.flush();
      }
      moveIntoPlace(tmp, target);
      moved = true;
      return total;
    } finally {
      if (!moved) {
        Files.deleteIfExists(tmp);
      }
    }
  }

  private static Path siblingTemp(Path target) {
    Path abs = target.toAbsolutePath();
    String fileName = abs.getFileName().toString();
    return abs.resolveSibling("." + fileName + ".tmp-" + UUID.randomUUID());
  }

  private static void moveIntoPlace(Path tmp, Path target) throws IOException {
    try {
      Files.move(
          tmp,
          target,
          StandardCopyOption.REPLACE_EXISTING,
          StandardCopyOption.ATOMIC_MOVE);
    } catch (AtomicMoveNotSupportedException e) {
      Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
    }
  }
}
