package scraphost.client;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/**
 * Manages the per-user Windows "Run at Sign-In" registry entry
 * (HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run -> "ScrapHost")
 * pointing to the installed jpackage ScrapHost.exe with `--minimized`.
 *
 * Uses `reg.exe import <temp.reg>` (standard UTF-16LE .reg format) to avoid Windows
 * CreateProcess / ProcessBuilder inner-quote splitting quirks, requires zero Admin/UAC
 * elevation, and integrates directly with Windows 11 Settings -> Apps -> Startup.
 */
public final class WindowsStartupManager {
  private static final String RUN_REG_KEY_QUERY =
      "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
  private static final String RUN_REG_KEY_FULL =
      "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
  private static final String REG_VALUE_NAME = "ScrapHost";

  private WindowsStartupManager() {}

  public static boolean isWindows() {
    return System.getProperty("os.name", "")
        .toLowerCase(Locale.ROOT)
        .contains("win");
  }

  /**
   * Resolves the native ScrapHost.exe launcher path when packaged via jpackage.
   */
  public static Optional<Path> resolveInstalledLauncherExe() {
    if (!isWindows()) {
      return Optional.empty();
    }
    String jpkgPath = System.getProperty("jpackage.app-path");
    if (jpkgPath != null && !jpkgPath.isBlank()) {
      Path p = Path.of(jpkgPath).toAbsolutePath();
      if (Files.isRegularFile(p)) {
        return Optional.of(p);
      }
    }
    Optional<String> cmd = ProcessHandle.current().info().command();
    if (cmd.isPresent()) {
      String c = cmd.get();
      String lower = c.toLowerCase(Locale.ROOT);
      if (lower.endsWith(".exe")
          && !lower.endsWith("\\java.exe")
          && !lower.endsWith("\\javaw.exe")) {
        Path p = Path.of(c).toAbsolutePath();
        if (Files.isRegularFile(p)) {
          return Optional.of(p);
        }
      }
    }
    Path defaultInstalled = Path.of("C:\\Program Files\\ScrapHost\\ScrapHost.exe");
    if (Files.isRegularFile(defaultInstalled)) {
      return Optional.of(defaultInstalled);
    }
    return Optional.empty();
  }

  public static boolean isSupported() {
    return isWindows() && resolveInstalledLauncherExe().isPresent();
  }

  public static String buildStartupCommandValue(Path exePath) {
    return "\"" + exePath.toAbsolutePath() + "\" --minimized";
  }

  /**
   * Formats a Windows Registry Editor Version 5.00 `.reg` file body for setting or
   * deleting the HKCU Run entry.
   */
  public static String buildRegFileContent(String exePathStringOrNull) {
    StringBuilder sb = new StringBuilder();
    sb.append("Windows Registry Editor Version 5.00\r\n\r\n");
    sb.append("[").append(RUN_REG_KEY_FULL).append("]\r\n");
    if (exePathStringOrNull == null) {
      sb.append("\"").append(REG_VALUE_NAME).append("\"=-\r\n\r\n");
    } else {
      String rawValue = "\"" + exePathStringOrNull + "\" --minimized";
      String regEscaped = rawValue.replace("\\", "\\\\").replace("\"", "\\\"");
      sb.append("\"")
          .append(REG_VALUE_NAME)
          .append("\"=\"")
          .append(regEscaped)
          .append("\"\r\n\r\n");
    }
    return sb.toString();
  }

  public static boolean isEnabled() {
    if (!isWindows()) {
      return false;
    }
    try {
      Process p =
          new ProcessBuilder("reg", "query", RUN_REG_KEY_QUERY, "/v", REG_VALUE_NAME)
              .redirectErrorStream(true)
              .start();
      p.getInputStream().readAllBytes();
      boolean done = p.waitFor(5, TimeUnit.SECONDS);
      return done && p.exitValue() == 0;
    } catch (Exception e) {
      return false;
    }
  }

  public static void setEnabled(boolean enable) throws Exception {
    if (!isWindows()) {
      throw new UnsupportedOperationException("Windows startup entry only applies on Windows.");
    }
    String regText;
    if (enable) {
      Path exe =
          resolveInstalledLauncherExe()
              .orElseThrow(
                  () ->
                      new IllegalStateException(
                          "ScrapHost.exe launcher path not found (install via ScrapHost MSI first)."));
      regText = buildRegFileContent(exe.toAbsolutePath().toString());
    } else {
      regText = buildRegFileContent(null);
    }

    Path tmpReg = Files.createTempFile("scraphost-startup-", ".reg");
    try {
      // Standard Windows .reg encoding: UTF-16LE with 0xFF 0xFE BOM
      ByteArrayOutputStream bytes = new ByteArrayOutputStream();
      bytes.write(0xFF);
      bytes.write(0xFE);
      bytes.write(regText.getBytes(StandardCharsets.UTF_16LE));
      Files.write(tmpReg, bytes.toByteArray());

      Process p =
          new ProcessBuilder("reg", "import", tmpReg.toAbsolutePath().toString())
              .redirectErrorStream(true)
              .start();
      byte[] outBytes = p.getInputStream().readAllBytes();
      boolean finished = p.waitFor(5, TimeUnit.SECONDS);
      String output = new String(outBytes, StandardCharsets.UTF_8).trim();
      if (!finished || p.exitValue() != 0) {
        throw new IllegalStateException(
            "reg import failed (exit "
                + (finished ? p.exitValue() : "timeout")
                + (output.isEmpty() ? ")" : "): " + output));
      }
    } finally {
      Files.deleteIfExists(tmpReg);
    }
  }
}
