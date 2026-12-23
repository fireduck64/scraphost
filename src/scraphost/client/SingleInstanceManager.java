package scraphost.client;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import scraphost.common.AtomicFiles;
import scraphost.common.CryptoUtil;

/**
 * Ensures only one ScrapHost desktop UI instance runs per user.
 * If ScrapHost is already running (e.g. minimized in the System Tray) and the user
 * double-clicks the Desktop/Start Menu shortcut again, signals the existing instance
 * over loopback to restore & focus its window, then exits cleanly.
 */
public final class SingleInstanceManager implements AutoCloseable {
  private final Path lockFile;
  private final Path endpointFile;
  private FileChannel lockChannel;
  private FileLock fileLock;
  private ServerSocket wakeServer;
  private Thread acceptThread;

  public SingleInstanceManager() {
    this(
        Path.of(System.getProperty("user.home", "."), ".scraphost-instance.lock"),
        Path.of(System.getProperty("user.home", "."), ".scraphost-instance.port"));
  }

  public SingleInstanceManager(Path lockFile, Path endpointFile) {
    this.lockFile = lockFile;
    this.endpointFile = endpointFile;
  }

  /**
   * Attempts to become the primary instance.
   * Returns true if this JVM is now the primary instance (and installs onWakeSignal callback).
   * Returns false if another instance is already running (after signaling it to wake up).
   */
  public boolean tryAcquireOrWakeExisting(Runnable onWakeSignal) {
    try {
      Path parent = lockFile.toAbsolutePath().getParent();
      if (parent != null) {
        Files.createDirectories(parent);
      }
      lockChannel =
          FileChannel.open(
              lockFile,
              StandardOpenOption.CREATE,
              StandardOpenOption.READ,
              StandardOpenOption.WRITE);
      fileLock = lockChannel.tryLock();
    } catch (Exception e) {
      fileLock = null;
    }

    if (fileLock == null) {
      // Another instance holds the OS file lock -> send wake signal over loopback!
      signalExistingInstance();
      closeQuietly(lockChannel);
      lockChannel = null;
      return false;
    }

    // We are the primary instance -> start loopback wake listener
    try {
      String wakeSecret = CryptoUtil.generateNonce();
      wakeServer = new ServerSocket();
      wakeServer.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
      int port = wakeServer.getLocalPort();
      AtomicFiles.writeString(endpointFile, port + ":" + wakeSecret + "\n");

      acceptThread =
          new Thread(
              () -> acceptLoop(wakeSecret, onWakeSignal),
              "scraphost-single-instance-wake");
      acceptThread.setDaemon(true);
      acceptThread.start();
    } catch (IOException e) {
      // Even if loopback wake socket fails, keep the file lock
    }
    return true;
  }

  private void acceptLoop(String expectedSecret, Runnable onWakeSignal) {
    while (wakeServer != null && !wakeServer.isClosed()) {
      try (Socket client = wakeServer.accept()) {
        client.setSoTimeout(1500);
        BufferedReader br =
            new BufferedReader(
                new InputStreamReader(client.getInputStream(), StandardCharsets.UTF_8));
        String line = br.readLine();
        if (("WAKE " + expectedSecret).equals(line) && onWakeSignal != null) {
          onWakeSignal.run();
        }
      } catch (IOException ignored) {
        if (wakeServer == null || wakeServer.isClosed()) {
          break;
        }
      }
    }
  }

  private void signalExistingInstance() {
    if (!Files.isReadable(endpointFile)) {
      return;
    }
    try {
      String raw = Files.readString(endpointFile, StandardCharsets.UTF_8).trim();
      int colon = raw.indexOf(':');
      if (colon <= 0) {
        return;
      }
      int port = Integer.parseInt(raw.substring(0, colon));
      String secret = raw.substring(colon + 1);
      try (Socket sock = new Socket()) {
        sock.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 1200);
        sock.setSoTimeout(1200);
        Writer w = new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8);
        w.write("WAKE " + secret + "\n");
        w.flush();
      }
    } catch (Exception ignored) {
    }
  }

  @Override
  public void close() {
    try {
      if (wakeServer != null) {
        wakeServer.close();
      }
    } catch (IOException ignored) {
    }
    try {
      Files.deleteIfExists(endpointFile);
    } catch (IOException ignored) {
    }
    try {
      if (fileLock != null && fileLock.isValid()) {
        fileLock.release();
      }
    } catch (IOException ignored) {
    }
    closeQuietly(lockChannel);
  }

  private static void closeQuietly(AutoCloseable c) {
    if (c != null) {
      try {
        c.close();
      } catch (Exception ignored) {
      }
    }
  }
}
