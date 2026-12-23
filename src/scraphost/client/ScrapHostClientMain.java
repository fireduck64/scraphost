package scraphost.client;

import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import javax.swing.SwingUtilities;
import scraphost.client.ClientEngine.ClaimedSiteBundle;
import scraphost.client.NetworkInspector.StartupNetworkReport;
import scraphost.common.ApiModels.GetHelpResponse;

/**
 * Main entry point for ScrapHost Client:
 * - Launches native Swing + FlatLaf GUI by default on Windows, macOS, and Linux desktops
 *   (supports `--minimized` to start quietly in the OS System Tray on Windows login)
 * - Supports `--headless` CLI mode for Raspberry Pi, Linux VMs, and automated tests
 */
public final class ScrapHostClientMain {
  private ScrapHostClientMain() {}

  public static void main(String[] args) throws Exception {
    boolean headless = GraphicsEnvironment.isHeadless();
    boolean minimized = false;
    Path workspaceDir = null;
    Integer portOverride = null;
    String claimSubdomain = null;
    String claimDomain = null;
    Integer runSeconds = null;

    for (int i = 0; i < args.length; i++) {
      switch (args[i]) {
        case "--headless" -> headless = true;
        case "--minimized" -> minimized = true;
        case "--workspace" -> workspaceDir = Path.of(args[++i]);
        case "--https-port" -> portOverride = Integer.parseInt(args[++i]);
        case "--run-seconds" -> runSeconds = Integer.parseInt(args[++i]);
        case "--claim" -> {
          String fqdn = args[++i];
          int dot = fqdn.indexOf('.');
          if (dot <= 0) {
            throw new IllegalArgumentException("--claim expects <subdomain>.<baseDomain>");
          }
          claimSubdomain = fqdn.substring(0, dot);
          claimDomain = fqdn.substring(dot + 1);
        }
        default ->
            throw new IllegalArgumentException("Unknown argument: " + args[i]);
      }
    }

    if (!headless) {
      final Path initialWs = workspaceDir;
      final Integer initialPort = portOverride;
      final boolean initialMinimized = minimized;
      final java.util.concurrent.atomic.AtomicReference<ScrapHostGui> guiRef =
          new java.util.concurrent.atomic.AtomicReference<>();

      SingleInstanceManager singleInstance = new SingleInstanceManager();
      boolean acquired =
          singleInstance.tryAcquireOrWakeExisting(
              () ->
                  SwingUtilities.invokeLater(
                      () -> {
                        ScrapHostGui g = guiRef.get();
                        if (g != null) {
                          g.restoreWindow();
                        }
                      }));
      if (!acquired) {
        // Woke up existing running System Tray instance -> exit cleanly!
        System.exit(0);
        return;
      }

      SwingUtilities.invokeLater(
          () -> {
            ScrapHostGui gui =
                new ScrapHostGui(
                    initialWs, initialPort, initialMinimized, singleInstance);
            guiRef.set(gui);
            gui.showAndStart();
          });
      return;
    }

    if (workspaceDir == null) {
      workspaceDir =
          Path.of(System.getProperty("user.home", "."), "ScrapHost").toAbsolutePath();
    }

    try (ClientEngine engine =
        new ClientEngine(workspaceDir, portOverride, null, true, System.out::println)) {
      engine.start();
      StartupNetworkReport report = engine.runNetworkCheck();
      if (!report.anyReachable()) {
        try {
          GetHelpResponse help = engine.fetchTroubleshootingGuide(report);
          System.out.println("\n--- Troubleshooting Guide (" + help.detectedSummary() + ") ---");
          System.out.println(help.guideMarkdown());
          System.out.println("-----------------------------------------------------------\n");
        } catch (Exception e) {
          System.err.println("Could not fetch gethelp guide: " + e.getMessage());
        }
      } else {
        if (claimSubdomain != null && claimDomain != null) {
          ClaimedSiteBundle bundle = engine.claimNewSite(claimSubdomain, claimDomain, 0L);
          System.out.println("Claimed: https://" + bundle.site().fqdn());
          System.out.println("SAVE RECOVERY CODE: " + bundle.recoveryCode());
          System.out.println("Friend Admin Invite URL: " + bundle.initialInviteUrl());
        }
        engine.syncAllSitesDnsAndCerts();
      }
      if (runSeconds != null) {
        Thread.sleep(runSeconds * 1000L);
      } else {
        Thread.currentThread().join();
      }
    }
  }
}
