package scraphost.client;

import com.formdev.flatlaf.FlatLightLaf;
import java.awt.AWTException;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Frame;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Image;
import java.awt.Insets;
import java.awt.MenuItem;
import java.awt.PopupMenu;
import java.awt.SystemTray;
import java.awt.Toolkit;
import java.awt.TrayIcon;
import java.awt.datatransfer.StringSelection;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.DefaultListCellRenderer;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JEditorPane;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.WindowConstants;
import javax.swing.border.TitledBorder;
import scraphost.client.ClientEngine.ClaimedSiteBundle;
import scraphost.client.NetworkInspector.StartupNetworkReport;
import scraphost.client.WorkspaceManager.SiteConfig;
import scraphost.common.ApiModels;
import scraphost.common.ApiModels.DomainItem;
import scraphost.common.ApiModels.GetHelpResponse;
import scraphost.common.ApiModels.SubdomainCheckResponse;
import scraphost.common.AtomicFiles;

/**
 * Native cross-platform Swing + FlatLaf desktop GUI for ScrapHost:
 * 1. Remembers last selected workspace folder (so reboots / --minimized start unattended)
 * 2. Minimizes to OS System Tray on window close so hosted sites stay online
 * 3. Includes Windows "Start automatically at login" toggle
 * 4. Runs Startup Network & Port 443 check -> Big Green Checkmark or Router/ISP gethelp guide
 */
public final class ScrapHostGui {
  private static final String CARD_CHECKING = "CHECKING";
  private static final String CARD_HELP = "HELP";
  private static final String CARD_SITES = "SITES";

  private final JFrame frame;
  private final CardLayout cards = new CardLayout();
  private final JPanel cardPanel = new JPanel(cards);
  private final JTextArea logArea = new JTextArea(7, 60);

  // Help card widgets
  private final JLabel detectedRouterLabel = new JLabel();
  private final JEditorPane helpHtmlPane = new JEditorPane("text/html", "");

  // Main Sites card widgets
  private final JLabel greenStatusBanner = new JLabel();
  private final JLabel duplicateWarnBanner = new JLabel();
  private final DefaultListModel<String> siteListModel = new DefaultListModel<>();
  private final JList<String> siteList = new JList<>(siteListModel);
  private final JComboBox<String> domainDropdown = new JComboBox<>();
  private final JTextField subdomainInput = new JTextField(16);
  private final JButton checkAvailBtn = new JButton("Check Availability");
  private final JButton claimSiteBtn = new JButton("Claim New Site");
  private final JButton recoverSiteBtn = new JButton("Use Recovery Code...");
  private final JProgressBar addSiteProgressBar = new JProgressBar();
  private final JLabel addSiteStatusLabel = new JLabel(" ");

  private final TitledBorder manageSiteBorder =
      BorderFactory.createTitledBorder("Manage Selected Site");
  private final JButton openLiveSiteBtn = new JButton("Open Live Site");
  private final JButton openWebAdminBtn = new JButton("Open Web Admin (/_admin)");
  private final JButton openFolderBtn = new JButton("Open Content Folder");
  private final JButton copyInviteBtn = new JButton("Copy Friend Invite Link");

  private final JCheckBox runAtStartupCheck =
      new JCheckBox("Start ScrapHost automatically when I sign in to Windows (minimized to tray)");
  private final JLabel footerStatusLabel = new JLabel();

  private ClientEngine engine;
  private Path workspacePath;
  private final Integer portOverride;
  private final boolean startMinimized;
  private final SingleInstanceManager singleInstance;
  private TrayIcon trayIcon;
  private boolean trayHintShown = false;

  public ScrapHostGui(
      Path initialWorkspacePath,
      Integer portOverride,
      boolean startMinimized,
      SingleInstanceManager singleInstance) {
    FlatLightLaf.setup();
    this.workspacePath =
        initialWorkspacePath != null
            ? initialWorkspacePath
            : loadRememberedWorkspace().orElse(null);
    this.portOverride = portOverride;
    this.startMinimized = startMinimized;
    this.singleInstance = singleInstance;

    this.frame =
        new JFrame(
            "ScrapHost v" + ApiModels.VERSION + " — Self-Hosted Web Publisher");
    this.frame.setIconImages(AppIcon.windowIcons());
    this.frame.setMinimumSize(new Dimension(880, 650));

    setupSystemTrayOrExitBehavior();

    logArea.setEditable(false);
    logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

    cardPanel.add(buildCheckingCard(), CARD_CHECKING);
    cardPanel.add(buildHelpCard(), CARD_HELP);
    cardPanel.add(buildSitesCard(), CARD_SITES);

    JScrollPane logScroll = new JScrollPane(logArea);
    logScroll.setBorder(BorderFactory.createTitledBorder("Live Activity Log"));

    JSplitPane split =
        new JSplitPane(JSplitPane.VERTICAL_SPLIT, cardPanel, logScroll);
    split.setResizeWeight(0.76);

    JPanel root = new JPanel(new BorderLayout());
    root.add(split, BorderLayout.CENTER);

    JPanel footer = new JPanel(new BorderLayout());
    footer.setBorder(
        BorderFactory.createCompoundBorder(
            BorderFactory.createMatteBorder(1, 0, 0, 0, new Color(216, 222, 228)),
            BorderFactory.createEmptyBorder(4, 12, 4, 12)));
    footerStatusLabel.setForeground(new Color(87, 96, 106));
    footerStatusLabel.setFont(footerStatusLabel.getFont().deriveFont(12f));
    updateFooterLabel();
    footer.add(footerStatusLabel, BorderLayout.WEST);
    root.add(footer, BorderLayout.SOUTH);

    frame.setContentPane(root);
    frame.pack();
    frame.setLocationRelativeTo(null);
  }

  public void showAndStart() {
    if (workspacePath == null) {
      frame.setVisible(true);
      workspacePath = promptForWorkspaceDirectory();
      saveRememberedWorkspace(workspacePath);
    } else if (!startMinimized || trayIcon == null) {
      frame.setVisible(true);
    }
    updateFooterLabel();
    startEngineAndRunStartupCheck();
  }

  private void updateFooterLabel() {
    String wsText = (workspacePath == null) ? "(not selected yet)" : workspacePath.toString();
    footerStatusLabel.setText(
        "ScrapHost v"
            + ApiModels.VERSION
            + "   \u2022   Build "
            + ApiModels.BUILD
            + "   \u2022   Workspace: "
            + wsText);
  }

  private void setupSystemTrayOrExitBehavior() {
    if (!SystemTray.isSupported()) {
      frame.setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);
      return;
    }
    try {
      SystemTray tray = SystemTray.getSystemTray();
      int trayPx = tray.getTrayIconSize().width;
      Image img = AppIcon.render(Math.max(16, trayPx));

      PopupMenu menu = new PopupMenu();
      MenuItem verItem = new MenuItem("ScrapHost v" + ApiModels.VERSION);
      verItem.setEnabled(false);
      MenuItem openItem = new MenuItem("Open ScrapHost");
      openItem.addActionListener(e -> SwingUtilities.invokeLater(this::restoreWindow));
      MenuItem quitItem = new MenuItem("Quit ScrapHost (Stop Web Server)");
      quitItem.addActionListener(e -> SwingUtilities.invokeLater(this::shutdownAndExit));
      menu.add(verItem);
      menu.addSeparator();
      menu.add(openItem);
      menu.addSeparator();
      menu.add(quitItem);

      trayIcon =
          new TrayIcon(
              img,
              "ScrapHost v" + ApiModels.VERSION + " — Web Publisher Running",
              menu);
      trayIcon.setImageAutoSize(true);
      trayIcon.addActionListener(e -> SwingUtilities.invokeLater(this::restoreWindow));
      tray.add(trayIcon);

      frame.setDefaultCloseOperation(WindowConstants.HIDE_ON_CLOSE);
      frame.addWindowListener(
          new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
              if (!trayHintShown && trayIcon != null) {
                trayHintShown = true;
                trayIcon.displayMessage(
                    "ScrapHost Still Running",
                    "Your sites stay online in the background. Right-click the ScrapHost tray icon to quit.",
                    TrayIcon.MessageType.INFO);
              }
            }
          });
    } catch (AWTException e) {
      trayIcon = null;
      frame.setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);
    }
  }

  public void restoreWindow() {
    frame.setVisible(true);
    frame.setExtendedState(frame.getExtendedState() & ~Frame.ICONIFIED);
    frame.setAlwaysOnTop(true);
    frame.toFront();
    frame.requestFocus();
    frame.setAlwaysOnTop(false);
  }

  private void shutdownAndExit() {
    if (singleInstance != null) {
      singleInstance.close();
    }
    if (trayIcon != null && SystemTray.isSupported()) {
      SystemTray.getSystemTray().remove(trayIcon);
    }
    if (engine != null) {
      try {
        engine.close();
      } catch (Exception ignored) {
      }
    }
    System.exit(0);
  }

  private static Path workspacePointerFile() {
    return Path.of(System.getProperty("user.home", "."), ".scraphost-workspace");
  }

  private static Optional<Path> loadRememberedWorkspace() {
    Path ptr = workspacePointerFile();
    if (!Files.isReadable(ptr)) {
      return Optional.empty();
    }
    try {
      String raw = Files.readString(ptr, StandardCharsets.UTF_8).trim();
      if (!raw.isEmpty()) {
        Path dir = Path.of(raw).toAbsolutePath().normalize();
        if (Files.isDirectory(dir)) {
          return Optional.of(dir);
        }
      }
    } catch (Exception ignored) {
    }
    return Optional.empty();
  }

  private static void saveRememberedWorkspace(Path dir) {
    try {
      AtomicFiles.writeString(
          workspacePointerFile(), dir.toAbsolutePath().normalize().toString() + "\n");
    } catch (IOException ignored) {
    }
  }

  private Path promptForWorkspaceDirectory() {
    Path defaultDir =
        Path.of(System.getProperty("user.home", "."), "ScrapHost").toAbsolutePath();
    int choice =
        JOptionPane.showConfirmDialog(
            frame,
            "ScrapHost stores all your sites, keys, TLS certificates, and files in a single portable folder.\n\n"
                + "Use default folder?\n"
                + defaultDir
                + "\n\n(Click 'No' to pick a different folder.)",
            "Choose ScrapHost Folder",
            JOptionPane.YES_NO_OPTION);
    if (choice == JOptionPane.YES_OPTION) {
      return defaultDir;
    }
    JFileChooser chooser = new JFileChooser();
    chooser.setDialogTitle("Select ScrapHost Workspace Directory");
    chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
    chooser.setSelectedFile(defaultDir.toFile());
    if (chooser.showOpenDialog(frame) == JFileChooser.APPROVE_OPTION) {
      return chooser.getSelectedFile().toPath();
    }
    return defaultDir;
  }

  private void startEngineAndRunStartupCheck() {
    cards.show(cardPanel, CARD_CHECKING);
    new SwingWorker<StartupNetworkReport, Void>() {
      private GetHelpResponse helpResp;
      private List<DomainItem> domains;
      private Exception startupError;

      @Override
      protected StartupNetworkReport doInBackground() {
        try {
          if (engine == null) {
            engine =
                new ClientEngine(
                    workspacePath, portOverride, null, true, ScrapHostGui.this::appendLog);
            engine.start();
          }
          StartupNetworkReport report = engine.runNetworkCheck();
          if (report.anyReachable()) {
            try {
              domains = engine.listSelectableDomains();
            } catch (Exception e) {
              appendLog("Could not load domain list: " + e.getMessage());
            }
            engine.syncAllSitesDnsAndCerts();
          } else {
            try {
              helpResp = engine.fetchTroubleshootingGuide(report);
            } catch (Exception e) {
              appendLog("Could not fetch server help guide: " + e.getMessage());
            }
          }
          return report;
        } catch (Exception e) {
          startupError = e;
          return null;
        }
      }

      @Override
      protected void done() {
        try {
          StartupNetworkReport report = get();
          if (startupError != null || report == null) {
            restoreWindow();
            JOptionPane.showMessageDialog(
                frame,
                "Failed starting local web server on port 443:\n"
                    + (startupError != null ? startupError.getMessage() : "Unknown error")
                    + "\n\nOn Linux, run scripts/linux-allow-port443.sh once to allow unprivileged port 443.",
                "Startup Error",
                JOptionPane.ERROR_MESSAGE);
            return;
          }

          if (report.anyReachable()) {
            populateSitesDashboard(report, domains);
            cards.show(cardPanel, CARD_SITES);
          } else {
            // If port 443 is blocked even on --minimized boot, surface the window so the user notices!
            restoreWindow();
            populateHelpScreen(report, helpResp);
            cards.show(cardPanel, CARD_HELP);
          }
        } catch (Exception e) {
          appendLog("UI error: " + e.getMessage());
        }
      }
    }.execute();
  }

  private JPanel buildCheckingCard() {
    JPanel p = new JPanel(new GridBagLayout());
    JLabel lbl =
        new JLabel(
            "<html><div style='text-align:center'><h2>Checking Network &amp; Port 443...</h2>"
                + "<p>Testing IPv6 reachability, trying UPnP port mapping, and verifying your external port.</p></div></html>");
    p.add(lbl);
    return p;
  }

  private JPanel buildHelpCard() {
    JPanel p = new JPanel(new BorderLayout(12, 12));
    p.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));

    detectedRouterLabel.setFont(detectedRouterLabel.getFont().deriveFont(Font.BOLD, 15f));
    p.add(detectedRouterLabel, BorderLayout.NORTH);

    helpHtmlPane.setEditable(false);
    p.add(new JScrollPane(helpHtmlPane), BorderLayout.CENTER);

    JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT));
    JButton openLogBtn = new JButton("Open Log File");
    openLogBtn.addActionListener(e -> onOpenLogFile());
    JButton skipBtn = new JButton("Manage Local Sites Anyway");
    skipBtn.addActionListener(
        e -> {
          refreshSiteList();
          cards.show(cardPanel, CARD_SITES);
        });
    JButton retestBtn = new JButton("Re-test Connection");
    retestBtn.setFont(retestBtn.getFont().deriveFont(Font.BOLD));
    retestBtn.addActionListener(e -> startEngineAndRunStartupCheck());

    actions.add(openLogBtn);
    actions.add(skipBtn);
    actions.add(retestBtn);
    p.add(actions, BorderLayout.SOUTH);
    return p;
  }

  private JPanel buildSitesCard() {
    JPanel p = new JPanel(new BorderLayout(12, 12));
    p.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));

    JPanel topBanners = new JPanel(new BorderLayout(4, 4));
    greenStatusBanner.setOpaque(true);
    greenStatusBanner.setBackground(new Color(220, 252, 231));
    greenStatusBanner.setForeground(new Color(20, 83, 45));
    greenStatusBanner.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));
    greenStatusBanner.setFont(greenStatusBanner.getFont().deriveFont(Font.BOLD, 14f));
    topBanners.add(greenStatusBanner, BorderLayout.NORTH);

    duplicateWarnBanner.setOpaque(true);
    duplicateWarnBanner.setBackground(new Color(254, 243, 199));
    duplicateWarnBanner.setForeground(new Color(146, 64, 14));
    duplicateWarnBanner.setBorder(BorderFactory.createEmptyBorder(8, 12, 8, 12));
    duplicateWarnBanner.setText(
        "Heads up: another computer appears to be running this same site folder right now!");
    duplicateWarnBanner.setVisible(false);
    topBanners.add(duplicateWarnBanner, BorderLayout.SOUTH);

    p.add(topBanners, BorderLayout.NORTH);

    // Center: Left = Hosted Sites list; Right = 3 distinct sections (Add Site, Manage Selected Site, Manage Server)
    siteList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
    siteList.setCellRenderer(
        new DefaultListCellRenderer() {
          @Override
          public java.awt.Component getListCellRendererComponent(
              JList<?> list,
              Object value,
              int index,
              boolean isSelected,
              boolean cellHasFocus) {
            JLabel lbl =
                (JLabel)
                    super.getListCellRendererComponent(
                        list, value, index, isSelected, cellHasFocus);
            String fqdn = String.valueOf(value);
            boolean hasCert = engine != null && engine.hasValidTlsCert(fqdn);
            lbl.setText(fqdn + (hasCert ? "   [HTTPS Ready]" : "   [TLS Pending]"));
            return lbl;
          }
        });
    siteList.addListSelectionListener(e -> updateSelectedSiteControls());
    JScrollPane listScroll = new JScrollPane(siteList);
    listScroll.setBorder(BorderFactory.createTitledBorder("Hosted Sites on This Machine"));

    // --- Section 1: Add Site ---
    JPanel addSitePanel = new JPanel(new GridBagLayout());
    addSitePanel.setBorder(BorderFactory.createTitledBorder("Add Site"));
    GridBagConstraints c = new GridBagConstraints();
    c.insets = new Insets(4, 6, 4, 6);
    c.fill = GridBagConstraints.HORIZONTAL;
    c.gridx = 0;
    c.gridy = 0;
    addSitePanel.add(new JLabel("Subdomain:"), c);
    c.gridx = 1;
    c.weightx = 1.0;
    addSitePanel.add(subdomainInput, c);

    c.gridx = 0;
    c.gridy++;
    c.weightx = 0.0;
    addSitePanel.add(new JLabel("Domain:"), c);
    c.gridx = 1;
    c.weightx = 1.0;
    addSitePanel.add(domainDropdown, c);

    JPanel claimRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
    checkAvailBtn.addActionListener(e -> onCheckAvailability());
    claimSiteBtn.setFont(claimSiteBtn.getFont().deriveFont(Font.BOLD));
    claimSiteBtn.addActionListener(e -> onClaimSite());
    recoverSiteBtn.addActionListener(e -> onRecoverSite());
    claimRow.add(checkAvailBtn);
    claimRow.add(claimSiteBtn);
    claimRow.add(recoverSiteBtn);

    c.gridx = 0;
    c.gridy++;
    c.gridwidth = 2;
    addSitePanel.add(claimRow, c);

    addSiteProgressBar.setIndeterminate(true);
    addSiteProgressBar.setVisible(false);
    c.gridy++;
    addSitePanel.add(addSiteProgressBar, c);

    addSiteStatusLabel.setForeground(new Color(9, 105, 218));
    addSiteStatusLabel.setFont(addSiteStatusLabel.getFont().deriveFont(Font.ITALIC, 12f));
    c.gridy++;
    addSitePanel.add(addSiteStatusLabel, c);

    // --- Section 2: Manage Selected Site ---
    JPanel manageSitePanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
    manageSitePanel.setBorder(manageSiteBorder);
    openLiveSiteBtn.addActionListener(e -> onOpenLiveSite());
    openWebAdminBtn.setFont(openWebAdminBtn.getFont().deriveFont(Font.BOLD));
    openWebAdminBtn.addActionListener(e -> onOpenWebAdmin());
    openFolderBtn.addActionListener(e -> onOpenSelectedFolder());
    copyInviteBtn.addActionListener(e -> onCopyFriendInvite());
    manageSitePanel.add(openLiveSiteBtn);
    manageSitePanel.add(openWebAdminBtn);
    manageSitePanel.add(openFolderBtn);
    manageSitePanel.add(copyInviteBtn);

    // --- Section 3: Manage Server ---
    JPanel manageServerPanel = new JPanel();
    manageServerPanel.setLayout(new BoxLayout(manageServerPanel, BoxLayout.Y_AXIS));
    manageServerPanel.setBorder(BorderFactory.createTitledBorder("Manage Server"));

    if (WindowsStartupManager.isWindows()) {
      JPanel startupRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
      runAtStartupCheck.setSelected(WindowsStartupManager.isEnabled());
      runAtStartupCheck.setEnabled(WindowsStartupManager.isSupported());
      runAtStartupCheck.addActionListener(e -> onToggleWindowsStartup());
      startupRow.add(runAtStartupCheck);
      manageServerPanel.add(startupRow);
    }

    JPanel serverBtns = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
    JButton retestBtn = new JButton("Re-test Network");
    retestBtn.addActionListener(e -> startEngineAndRunStartupCheck());
    JButton openLogBtn = new JButton("Open Log File");
    openLogBtn.addActionListener(e -> onOpenLogFile());
    JButton switchWsBtn = new JButton("Switch Workspace Folder...");
    switchWsBtn.addActionListener(e -> onSwitchWorkspace());
    JButton quitBtn = new JButton("Stop Server & Quit");
    quitBtn.addActionListener(e -> shutdownAndExit());
    serverBtns.add(retestBtn);
    serverBtns.add(openLogBtn);
    serverBtns.add(switchWsBtn);
    serverBtns.add(quitBtn);
    manageServerPanel.add(serverBtns);

    JPanel rightStack = new JPanel(new GridBagLayout());
    GridBagConstraints rc = new GridBagConstraints();
    rc.gridx = 0;
    rc.gridy = 0;
    rc.weightx = 1.0;
    rc.fill = GridBagConstraints.HORIZONTAL;
    rc.insets = new Insets(0, 0, 8, 0);
    rightStack.add(addSitePanel, rc);
    rc.gridy++;
    rightStack.add(manageSitePanel, rc);
    rc.gridy++;
    rc.insets = new Insets(0, 0, 0, 0);
    rightStack.add(manageServerPanel, rc);
    rc.gridy++;
    rc.weighty = 1.0;
    rightStack.add(new JPanel(), rc); // vertical spacer

    updateSelectedSiteControls();

    JSplitPane centerSplit =
        new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, listScroll, rightStack);
    centerSplit.setResizeWeight(0.36);
    p.add(centerSplit, BorderLayout.CENTER);
    return p;
  }

  private void onToggleWindowsStartup() {
    boolean wantEnabled = runAtStartupCheck.isSelected();
    try {
      WindowsStartupManager.setEnabled(wantEnabled);
      appendLog(
          wantEnabled
              ? "Enabled automatic launch at Windows sign-in (starts minimized in tray)."
              : "Disabled automatic launch at Windows sign-in.");
    } catch (Exception ex) {
      runAtStartupCheck.setSelected(!wantEnabled);
      JOptionPane.showMessageDialog(
          frame,
          "Could not update Windows startup setting:\n" + ex.getMessage(),
          "Startup Setting Error",
          JOptionPane.ERROR_MESSAGE);
    }
  }

  private void onSwitchWorkspace() {
    JFileChooser chooser = new JFileChooser();
    chooser.setDialogTitle("Select ScrapHost Workspace Directory");
    chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
    if (workspacePath != null) {
      chooser.setSelectedFile(workspacePath.toFile());
    }
    if (chooser.showOpenDialog(frame) != JFileChooser.APPROVE_OPTION) {
      return;
    }
    Path picked = chooser.getSelectedFile().toPath().toAbsolutePath().normalize();
    saveRememberedWorkspace(picked);
    this.workspacePath = picked;
    updateFooterLabel();
    if (engine != null) {
      try {
        engine.close();
      } catch (Exception ignored) {
      }
      engine = null;
    }
    startEngineAndRunStartupCheck();
  }

  private void populateSitesDashboard(
      StartupNetworkReport report, List<DomainItem> domains) {
    StringBuilder msg = new StringBuilder("\u2705 Ready! ");
    if (report.ipv6Reachable()) {
      msg.append("Opened IPv6 port 443 on [").append(report.localStableIpv6()).append("]");
      if (report.ipv4Reachable()) {
        msg.append(" + IPv4 ").append(report.observedPublicIpv4());
      }
    } else if (report.ipv4Reachable()) {
      msg.append("Opened IPv4 port 443 on ").append(report.observedPublicIpv4());
    }
    greenStatusBanner.setText(msg.toString());
    duplicateWarnBanner.setVisible(engine != null && engine.duplicateInstanceDetected());

    domainDropdown.removeAllItems();
    if (domains != null && !domains.isEmpty()) {
      for (DomainItem d : domains) {
        domainDropdown.addItem(d.baseDomain());
      }
    } else {
      domainDropdown.addItem("scraphost.org");
    }
    refreshSiteList();
  }

  private void populateHelpScreen(
      StartupNetworkReport report, GetHelpResponse helpResp) {
    detectedRouterLabel.setText(
        "\u26A0 Port 443 isn't reachable from outside yet — You seem to be using "
            + report.routerFingerprint()
            + " on "
            + report.ispName());

    String md =
        (helpResp != null && helpResp.guideMarkdown() != null)
            ? helpResp.guideMarkdown()
            : report.interpolateGuidePlaceholders(
                "Please open inbound TCP port **443** on **{{GATEWAY_URL}}** to `{{LOCAL_IPV6}}` (or `{{LOCAL_IPV4}}`).");
    String htmlBody = BlogGenerator.markdownToHtmlFragment(md);
    helpHtmlPane.setText(
        "<html><body style='font-family:sans-serif;padding:8px;line-height:1.5'>"
            + htmlBody
            + "</body></html>");
    helpHtmlPane.setCaretPosition(0);
  }

  private void refreshSiteList() {
    String prevSelected = siteList.getSelectedValue();
    siteListModel.clear();
    if (engine == null) {
      updateSelectedSiteControls();
      return;
    }
    try {
      for (SiteConfig s : engine.workspace().listSites()) {
        siteListModel.addElement(s.fqdn());
      }
      if (prevSelected != null && siteListModel.contains(prevSelected)) {
        siteList.setSelectedValue(prevSelected, true);
      } else if (!siteListModel.isEmpty() && siteList.getSelectedIndex() < 0) {
        siteList.setSelectedIndex(0);
      }
    } catch (Exception e) {
      appendLog("Failed reading sites: " + e.getMessage());
    }
    siteList.repaint();
    updateSelectedSiteControls();
  }

  private void updateSelectedSiteControls() {
    String selected = siteList.getSelectedValue();
    boolean hasSelection = (selected != null && !selected.isBlank());
    manageSiteBorder.setTitle(
        hasSelection ? ("Manage Selected Site — " + selected) : "Manage Selected Site");
    openLiveSiteBtn.setEnabled(hasSelection);
    openWebAdminBtn.setEnabled(hasSelection);
    openFolderBtn.setEnabled(hasSelection);
    copyInviteBtn.setEnabled(hasSelection);
    cardPanel.repaint();
  }

  private void setAddSiteBusy(boolean busy, String statusMsg) {
    subdomainInput.setEnabled(!busy);
    domainDropdown.setEnabled(!busy);
    checkAvailBtn.setEnabled(!busy);
    claimSiteBtn.setEnabled(!busy);
    recoverSiteBtn.setEnabled(!busy);
    addSiteProgressBar.setVisible(busy);
    addSiteStatusLabel.setText(statusMsg == null || statusMsg.isEmpty() ? " " : statusMsg);
  }

  private void onCheckAvailability() {
    String sub = subdomainInput.getText().trim();
    String dom = (String) domainDropdown.getSelectedItem();
    if (sub.isEmpty() || dom == null) {
      return;
    }
    new SwingWorker<SubdomainCheckResponse, Void>() {
      private Exception err;

      @Override
      protected SubdomainCheckResponse doInBackground() {
        try {
          return engine.checkSubdomain(dom, sub);
        } catch (Exception e) {
          err = e;
          return null;
        }
      }

      @Override
      protected void done() {
        try {
          SubdomainCheckResponse r = get();
          if (err != null || r == null) {
            JOptionPane.showMessageDialog(frame, "Check failed: " + (err != null ? err.getMessage() : ""));
            return;
          }
          if (r.available()) {
            addSiteStatusLabel.setText(r.fqdn() + " is available!");
          } else {
            JOptionPane.showMessageDialog(
                frame, r.fqdn() + " is not available (" + r.reason() + ").");
          }
        } catch (Exception ignored) {
        }
      }
    }.execute();
  }

  private void onClaimSite() {
    String sub = subdomainInput.getText().trim();
    String dom = (String) domainDropdown.getSelectedItem();
    if (sub.isEmpty() || dom == null) {
      JOptionPane.showMessageDialog(frame, "Enter a subdomain name first.");
      return;
    }
    setAddSiteBusy(true, "Claiming " + sub + "." + dom + "...");
    new SwingWorker<ClaimedSiteBundle, String>() {
      private Exception err;

      @Override
      protected ClaimedSiteBundle doInBackground() {
        try {
          return engine.claimNewSite(
              sub,
              dom,
              0L,
              step -> {
                publish(step);
                SwingUtilities.invokeLater(ScrapHostGui.this::refreshSiteList);
              });
        } catch (Exception e) {
          err = e;
          return null;
        }
      }

      @Override
      protected void process(List<String> chunks) {
        if (!chunks.isEmpty()) {
          addSiteStatusLabel.setText(chunks.get(chunks.size() - 1));
        }
      }

      @Override
      protected void done() {
        try {
          ClaimedSiteBundle res = get();
          if (err != null || res == null) {
            setAddSiteBusy(false, " ");
            refreshSiteList();
            JOptionPane.showMessageDialog(
                frame,
                "Could not claim site: " + (err != null ? err.getMessage() : ""),
                "Claim Failed",
                JOptionPane.ERROR_MESSAGE);
            return;
          }
          subdomainInput.setText("");
          setAddSiteBusy(false, "Ready: https://" + res.site().fqdn());
          refreshSiteList();
          siteList.setSelectedValue(res.site().fqdn(), true);
          showRecoveryCodeModal(res);
        } catch (Exception ignored) {
          setAddSiteBusy(false, " ");
        }
      }
    }.execute();
  }

  private void onRecoverSite() {
    String sub = subdomainInput.getText().trim();
    String dom = (String) domainDropdown.getSelectedItem();
    if (sub.isEmpty() || dom == null) {
      JOptionPane.showMessageDialog(
          frame, "Enter the subdomain and select the domain you want to recover first.");
      return;
    }
    String code =
        JOptionPane.showInputDialog(
            frame,
            "Enter the Recovery Code for " + sub + "." + dom + ":",
            "Recover Subdomain",
            JOptionPane.QUESTION_MESSAGE);
    if (code == null || code.isBlank()) {
      return;
    }
    setAddSiteBusy(true, "Recovering " + sub + "." + dom + "...");
    new SwingWorker<ClaimedSiteBundle, String>() {
      private Exception err;

      @Override
      protected ClaimedSiteBundle doInBackground() {
        try {
          return engine.recoverExistingSite(
              sub,
              dom,
              code.trim(),
              0L,
              step -> {
                publish(step);
                SwingUtilities.invokeLater(ScrapHostGui.this::refreshSiteList);
              });
        } catch (Exception e) {
          err = e;
          return null;
        }
      }

      @Override
      protected void process(List<String> chunks) {
        if (!chunks.isEmpty()) {
          addSiteStatusLabel.setText(chunks.get(chunks.size() - 1));
        }
      }

      @Override
      protected void done() {
        try {
          ClaimedSiteBundle res = get();
          if (err != null || res == null) {
            setAddSiteBusy(false, " ");
            refreshSiteList();
            JOptionPane.showMessageDialog(
                frame,
                "Recovery failed: " + (err != null ? err.getMessage() : ""),
                "Recovery Failed",
                JOptionPane.ERROR_MESSAGE);
            return;
          }
          subdomainInput.setText("");
          setAddSiteBusy(false, "Ready: https://" + res.site().fqdn());
          refreshSiteList();
          siteList.setSelectedValue(res.site().fqdn(), true);
          showRecoveryCodeModal(res);
        } catch (Exception ignored) {
          setAddSiteBusy(false, " ");
        }
      }
    }.execute();
  }

  private void showRecoveryCodeModal(ClaimedSiteBundle bundle) {
    JTextArea details =
        new JTextArea(
            "Site Live: https://"
                + bundle.site().fqdn()
                + "\n\n"
                + "IMPORTANT — Save this Recovery Code somewhere safe (it is only shown once!):\n"
                + bundle.recoveryCode()
                + "\n\n"
                + "One-Time Friend /_admin Setup Link:\n"
                + bundle.initialInviteUrl());
    details.setEditable(false);
    details.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
    Object[] options = {"Copy Recovery Code", "Close"};
    int pick =
        JOptionPane.showOptionDialog(
            frame,
            new JScrollPane(details),
            "Site Created — Save Your Recovery Code!",
            JOptionPane.YES_NO_OPTION,
            JOptionPane.INFORMATION_MESSAGE,
            null,
            options,
            options[0]);
    if (pick == 0) {
      Toolkit.getDefaultToolkit()
          .getSystemClipboard()
          .setContents(new StringSelection(bundle.recoveryCode()), null);
    }
  }

  private void onOpenLogFile() {
    if (engine == null) {
      return;
    }
    Path logPath = engine.logFilePath();
    try {
      if (Desktop.isDesktopSupported()) {
        Desktop.getDesktop().open(logPath.toFile());
      } else {
        JOptionPane.showMessageDialog(frame, "Log file:\n" + logPath);
      }
    } catch (Exception e) {
      JOptionPane.showMessageDialog(frame, "Log file:\n" + logPath);
    }
  }

  private void onOpenLiveSite() {
    String selected = siteList.getSelectedValue();
    if (selected == null || engine == null) {
      return;
    }
    openUrlInBrowser("https://" + selected + "/");
  }

  private void onOpenWebAdmin() {
    String selected = siteList.getSelectedValue();
    if (selected == null || engine == null) {
      return;
    }
    try {
      String url = engine.getWebAdminLaunchUrl(selected);
      openUrlInBrowser(url);
    } catch (Exception e) {
      JOptionPane.showMessageDialog(frame, "Error opening web admin: " + e.getMessage());
    }
  }

  private void openUrlInBrowser(String url) {
    try {
      if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
        Desktop.getDesktop().browse(URI.create(url));
        return;
      }
    } catch (Exception ignored) {
    }
    Toolkit.getDefaultToolkit()
        .getSystemClipboard()
        .setContents(new StringSelection(url), null);
    JOptionPane.showMessageDialog(frame, "Copied URL to clipboard:\n" + url);
  }

  private void onOpenSelectedFolder() {
    String selected = siteList.getSelectedValue();
    if (selected == null || engine == null) {
      return;
    }
    Path folder = engine.workspace().contentDir(selected);
    try {
      if (Desktop.isDesktopSupported()) {
        Desktop.getDesktop().open(folder.toFile());
      } else {
        JOptionPane.showMessageDialog(frame, "Content directory:\n" + folder);
      }
    } catch (Exception e) {
      JOptionPane.showMessageDialog(frame, "Content directory:\n" + folder);
    }
  }

  private void onCopyFriendInvite() {
    String selected = siteList.getSelectedValue();
    if (selected == null || engine == null) {
      return;
    }
    try {
      String url = engine.generateNewFriendInviteUrl(selected);
      Toolkit.getDefaultToolkit()
          .getSystemClipboard()
          .setContents(new StringSelection(url), null);
      JOptionPane.showMessageDialog(
          frame,
          "Copied one-time setup link to clipboard!\n\n"
              + url
              + "\n\nSend this to your friend so they can pick their own password and upload files.");
    } catch (Exception e) {
      JOptionPane.showMessageDialog(frame, "Error creating invite link: " + e.getMessage());
    }
  }

  private void appendLog(String line) {
    SwingUtilities.invokeLater(
        () -> {
          logArea.append(line + "\n");
          logArea.setCaretPosition(logArea.getDocument().getLength());
        });
  }
}
