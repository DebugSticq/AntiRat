package de.antirat.standalone;

import de.antirat.IssueReport;
import de.antirat.Lang;
import de.antirat.Quarantine;
import de.antirat.RuleSet;
import de.antirat.WebhookKiller;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.UIManager;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

/** The standalone scanner window (same jar as the mod). */
final class ScannerWindow {

    private final boolean modrinth;
    private final JFrame frame = new JFrame();
    private final List<LauncherLocator.Location> locations = new ArrayList<>();
    private final List<Boolean> selected = new ArrayList<>();
    private final List<Integer> jarCounts = new ArrayList<>();
    private List<StandaloneScanner.JarResult> all = new ArrayList<>();
    private final List<StandaloneScanner.JarResult> shown = new ArrayList<>();

    private final LocationModel locationModel = new LocationModel();
    private final ResultModel resultModel = new ResultModel();
    private final JTable resultTable = new JTable(resultModel);
    private final JTextArea details = new JTextArea();
    private final JProgressBar progress = new JProgressBar();
    private final JLabel status = new JLabel(" ");
    private final JCheckBox onlyFindings = new JCheckBox(Lang.t("sa.onlyFindings"), true);
    private final JButton scanButton = new JButton(Lang.t("sa.scan"));
    private final JButton quarantineButton = new JButton(Lang.t("sa.quarantine"));
    private final JButton webhookButton = new JButton(Lang.t("sa.webhook"));
    private final JButton reportButton = new JButton(Lang.t("sa.report"));
    private final JButton vtButton = new JButton("VirusTotal");
    private final JButton exportButton = new JButton(Lang.t("sa.export"));
    private final JButton reviewButton = new JButton(Lang.t("review.request"));
    private final JButton discordButton = new JButton(Lang.t("discord.join"));

    private ScannerWindow(boolean modrinth) {
        this.modrinth = modrinth;
    }

    static void open(boolean modrinth) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
        }
        SwingUtilities.invokeLater(() -> new ScannerWindow(modrinth).build());
    }

    private void build() {
        frame.setTitle("AntiRat Scanner " + IssueReport.version() + " - " + Lang.t("sa.rules", RuleSet.get().version));
        de.antirat.SelfCheck.start(modrinth, null, () -> SwingUtilities.invokeLater(() -> {
            String txt = Lang.t("sa.integrity", Lang.t("self.int." + de.antirat.SelfCheck.integrity().name().toLowerCase(java.util.Locale.ROOT)));
            String newer = de.antirat.SelfCheck.newerVersion();
            if (newer != null) txt += " | " + Lang.t("self.updateShort", newer, de.antirat.SelfCheck.version());
            frame.setTitle(frame.getTitle() + "  |  " + txt);
            var i = de.antirat.SelfCheck.integrity();
            if (i == de.antirat.SelfCheck.Integrity.MODIFIED || i == de.antirat.SelfCheck.Integrity.UNKNOWN_VERSION) {
                javax.swing.JOptionPane.showMessageDialog(frame, Lang.t("self.fakeDetails", de.antirat.SelfCheck.version(),
                        de.antirat.SelfCheck.ownSha256(), de.antirat.SelfCheck.repo()), Lang.t("self.fakeTitle"), javax.swing.JOptionPane.WARNING_MESSAGE);
            }
        }));
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setLayout(new BorderLayout(6, 6));

        // --- top: locations
        JTable locTable = new JTable(locationModel);
        locTable.getColumnModel().getColumn(0).setMaxWidth(40);
        locTable.getColumnModel().getColumn(4).setMaxWidth(60);
        JScrollPane locScroll = new JScrollPane(locTable);
        locScroll.setPreferredSize(new Dimension(900, 150));
        JButton addFolder = new JButton(Lang.t("sa.addFolder"));
        addFolder.addActionListener(e -> addFolder());
        scanButton.addActionListener(e -> scan());
        JPanel locButtons = new JPanel(new FlowLayout(FlowLayout.LEFT));
        locButtons.add(scanButton);
        locButtons.add(addFolder);
        locButtons.add(onlyFindings);
        locButtons.add(progress);
        locButtons.add(status);
        onlyFindings.addActionListener(e -> refreshResults());
        JPanel top = new JPanel(new BorderLayout());
        top.setBorder(BorderFactory.createTitledBorder(Lang.t("sa.folders")));
        top.add(locScroll, BorderLayout.CENTER);
        top.add(locButtons, BorderLayout.SOUTH);

        // --- center: results + details
        resultTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        resultTable.setDefaultRenderer(Object.class, new ScoreRenderer());
        resultTable.getColumnModel().getColumn(0).setMaxWidth(50);
        resultTable.getSelectionModel().addListSelectionListener(e -> showDetails());
        details.setEditable(false);
        details.setLineWrap(true);
        details.setWrapStyleWord(true);
        details.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(resultTable), new JScrollPane(details));
        split.setResizeWeight(0.55);

        // --- bottom: actions
        quarantineButton.addActionListener(e -> quarantine());
        webhookButton.addActionListener(e -> deactivateWebhook());
        reportButton.addActionListener(e -> report());
        vtButton.addActionListener(e -> {
            StandaloneScanner.JarResult r = current();
            if (r != null && r.sha256 != null) browse("https://www.virustotal.com/gui/file/" + r.sha256);
        });
        exportButton.addActionListener(e -> export());
        reviewButton.setToolTipText(Lang.t("review.requestTip"));
        reviewButton.addActionListener(e -> requestReview());
        String discord = IssueReport.discordUrl();
        discordButton.setToolTipText(Lang.t("discord.tip"));
        discordButton.setForeground(new Color(88, 101, 242));
        discordButton.setEnabled(!discord.isEmpty());
        discordButton.addActionListener(e -> browse(discord));
        JPanel actions = new JPanel(new BorderLayout());
        JPanel leftActions = new JPanel(new FlowLayout(FlowLayout.LEFT));
        for (JButton b : new JButton[]{quarantineButton, webhookButton, reportButton, reviewButton, vtButton, exportButton}) leftActions.add(b);
        JPanel rightActions = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        rightActions.add(discordButton);
        actions.add(leftActions, BorderLayout.CENTER);
        actions.add(rightActions, BorderLayout.EAST);

        frame.add(top, BorderLayout.NORTH);
        frame.add(split, BorderLayout.CENTER);
        frame.add(actions, BorderLayout.SOUTH);
        frame.setSize(1100, 720);
        frame.setLocationRelativeTo(null);
        updateButtons();
        frame.setVisible(true);

        for (LauncherLocator.Location l : LauncherLocator.find()) addLocation(l, true);
        status.setText(Lang.t("sa.found", locations.size()));
        if (!locations.isEmpty()) scan();
    }

    private void addLocation(LauncherLocator.Location l, boolean sel) {
        for (LauncherLocator.Location x : locations) if (x.modsDir().equals(l.modsDir())) return;
        locations.add(l);
        selected.add(sel);
        jarCounts.add(StandaloneScanner.jarsIn(l.modsDir()).size());
        locationModel.fireTableDataChanged();
    }

    private void addFolder() {
        JFileChooser fc = new JFileChooser();
        fc.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if (fc.showOpenDialog(frame) == JFileChooser.APPROVE_OPTION) {
            Path p = fc.getSelectedFile().toPath().toAbsolutePath().normalize();
            addLocation(new LauncherLocator.Location(Lang.t("sa.ownFolder"), p.getFileName().toString(), p), true);
        }
    }

    private void scan() {
        List<LauncherLocator.Location> todo = new ArrayList<>();
        int jars = 0;
        for (int i = 0; i < locations.size(); i++) {
            if (selected.get(i)) {
                todo.add(locations.get(i));
                jars += jarCounts.get(i);
            }
        }
        if (todo.isEmpty()) {
            status.setText(Lang.t("sa.noFolders"));
            return;
        }
        scanButton.setEnabled(false);
        progress.setMaximum(Math.max(1, jars));
        progress.setValue(0);
        progress.setStringPainted(true);
        status.setText(Lang.t("sa.scanning", jars));
        new SwingWorker<List<StandaloneScanner.JarResult>, Integer>() {
            @Override
            protected List<StandaloneScanner.JarResult> doInBackground() {
                return StandaloneScanner.scan(todo, modrinth, n -> publish(n));
            }

            @Override
            protected void process(List<Integer> chunks) {
                progress.setValue(chunks.get(chunks.size() - 1));
            }

            @Override
            protected void done() {
                scanButton.setEnabled(true);
                try {
                    all = get();
                } catch (Exception e) {
                    all = new ArrayList<>();
                    status.setText("Error: " + e);
                    return;
                }
                long bad = all.stream().filter(r -> r.score >= StandaloneScanner.THRESHOLD).count();
                status.setText(Lang.t("sa.summary", all.size(), bad));
                refreshResults();
                if (bad > 0) {
                    JOptionPane.showMessageDialog(frame, Lang.t("sa.badDialog", bad), "AntiRat", JOptionPane.WARNING_MESSAGE);
                }
            }
        }.execute();
    }

    private void refreshResults() {
        shown.clear();
        for (StandaloneScanner.JarResult r : all) {
            if (!onlyFindings.isSelected() || r.score > 0 || r.error != null) shown.add(r);
        }
        resultModel.fireTableDataChanged();
        showDetails();
    }

    private StandaloneScanner.JarResult current() {
        int row = resultTable.getSelectedRow();
        return row >= 0 && row < shown.size() ? shown.get(resultTable.convertRowIndexToModel(row)) : null;
    }

    private void showDetails() {
        StandaloneScanner.JarResult r = current();
        updateButtons();
        if (r == null) {
            details.setText(Lang.t("sa.selectHint"));
            return;
        }
        StringBuilder sb = new StringBuilder();
        sb.append(r.name).append(" (").append(r.modId).append(") ").append(r.version).append('\n');
        sb.append(Lang.t("sa.file")).append(": ").append(r.file).append('\n');
        sb.append(Lang.t("sa.instance")).append(": ").append(r.location.launcher()).append(" / ").append(r.location.instance()).append('\n');
        sb.append("Modrinth: ").append(r.modrinth).append(r.verified() ? " (" + r.modrinthVersion + ")" : "").append('\n');
        if (r.isReviewed()) {
            sb.append("★ ").append(Lang.t("trusted.reviewed", r.reviewed)).append(r.reviewNote == null || r.reviewNote.isEmpty() ? "" : " - " + r.reviewNote).append('\n');
        }
        sb.append("SHA-256: ").append(r.sha256).append('\n');
        if (r.disabled) sb.append(Lang.t("sa.disabled")).append('\n');
        sb.append('\n').append(Lang.t("sa.score", r.score)).append('\n');
        if (r.findings.isEmpty()) sb.append(Lang.t("trusted.noFindings")).append('\n');
        r.findings.forEach(f -> sb.append("- ").append(f).append('\n'));
        if (!r.webhooks.isEmpty()) {
            sb.append('\n').append(Lang.t("webhooks.title")).append(":\n");
            for (String w : r.webhooks) {
                WebhookKiller.Result res = WebhookKiller.result(w);
                sb.append("  ").append(WebhookKiller.mask(w)).append(res != null ? "  [" + res.outcome() + "]" : "").append('\n');
            }
        }
        if (r.error != null) sb.append("\nError: ").append(r.error).append('\n');
        details.setText(sb.toString());
        details.setCaretPosition(0);
    }

    private void updateButtons() {
        StandaloneScanner.JarResult r = current();
        quarantineButton.setEnabled(r != null && Files.exists(r.file));
        webhookButton.setEnabled(r != null && !r.webhooks.isEmpty() && !r.verified() && !r.isReviewed());
        webhookButton.setToolTipText(r != null && r.isReviewed() ? Lang.t("webhooks.blockedReviewed")
                : r != null && r.verified() ? Lang.t("webhooks.blockedVerified") : Lang.t("webhooks.tip"));
        reportButton.setEnabled(r != null);
        reviewButton.setEnabled(r != null && r.sha256 != null && !r.isReviewed() && !IssueReport.issuesUrl().isEmpty());
        vtButton.setEnabled(r != null && r.sha256 != null);
        exportButton.setEnabled(!all.isEmpty());
    }

    private void quarantine() {
        StandaloneScanner.JarResult r = current();
        if (r == null) return;
        int ok = JOptionPane.showConfirmDialog(frame, Lang.t("sa.quarantineConfirm", r.file.getFileName(), r.file.getParent()),
                Lang.t("sa.quarantine"), JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
        if (ok != JOptionPane.OK_OPTION) return;
        try {
            Path target = Quarantine.moveNow(r.file);
            r.file = target;
            r.findings.add(0, "[quarantined] " + target);
            JOptionPane.showMessageDialog(frame, Lang.t("sa.quarantined", target));
        } catch (Exception e) {
            JOptionPane.showMessageDialog(frame, Lang.t("sa.quarantineFailed", e.getMessage()), "AntiRat", JOptionPane.ERROR_MESSAGE);
        }
        showDetails();
    }

    private void deactivateWebhook() {
        StandaloneScanner.JarResult r = current();
        if (r == null || r.webhooks.isEmpty() || r.verified() || r.isReviewed()) return;
        String url = r.webhooks.size() == 1 ? r.webhooks.get(0) : (String) JOptionPane.showInputDialog(frame, Lang.t("webhooks.title"),
                "AntiRat", JOptionPane.QUESTION_MESSAGE, null, r.webhooks.toArray(), r.webhooks.get(0));
        if (url == null) return;
        String msg = Lang.t("confirm.title") + "\n\n" + Lang.t("confirm.mod", r.name) + "\n" + WebhookKiller.mask(url) + "\n\n"
                + "• " + Lang.t("confirm.w1") + "\n" + Lang.t("confirm.w1.tip") + "\n\n"
                + "• " + Lang.t("confirm.w2") + "\n" + Lang.t("confirm.w2.tip") + "\n\n"
                + "• " + Lang.t("confirm.w3") + "\n" + Lang.t("confirm.w3.tip");
        Object[] options = {Lang.t("confirm.yes"), Lang.t("confirm.cancel")};
        int c = JOptionPane.showOptionDialog(frame, msg, "AntiRat", JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE,
                null, options, options[1]);
        if (c != 0) return;
        webhookButton.setEnabled(false);
        WebhookKiller.deactivate(url, r.name, java.net.ProxySelector.getDefault()).thenAccept(res -> SwingUtilities.invokeLater(() -> {
            String key = switch (res.outcome()) {
                case DELETED -> "confirm.done";
                case ALREADY_GONE -> "confirm.gone";
                case FAILED -> "confirm.failed";
            };
            JOptionPane.showMessageDialog(frame, Lang.t(key, r.name, res.detail()));
            showDetails();
        }));
    }

    private void report() {
        StandaloneScanner.JarResult r = current();
        if (r == null) return;
        IssueReport.ModInfo info = new IssueReport.ModInfo(r.modId, r.name, r.file.getFileName().toString(), r.sha256,
                r.modrinth, r.score, r.findings, r.webhooks);
        String text = IssueReport.title(info) + "\n\n" + IssueReport.body(info);
        String url = IssueReport.url(info);
        JTextArea area = new JTextArea(text);
        area.setEditable(false);
        area.setLineWrap(true);
        JScrollPane sp = new JScrollPane(area);
        sp.setPreferredSize(new Dimension(620, 340));
        JPanel p = new JPanel(new BorderLayout(4, 4));
        p.add(new JLabel("<html>" + Lang.t("report.private1") + "<br>" + Lang.t("report.private2") + "</html>"), BorderLayout.NORTH);
        p.add(sp, BorderLayout.CENTER);
        Object[] options = url != null ? new Object[]{Lang.t("report.open"), Lang.t("report.copy"), Lang.t("confirm.cancel")}
                : new Object[]{Lang.t("report.copy"), Lang.t("confirm.cancel")};
        int c = JOptionPane.showOptionDialog(frame, p, Lang.t("report.title", r.name), JOptionPane.DEFAULT_OPTION,
                JOptionPane.PLAIN_MESSAGE, null, options, options[0]);
        if (url != null && c == 0) browse(url);
        else if ((url != null && c == 1) || (url == null && c == 0)) copy(text);
    }

    private void export() {
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new java.io.File("antirat-scan-report.txt"));
        if (fc.showSaveDialog(frame) != JFileChooser.APPROVE_OPTION) return;
        StringBuilder sb = new StringBuilder("AntiRat scan report - " + new SimpleDateFormat("yyyy-MM-dd HH:mm").format(new Date())
                + " - AntiRat " + IssueReport.version() + ", rules v" + RuleSet.get().version + "\n\n");
        for (StandaloneScanner.JarResult r : all) {
            sb.append(r.score >= StandaloneScanner.THRESHOLD ? "!! " : "   ").append(r.score).append("  ").append(r.name)
                    .append(" (").append(r.modId).append(")  [").append(r.location.launcher()).append(" / ").append(r.location.instance()).append("]\n");
            sb.append("      ").append(r.file.getFileName()).append("  sha256=").append(r.sha256).append("  modrinth=").append(r.modrinth).append('\n');
            r.findings.forEach(f -> sb.append("      - ").append(f).append('\n'));
            r.webhooks.forEach(w -> sb.append("      webhook: ").append(w).append('\n'));
        }
        try {
            Files.writeString(fc.getSelectedFile().toPath(), sb.toString(), StandardCharsets.UTF_8);
            status.setText(Lang.t("sa.exported", fc.getSelectedFile()));
        } catch (Exception e) {
            JOptionPane.showMessageDialog(frame, e.toString(), "AntiRat", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void requestReview() {
        StandaloneScanner.JarResult r = current();
        if (r == null || r.sha256 == null) return;
        IssueReport.ModInfo info = new IssueReport.ModInfo(r.modId, r.name, r.file.getFileName().toString(), r.sha256,
                r.modrinth, r.score, r.findings, r.webhooks, r.sha1, r.version);
        String url = IssueReport.reviewUrl(info);
        if (url == null) return;
        int c = JOptionPane.showConfirmDialog(frame, Lang.t("review.confirm", r.name), Lang.t("review.request"),
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.INFORMATION_MESSAGE);
        if (c == JOptionPane.OK_OPTION) browse(url);
    }

    private void browse(String url) {
        try {
            Desktop.getDesktop().browse(URI.create(url));
        } catch (Exception e) {
            copy(url);
            JOptionPane.showMessageDialog(frame, Lang.t("report.linkCopied"));
        }
    }

    private static void copy(String s) {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(s), null);
    }

    // ---------------- table models ----------------

    private final class LocationModel extends AbstractTableModel {
        private final String[] cols = {"", "Launcher", Lang.t("sa.instance"), Lang.t("sa.path"), "Jars"};

        public int getRowCount() {
            return locations.size();
        }

        public int getColumnCount() {
            return cols.length;
        }

        public String getColumnName(int c) {
            return cols[c];
        }

        public Class<?> getColumnClass(int c) {
            return c == 0 ? Boolean.class : c == 4 ? Integer.class : String.class;
        }

        public boolean isCellEditable(int r, int c) {
            return c == 0;
        }

        public void setValueAt(Object v, int r, int c) {
            if (c == 0) selected.set(r, (Boolean) v);
        }

        public Object getValueAt(int r, int c) {
            LauncherLocator.Location l = locations.get(r);
            return switch (c) {
                case 0 -> selected.get(r);
                case 1 -> l.launcher();
                case 2 -> l.instance();
                case 3 -> l.modsDir().toString();
                default -> jarCounts.get(r);
            };
        }
    }

    private final class ResultModel extends AbstractTableModel {
        private final String[] cols = {Lang.t("sa.colScore"), "Mod", Lang.t("sa.instance"), "Modrinth", Lang.t("sa.file")};

        public int getRowCount() {
            return shown.size();
        }

        public int getColumnCount() {
            return cols.length;
        }

        public String getColumnName(int c) {
            return cols[c];
        }

        public Object getValueAt(int row, int c) {
            StandaloneScanner.JarResult r = shown.get(row);
            return switch (c) {
                case 0 -> r.score;
                case 1 -> (r.isReviewed() ? "★ " : "") + r.name + (r.disabled ? " (disabled)" : "");
                case 2 -> r.location.launcher() + " / " + r.location.instance();
                case 3 -> r.verified() ? "✔ " + r.modrinthVersion : r.modrinth.equals("not_found") ? "✘" : "?";
                default -> r.file.getFileName().toString();
            };
        }
    }

    private final class ScoreRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int row, int col) {
            Component c = super.getTableCellRendererComponent(t, v, sel, focus, row, col);
            if (!sel && row < shown.size()) {
                StandaloneScanner.JarResult jr = shown.get(t.convertRowIndexToModel(row));
                int s = jr.score;
                c.setBackground(jr.isReviewed() ? new Color(215, 245, 220)
                        : s >= StandaloneScanner.THRESHOLD ? new Color(255, 205, 205) : s > 0 ? new Color(255, 245, 200) : Color.WHITE);
            }
            return c;
        }
    }
}
