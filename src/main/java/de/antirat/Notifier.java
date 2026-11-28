package de.antirat;

import javax.swing.JOptionPane;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.UIManager;
import java.awt.Dimension;
import java.awt.GraphicsEnvironment;
import java.util.Locale;

/**
 * Desktop (Swing) dialogs, used only during startup before the game window exists.
 * Not used on macOS (Minecraft runs with -XstartOnFirstThread there) or without a display.
 */
final class Notifier {

    enum Choice { QUIT, QUARANTINE, CONTINUE_ONCE, TRUST }

    private static Boolean usable;

    private Notifier() {}

    /** Call early, before Minecraft sets java.awt.headless. */
    static synchronized boolean swingUsable() {
        if (usable == null) {
            boolean mac = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("mac");
            boolean ok;
            try {
                ok = !mac && !GraphicsEnvironment.isHeadless();
            } catch (Throwable t) {
                ok = false;
            }
            usable = ok;
        }
        return usable;
    }

    static void popupAsync(String title, String message) {
        if (!swingUsable()) return;
        Thread t = new Thread(() -> popupBlocking(title, message), "AntiRat-Popup");
        t.setDaemon(true);
        t.start();
    }

    static void popupBlocking(String title, String message) {
        if (!swingUsable()) return;
        try {
            lookAndFeel();
            JOptionPane.showMessageDialog(null, scroll(message, 560, 260), title, JOptionPane.WARNING_MESSAGE);
        } catch (Throwable ignored) {
        }
    }

    /** Blocking dialog shown before the game starts. */
    static Choice askAboutSuspiciousMods(String text) {
        if (!swingUsable()) return null;
        try {
            lookAndFeel();
            String discord = IssueReport.discordUrl();
            String[] options = discord.isEmpty()
                    ? new String[]{Lang.t("dialog.quit"), Lang.t("dialog.quarantine"), Lang.t("dialog.once"), Lang.t("dialog.trust")}
                    : new String[]{Lang.t("dialog.quit"), Lang.t("dialog.quarantine"), Lang.t("dialog.once"), Lang.t("dialog.trust"),
                    Lang.t("discord.help")};
            int r;
            while (true) {
                r = JOptionPane.showOptionDialog(null, scroll(text, 700, 380), Lang.t("dialog.title"),
                        JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, options, options[0]);
                if (r != 4) break;
                openInBrowser(discord); // the dialog stays open until a real choice is made
            }
            return switch (r) {
                case 1 -> Choice.QUARANTINE;
                case 2 -> Choice.CONTINUE_ONCE;
                case 3 -> Choice.TRUST;
                default -> Choice.QUIT; // also when the window is closed
            };
        } catch (Throwable t) {
            AntiRatLog.warn("Could not show dialog: " + t);
            return null;
        }
    }

    private static void openInBrowser(String url) {
        try {
            java.awt.Desktop.getDesktop().browse(java.net.URI.create(url));
        } catch (Throwable t) {
            try {
                java.awt.Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new java.awt.datatransfer.StringSelection(url), null);
                JOptionPane.showMessageDialog(null, Lang.t("discord.copied", url));
            } catch (Throwable ignored) {
            }
        }
    }

    private static JScrollPane scroll(String text, int w, int h) {
        JTextArea area = new JTextArea(text);
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setCaretPosition(0);
        JScrollPane scroll = new JScrollPane(area);
        scroll.setPreferredSize(new Dimension(w, h));
        return scroll;
    }

    private static void lookAndFeel() {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Throwable ignored) {
        }
    }
}
