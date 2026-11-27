package de.antirat;

import net.fabricmc.loader.api.FabricLoader;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Map;

/**
 * Builds a plain-text report of the scan (with SHA-256 and VirusTotal links) and all alerts.
 */
public final class ReportExporter {

    private ReportExporter() {}

    public static String build() {
        StringBuilder sb = new StringBuilder();
        sb.append("AntiRat report - ").append(new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date())).append('\n');
        sb.append(AntiRat.summary()).append("\n\n");

        sb.append("== Mods with findings ==\n");
        int shown = 0;
        for (AntiRat.ScanResult r : AntiRat.scanResults()) {
            if (r.score() <= 0 && r.findings().isEmpty()) continue;
            shown++;
            sb.append("\n").append(r.name()).append(" (").append(r.modId()).append(") - ").append(r.score()).append(" points")
                    .append(ModIndex.isTrusted(r.modId()) ? " [trusted]" : "").append('\n');
            if (r.file() != null) sb.append("  file:     ").append(Path.of(r.file()).getFileName()).append('\n');
            sb.append("  modrinth: ").append(r.modrinth()).append(r.verified() ? " (" + r.modrinthVersion() + ")" : "").append('\n');
            if (r.sha256() != null) {
                sb.append("  sha256:   ").append(r.sha256()).append('\n');
                sb.append("  virustotal: https://www.virustotal.com/gui/file/").append(r.sha256()).append('\n');
            }
            for (String f : r.findings()) sb.append("  - ").append(f).append('\n');
            for (String w : r.webhooks()) {
                WebhookKiller.Result res = WebhookKiller.result(w);
                sb.append("  webhook:  ").append(w).append(res != null ? "  [" + res.outcome() + "]" : "").append('\n');
            }
        }
        if (shown == 0) sb.append("(none)\n");

        sb.append("\n== Local statistics (never sent anywhere) ==\n");
        Stats.counters().forEach((k, v) -> sb.append("  ").append(k).append(": ").append(v).append('\n'));
        Map<String, Long> hits = Stats.ruleHits();
        if (!hits.isEmpty()) {
            sb.append("  most frequent indicators:\n");
            hits.entrySet().stream().sorted(Map.Entry.<String, Long>comparingByValue().reversed()).limit(10)
                    .forEach(e -> sb.append("    ").append(e.getValue()).append("x  ").append(e.getKey()).append('\n'));
        }

        sb.append("\n== Alerts this session ==\n");
        SimpleDateFormat t = new SimpleDateFormat("HH:mm:ss");
        var alerts = AlertCenter.history();
        if (alerts.isEmpty()) sb.append("(none)\n");
        for (AlertCenter.Alert a : alerts) {
            sb.append(t.format(new Date(a.time()))).append("  ").append(a.title()).append(": ").append(a.shortText()).append('\n');
        }
        return sb.toString();
    }

    /** Writes the report to <game dir>/antirat-report.txt and copies it to the clipboard if possible. */
    public static Path export() {
        String report = build();
        Path file = FabricLoader.getInstance().getGameDir().resolve("antirat-report.txt");
        try {
            Files.writeString(file, report, StandardCharsets.UTF_8);
        } catch (Exception e) {
            AntiRatLog.warn("Could not write report: " + e);
            file = null;
        }
        ClientBridge.setClipboard(report);
        return file;
    }
}
