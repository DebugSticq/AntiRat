package de.antirat;

import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Properties;

/**
 * "Report this mod": builds a pre-filled GitHub issue URL. Nothing is sent automatically - the browser
 * opens and the user submits the issue themselves. Contains no personal data (no user name, no paths,
 * webhook URLs only masked).
 */
public final class IssueReport {

    public record ModInfo(String modId, String name, String fileName, String sha256, String modrinth,
                          int score, List<String> findings, List<String> webhooks, String sha1, String version) {
        public ModInfo(String modId, String name, String fileName, String sha256, String modrinth,
                       int score, List<String> findings, List<String> webhooks) {
            this(modId, name, fileName, sha256, modrinth, score, findings, webhooks, null, null);
        }
    }

    private static final int MAX_URL = 7500;

    private IssueReport() {}

    /** The issue tracker from assets/antirat/project.properties ("issuesUrl"), or "" if not configured. */
    public static String issuesUrl() {
        return property("issuesUrl");
    }

    /** The community Discord invite ("discordUrl"), or "" if not configured. */
    public static String discordUrl() {
        String url = property("discordUrl");
        return url.startsWith("https://discord.gg/") || url.startsWith("https://discord.com/invite/") ? url : "";
    }

    static String property(String key) {
        try (InputStream in = IssueReport.class.getResourceAsStream("/assets/antirat/project.properties")) {
            if (in == null) return "";
            Properties p = new Properties();
            p.load(in);
            return p.getProperty(key, "").trim();
        } catch (Exception e) {
            return "";
        }
    }

    public static String version() {
        return SelfCheck.version();
    }

    public static String title(ModInfo m) {
        return "[mod report] " + m.name() + " (" + m.modId() + ") - " + m.score() + " points";
    }

    public static String body(ModInfo m) {
        StringBuilder sb = new StringBuilder();
        sb.append("**Mod:** ").append(m.name()).append(" (`").append(m.modId()).append("`)\n");
        if (m.fileName() != null) sb.append("**File:** `").append(m.fileName()).append("`\n");
        if (m.sha256() != null) {
            sb.append("**SHA-256:** `").append(m.sha256()).append("`\n");
            sb.append("**VirusTotal:** https://www.virustotal.com/gui/file/").append(m.sha256()).append('\n');
        }
        sb.append("**Modrinth:** ").append(m.modrinth()).append('\n');
        sb.append("**Score:** ").append(m.score()).append('\n');
        sb.append("**AntiRat:** ").append(version()).append("\n\n");
        sb.append("**Findings:**\n");
        m.findings().stream().limit(20).forEach(f -> sb.append("- ").append(f).append('\n'));
        if (!m.webhooks().isEmpty()) {
            sb.append("\n**Webhooks (masked):**\n");
            m.webhooks().forEach(w -> sb.append("- `").append(WebhookKiller.mask(w)).append("`\n"));
        }
        sb.append("\n**Where did you get the mod? / What happened?**\n\n");
        return sb.toString();
    }

    /** @return full "new issue" URL, or null if no issue tracker is configured */
    public static String url(ModInfo m) {
        String base = issuesUrl();
        if (base.isEmpty()) return null;
        String sep = base.contains("?") ? "&" : "?";
        String body = body(m);
        String url;
        do {
            url = base + sep + "title=" + enc(title(m)) + "&labels=mod-report&body=" + enc(body);
            if (url.length() <= MAX_URL) break;
            body = body.substring(0, Math.max(0, body.length() - 500)) + "\n...(shortened)\n";
        } while (body.length() > 200);
        return url;
    }

    public static String reviewTitle(ModInfo m) {
        return "[review request] " + m.name() + " (" + m.modId() + ")";
    }

    /** Body of a review request ("please check this exact file and add it to the reviewed list"). */
    public static String reviewBody(ModInfo m) {
        StringBuilder sb = new StringBuilder();
        sb.append("**Mod:** ").append(m.name()).append(" (`").append(m.modId()).append("`)\n");
        if (m.fileName() != null) sb.append("**File:** `").append(m.fileName()).append("`\n");
        if (m.version() != null && !m.version().isEmpty()) sb.append("**Version:** ").append(m.version()).append('\n');
        if (m.sha256() != null) sb.append("**SHA-256:** `").append(m.sha256()).append("`\n");
        if (m.sha1() != null) sb.append("**SHA-1:** `").append(m.sha1()).append("`\n");
        sb.append("**Modrinth:** ").append(m.modrinth()).append('\n');
        sb.append("**Score:** ").append(m.score()).append('\n');
        sb.append("**AntiRat:** ").append(version()).append("\n\n");
        if (!m.findings().isEmpty()) {
            sb.append("**Findings:**\n");
            m.findings().stream().limit(15).forEach(f -> sb.append("- ").append(f).append('\n'));
            sb.append('\n');
        }
        sb.append("**Official download page (Modrinth / GitHub / CurseForge):**\n\n");
        sb.append("**Are you the developer? (yes/no)**\n\n");
        return sb.toString();
    }

    /** "Request a review" issue URL, or null if no issue tracker is configured. */
    public static String reviewUrl(ModInfo m) {
        String base = issuesUrl();
        if (base.isEmpty()) return null;
        String sep = base.contains("?") ? "&" : "?";
        String body = reviewBody(m);
        while (body.length() > 6000) body = body.substring(0, body.length() - 500);
        return base + sep + "title=" + enc(reviewTitle(m)) + "&labels=verify-request&body=" + enc(body);
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
