package de.antirat;

import java.io.InputStream;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

/**
 * Checks AntiRat itself: is this jar byte-identical to the official GitHub release of the same version
 * (detects re-packed fake copies), and is there a newer release? Both run once in the background.
 */
public final class SelfCheck {

    public enum Integrity { PENDING, OFFICIAL, MODIFIED, UNKNOWN_VERSION, DEV_BUILD, OFFLINE, DISABLED }

    private static volatile Integrity integrity = Integrity.PENDING;
    private static volatile String latestVersion;
    private static volatile String ownSha256;
    private static volatile boolean started;

    private SelfCheck() {}

    public static Integrity integrity() {
        return integrity;
    }

    /** Newer release tag (without "v"), or null if up to date / unknown. */
    public static String newerVersion() {
        String l = latestVersion;
        return l != null && compare(l, version()) > 0 ? l : null;
    }

    public static String ownSha256() {
        return ownSha256;
    }

    /** Version of this jar, read from fabric.mod.json (works without Fabric). */
    public static String version() {
        try (InputStream in = SelfCheck.class.getResourceAsStream("/fabric.mod.json")) {
            if (in != null) {
                Object v = MiniJson.parseObject(new String(in.readAllBytes(), StandardCharsets.UTF_8)).get("version");
                if (v instanceof String s && !s.contains("$")) return s;
            }
        } catch (Exception ignored) {
        }
        Package p = SelfCheck.class.getPackage();
        String v = p != null ? p.getImplementationVersion() : null;
        return v != null ? v : "dev";
    }

    /** Location of this jar, or null when running from a class folder (development). */
    public static Path ownJar() {
        try {
            Path p = Path.of(SelfCheck.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            return Files.isRegularFile(p) ? p : null;
        } catch (Exception e) {
            return null;
        }
    }

    public static String repo() {
        String repo = project().getProperty("repository", "").trim();
        return repo.isEmpty() ? null : repo;
    }

    public static Properties project() {
        Properties p = new Properties();
        try (InputStream in = SelfCheck.class.getResourceAsStream("/assets/antirat/project.properties")) {
            if (in != null) p.load(in);
        } catch (Exception ignored) {
        }
        return p;
    }

    /** Starts both checks in a daemon thread. {@code onDone} runs afterwards (may be null). */
    public static synchronized void start(boolean online, ProxySelector proxy, Runnable onDone) {
        if (started) return;
        started = true;
        Thread t = new Thread(() -> {
            run(online, proxy);
            if (onDone != null) {
                try {
                    onDone.run();
                } catch (Throwable ignored) {
                }
            }
        }, "AntiRat-SelfCheck");
        t.setDaemon(true);
        t.start();
    }

    public static void run(boolean online, ProxySelector proxy) {
        Path jar = ownJar();
        if (jar == null || version().equals("dev")) {
            integrity = Integrity.DEV_BUILD;
        } else {
            try {
                String[] h = Hashes.sha1AndSha256(jar);
                if (h != null) ownSha256 = h[1];
            } catch (Exception e) {
                AntiRatLog.warn("Could not hash own jar: " + e);
            }
        }
        String repo = repo();
        if (!online || repo == null) {
            if (integrity == Integrity.PENDING) integrity = Integrity.DISABLED;
            return;
        }
        HttpClient client = HttpClient.newBuilder()
                .proxy(proxy == null ? ProxySelector.getDefault() : proxy)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .connectTimeout(Duration.ofSeconds(4)).build();

        try {
            HttpResponse<String> r = get(client, "https://api.github.com/repos/" + repo + "/releases/latest");
            if (r.statusCode() == 200) {
                Map<String, Object> json = MiniJson.parseObject(r.body());
                if (json.get("tag_name") instanceof String tag) latestVersion = tag.startsWith("v") ? tag.substring(1) : tag;
                if (newerVersion() != null) AntiRatLog.info("AntiRat " + latestVersion + " is available (installed: " + version() + ").");
            }
        } catch (Exception e) {
            AntiRatLog.warn("Update check failed: " + e);
        }

        if (integrity == Integrity.DEV_BUILD || ownSha256 == null) return;
        String v = version();
        try {
            HttpResponse<String> r = get(client, "https://github.com/" + repo + "/releases/download/v" + v + "/antirat-" + v + ".jar.sha256");
            if (r.statusCode() == 404) {
                integrity = Integrity.UNKNOWN_VERSION;
            } else if (r.statusCode() == 200) {
                String expected = r.body().trim().split("\\s+")[0].toLowerCase(Locale.ROOT);
                integrity = expected.equals(ownSha256) ? Integrity.OFFICIAL : Integrity.MODIFIED;
            } else {
                integrity = Integrity.OFFLINE;
            }
        } catch (Exception e) {
            integrity = Integrity.OFFLINE;
        }
        if (integrity == Integrity.MODIFIED || integrity == Integrity.UNKNOWN_VERSION) {
            AntiRatLog.alert("This AntiRat jar is NOT the official release " + v + " (" + integrity + ", sha256 " + ownSha256
                    + "). Download AntiRat only from https://github.com/" + repo + "/releases");
        } else {
            AntiRatLog.info("Self check: " + integrity);
        }
    }

    private static HttpResponse<String> get(HttpClient client, String url) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(8))
                .header("User-Agent", "AntiRat/" + version() + " self check")
                .header("Accept", "application/vnd.github+json")
                .GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    /** Compares dotted versions numerically ("1.10.0" > "1.9.2"). */
    static int compare(String a, String b) {
        String[] x = a.split("[.+-]"), y = b.split("[.+-]");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            int p = i < x.length ? num(x[i]) : 0, q = i < y.length ? num(y[i]) : 0;
            if (p != q) return Integer.compare(p, q);
        }
        return 0;
    }

    private static int num(String s) {
        try {
            return Integer.parseInt(s.replaceAll("\\D", ""));
        } catch (NumberFormatException e) {
            return 0;
        }
    }
}
