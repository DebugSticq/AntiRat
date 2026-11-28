package de.antirat;

import net.fabricmc.api.EnvType;
import net.fabricmc.loader.api.FabricLoader;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Central startup logic. Called as early as possible (language adapter / mixin plugin, before any mod entrypoint).
 */
public final class AntiRat {
    public static final String MOD_ID = "antirat";

    private static volatile AntiRatConfig config;
    private static boolean started;
    private static volatile List<JarScanner.Report> lastReports = List.of();
    private static int suspiciousMods;

    private AntiRat() {}

    public static AntiRatConfig config() {
        return config;
    }

    /** Public, immutable view of a scan result (for the screens and the report export). */
    public record ScanResult(String modId, String name, int score, List<String> findings,
                             String file, String sha256, String modrinth, String modrinthVersion, List<String> webhooks,
                             String reviewed, String sha1, String version) {
        public boolean verified() {
            return "verified".equals(modrinth);
        }

        /** This exact file was reviewed by the AntiRat team. */
        public boolean isReviewed() {
            return reviewed != null;
        }
    }

    /** Scan results of this launch (sorted by score, highest first). */
    public static List<ScanResult> scanResults() {
        List<ScanResult> out = new ArrayList<>();
        for (JarScanner.Report r : lastReports) {
            out.add(new ScanResult(r.modId, r.name, r.score, List.copyOf(r.findings), r.file, r.sha256, r.modrinth,
                    r.modrinthVersion, r.webhooks == null ? List.of() : List.copyOf(r.webhooks), r.reviewed, r.sha1, r.version));
        }
        return out;
    }

    /** Raw bytecode score of a mod (before Modrinth adjustments), 0 if unknown. */
    public static int scanScore(String modId) {
        for (JarScanner.Report r : lastReports) {
            if (r.modId.equals(modId)) return r.rawScore;
        }
        return 0;
    }

    public static boolean isModrinthVerified(String modId) {
        for (JarScanner.Report r : lastReports) {
            if (r.modId.equals(modId)) return "verified".equals(r.modrinth);
        }
        return false;
    }

    /** True if the jar of this mod was reviewed by the AntiRat team (signed allowlist). */
    public static boolean isReviewed(String modId) {
        for (JarScanner.Report r : lastReports) {
            if (r.modId.equals(modId)) return r.reviewed != null;
        }
        return false;
    }

    /** Forget cached scan results so every mod is rescanned on the next launch. */
    public static void clearScanCache() {
        try {
            Files.deleteIfExists(FabricLoader.getInstance().getConfigDir().resolve("antirat").resolve("scan-cache.json"));
            AntiRatLog.info("Scan cache cleared - all mods will be rescanned on next launch.");
        } catch (Exception e) {
            AntiRatLog.warn("Could not clear scan cache: " + e);
        }
    }

    /** Early start from the language adapter: only if the loader already knows all mods. */
    static void bootstrapIfReady() {
        FabricLoader loader = FabricLoader.getInstance();
        if (loader == null || loader.getAllMods().isEmpty()) return;
        bootstrap();
    }

    static synchronized void bootstrap() {
        if (started) return;
        started = true;
        FabricLoader loader = FabricLoader.getInstance();
        AntiRatLog.init(loader.getGameDir());
        config = AntiRatConfig.load(loader.getConfigDir());
        Lang.init(loader.getGameDir(), config.language);
        if (config.isOff()) {
            AntiRatLog.warn("AntiRat is disabled in config/antirat.json (mode = off).");
            return;
        }
        Notifier.swingUsable(); // cache the result before Minecraft sets java.awt.headless
        Stats.load(loader.getConfigDir());
        Stats.increment(Stats.LAUNCHES);
        ModIndex.init();
        TokenProtection.scrubCommandLineProperty();
        if (config.networkGuard) {
            try {
                NetworkGuard.install();
            } catch (Throwable t) {
                AntiRatLog.warn("Could not install the network guard: " + t);
            }
        }
        Path ruleCache = loader.getConfigDir().resolve("antirat").resolve("rules-update");
        RuleSet.useCachedUpdate(ruleCache);
        AntiRatLog.info("Rules: v" + RuleSet.get().version + " (" + RuleSet.get().source + "), " + RuleSet.get().rules.size() + " indicators");
        RuleSet.refreshInBackground(config.effectiveRulesUrl(), ruleCache, NetworkGuard.unguarded());
        try {
            Hardening.start(config, loader.getConfigDir());
        } catch (Throwable t) {
            AntiRatLog.warn("Hardened mode failed: " + t);
        }
        SelfCheck.start(config.checkForUpdates, NetworkGuard.unguarded(), AntiRat::reportSelfCheck);
        if (config.scanMods) {
            try {
                List<JarScanner.Report> reports = JarScanner.scanAll(config);
                lastReports = reports;
                Stats.add(Stats.MODS_SCANNED, reports.size());
                for (JarScanner.Report r : reports) if (!r.findings.isEmpty()) Stats.addRuleHits(r.findings);
                handleScan(reports);
            } catch (Throwable t) {
                AntiRatLog.warn("Mod scan failed: " + t);
            }
        }
    }

    private static void handleScan(List<JarScanner.Report> reports) {
        StringBuilder text = new StringBuilder();
        List<String> names = new ArrayList<>();
        List<JarScanner.Report> flagged = new ArrayList<>();
        for (JarScanner.Report r : reports) {
            if (r.score <= 0 && r.rawScore <= 0) continue;
            boolean trusted = ModIndex.isTrusted(r.modId);
            boolean suspicious = r.score >= config.suspicionThreshold && !trusted;
            String line = (suspicious ? "SUSPICIOUS " : "Note: ") + r.name + " (" + r.modId + "): " + r.score + " points"
                    + (trusted ? " [trusted]" : "") + " | modrinth: " + r.modrinth + " | sha256: " + r.sha256
                    + "\n    - " + String.join("\n    - ", r.findings);
            if (suspicious) {
                AntiRatLog.alert(line);
                flagged.add(r);
                names.add(r.name);
                text.append("- ").append(r.name).append(" (").append(r.modId).append(") - ")
                        .append(Lang.t("scan.points", r.score)).append(" - ").append(modrinthText(r)).append('\n');
                r.findings.stream().limit(7).forEach(f -> text.append("      ").append(f).append('\n'));
                if (r.file != null) text.append("      ").append(Lang.t("scan.file", Paths.get(r.file).getFileName())).append('\n');
                if (r.webhooks != null && !r.webhooks.isEmpty()) {
                    text.append("      ").append(Lang.t("scan.webhooks", r.webhooks.size())).append('\n');
                }
                text.append('\n');
            } else {
                AntiRatLog.info(line);
            }
        }
        suspiciousMods = flagged.size();
        Stats.add(Stats.SUSPICIOUS, flagged.size());
        if (flagged.isEmpty()) return;

        String intro = Lang.t("scan.intro", flagged.size());
        String outro = Lang.t("scan.outro");
        String all = intro + "\n\n" + text + outro;

        boolean client = FabricLoader.getInstance().getEnvironmentType() == EnvType.CLIENT;
        if (!client || !config.isBlockMode()) {
            AntiRatLog.alert(flagged.size() + " suspicious mod(s) found (warning only, see above).");
            AlertCenter.alert(Lang.t("alert.scan.title"), String.join(", ", names), all);
            return;
        }

        Notifier.Choice choice = Notifier.askAboutSuspiciousMods(all);
        if (choice == null) {
            // No dialog possible (macOS / headless) -> abort safely, like a Fabric loading error
            AntiRatLog.alert("Launch aborted.");
            fatal(all + "\n\n" + Lang.t("scan.fatalHint"));
            return;
        }
        switch (choice) {
            case CONTINUE_ONCE -> {
                AntiRatLog.warn("User starts despite the warning (this time only).");
                AlertCenter.alert(Lang.t("alert.scanLoaded.title"), String.join(", ", names), all, false);
            }
            case TRUST -> {
                for (JarScanner.Report r : flagged) if (!config.trustedMods.contains(r.modId)) config.trustedMods.add(r.modId);
                config.save();
                AntiRatLog.warn("User now trusts: " + config.trustedMods);
            }
            case QUARANTINE -> {
                Set<Path> jars = new LinkedHashSet<>();
                for (JarScanner.Report r : flagged) if (r.file != null) jars.add(Paths.get(r.file));
                boolean ok = Quarantine.schedule(jars);
                AntiRatLog.alert("User chose quarantine (" + (ok ? "scheduled" : "FAILED") + "), quitting.");
                if (!ok) Notifier.popupBlocking(Lang.t("quarantine.failedTitle"), Lang.t("quarantine.failed", jars));
                System.exit(0);
            }
            case QUIT -> {
                AntiRatLog.alert("User aborted the launch.");
                System.exit(0);
            }
        }
    }

    static String modrinthText(JarScanner.Report r) {
        return switch (r.modrinth == null ? "unknown" : r.modrinth) {
            case "verified" -> Lang.t("modrinth.verified", r.modrinthVersion);
            case "not_found" -> Lang.t("modrinth.notFound");
            default -> Lang.t("modrinth.unknown");
        };
    }

    private static void reportSelfCheck() {
        SelfCheck.Integrity i = SelfCheck.integrity();
        if (i == SelfCheck.Integrity.MODIFIED || i == SelfCheck.Integrity.UNKNOWN_VERSION) {
            AlertCenter.alert(Lang.t("self.fakeTitle"), Lang.t("self.fakeShort"),
                    Lang.t("self.fakeDetails", SelfCheck.version(), SelfCheck.ownSha256(), SelfCheck.repo()));
        }
        String newer = SelfCheck.newerVersion();
        if (newer != null) {
            AlertCenter.alert(Lang.t("self.updateTitle"), Lang.t("self.updateShort", newer, SelfCheck.version()),
                    Lang.t("self.updateShort", newer, SelfCheck.version()), false);
        }
    }

    private static void fatal(String message) {
        RuntimeException ex = new RuntimeException("AntiRat: suspicious mods found\n\n" + message);
        try {
            Class<?> gui = Class.forName("net.fabricmc.loader.impl.gui.FabricGuiEntry");
            gui.getMethod("displayCriticalError", Throwable.class, boolean.class).invoke(null, ex, true);
        } catch (Throwable ignored) {
        }
        System.err.println(ex.getMessage());
        System.exit(1);
    }

    /** Proxy selector without AntiRat's network guard (for AntiRat's own, user-confirmed requests). */
    public static java.net.ProxySelector unguardedProxy() {
        return NetworkGuard.unguarded();
    }

    public static int suspiciousModCount() {
        return suspiciousMods;
    }

    public static String tokenProtectionStatus() {
        return TokenProtection.status();
    }

    public static int blockedTokenAccesses() {
        return TokenGuard.blockedCount();
    }

    public static int blockedConnections() {
        return NetworkGuard.blockedCount();
    }

    static String summary() {
        return "AntiRat active | mods scanned: " + lastReports.size() + " | suspicious: " + suspiciousMods
                + " | token protection: " + TokenProtection.status()
                + " | network guard: " + (config != null && config.networkGuard ? "active" : "off")
                + " | hardened mode: " + Hardening.status();
    }
}
