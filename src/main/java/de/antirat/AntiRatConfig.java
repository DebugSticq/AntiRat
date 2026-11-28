package de.antirat;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Stored in config/antirat.json. Editable in-game via Mod Menu.
 */
public final class AntiRatConfig {

    /** "block" = ask/abort on suspicious mods, "warn" = only notify, "off" = disable AntiRat completely. */
    public String mode = "block";

    /** Scan every mod jar for rat indicators at startup. */
    public boolean scanMods = true;

    /** Score at which a mod is considered suspicious. Lower = more sensitive. */
    public int suspicionThreshold = 10;

    /** Hide the session token from untrusted mods. */
    public boolean protectSessionToken = true;

    /** Block connections to common exfiltration targets (webhooks, bot APIs, tunnels...). */
    public boolean networkGuard = true;

    /** Paranoid: block EVERY connection made by an untrusted mod (except allowedHosts). */
    public boolean blockAllUntrustedModTraffic = false;

    /** Write every host contacted by a mod to logs/antirat.log. */
    public boolean logModConnections = true;

    /** Show a toast in-game when something is blocked. */
    public boolean inGameToasts = true;

    /** Post a chat message in-game when something is blocked. */
    public boolean inGameChat = true;

    /** Show a desktop popup while the game window is not available yet (startup). */
    public boolean desktopPopups = true;

    /** Check every mod jar against Modrinth: published files are much less suspicious. Needs internet at startup. */
    public boolean verifyWithModrinth = true;

    /**
     * Allow token reads from mixins inside Minecraft code (e.g. a mod wrapping Minecraft's own
     * createUserApiService call) - but only for mods whose jar is verified on Modrinth.
     */
    public boolean allowVerifiedMixinTokenReads = true;

    /** Show an "AntiRat" button on the title screen and pause menu. */
    public boolean menuButton = true;

    /**
     * Base URL for signed rule updates (rules.bin + rules.bin.sig), e.g.
     * "https://raw.githubusercontent.com/YOU/AntiRat/main/rules/". Empty = no online updates.
     * Empty = the project's default rules folder on GitHub, "off" = no online rule updates.
     * Updates are only accepted if signed with the key matching assets/antirat/rules-pubkey.txt.
     */
    public String rulesUpdateUrl = "";

    /** Once per launch: compare this jar with the official GitHub release and look for a newer version. */
    public boolean checkForUpdates = true;

    /**
     * Hardened mode: AntiRat's Java agent hooks network, files, programs and native code inside the JDK, so rats
     * can't get around the protection with raw sockets, the OS command line, JNA or by reading Discord/browser files.
     */
    public boolean hardenedMode = true;

    /** Attach the agent automatically at startup (otherwise only via -javaagent in the launcher's JVM arguments). */
    public boolean hardenedSelfAttach = true;

    /** Block native libraries of every unreviewed mod (default: only of suspicious mods; others are reported). */
    public boolean hardenedBlockNativeLibraries = false;

    /** "auto" (Minecraft's language), or one of {@link Lang#SUPPORTED}. */
    public String language = "auto";

    /** SHA-256 hashes of jars that are always treated as rats. */
    public List<String> blockedHashes = new ArrayList<>();

    /** Mod ids you trust (e.g. account switchers). They may read the token and are never flagged. */
    public List<String> trustedMods = new ArrayList<>();

    /** Hosts that are never blocked, e.g. "api.modrinth.com". */
    public List<String> allowedHosts = new ArrayList<>();

    /** Additional hosts/paths to block, e.g. "evil.example.com" or "example.com/upload". */
    public List<String> extraBlockedHosts = new ArrayList<>();

    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
    private transient Path file;

    public static AntiRatConfig load(Path configDir) {
        Path file = configDir.resolve("antirat.json");
        AntiRatConfig cfg = null;
        if (Files.isRegularFile(file)) {
            try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                cfg = GSON.fromJson(r, AntiRatConfig.class);
            } catch (Exception e) {
                AntiRatLog.warn("Config " + file + " is invalid, using defaults: " + e);
            }
        }
        if (cfg == null) cfg = new AntiRatConfig();
        cfg.file = file;
        cfg.sanitize();
        cfg.save();
        return cfg;
    }

    private void sanitize() {
        if (mode == null) mode = "block";
        mode = mode.trim().toLowerCase();
        if (!mode.equals("block") && !mode.equals("warn") && !mode.equals("off")) mode = "block";
        if (trustedMods == null) trustedMods = new ArrayList<>();
        if (allowedHosts == null) allowedHosts = new ArrayList<>();
        if (extraBlockedHosts == null) extraBlockedHosts = new ArrayList<>();
        if (blockedHashes == null) blockedHashes = new ArrayList<>();
        if (rulesUpdateUrl == null) rulesUpdateUrl = "";
        if (language == null || !Lang.SUPPORTED.contains(language)) language = "auto";
        if (suspicionThreshold <= 0) suspicionThreshold = 10;
    }

    public synchronized void save() {
        if (file == null) return;
        try {
            Files.createDirectories(file.getParent());
            try (Writer w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
                GSON.toJson(this, w);
            }
        } catch (Exception e) {
            AntiRatLog.warn("Could not save config: " + e);
        }
    }

    /** Effective rule update URL ("" = disabled). */
    public String effectiveRulesUrl() {
        if (rulesUpdateUrl.equalsIgnoreCase("off")) return "";
        if (!rulesUpdateUrl.isBlank()) return rulesUpdateUrl;
        return SelfCheck.project().getProperty("rulesUrl", "").trim();
    }

    public boolean isOff() {
        return "off".equals(mode);
    }

    public boolean isBlockMode() {
        return "block".equals(mode);
    }
}
