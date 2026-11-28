package de.antirat;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Called by {@code UserMixin} whenever someone calls {@code User.getAccessToken()} / {@code getSessionId()}.
 * Vanilla Minecraft and trusted mods get the real token, everyone else gets the placeholder.
 */
public final class TokenGuard {

    private static final Set<String> REPORTED = ConcurrentHashMap.newKeySet();
    private static final Set<String> ALLOWED_LOGGED = ConcurrentHashMap.newKeySet();
    private static final Set<String> MOJANG_LOGGED = ConcurrentHashMap.newKeySet();
    /** Mods with at least this scan score get a loud alert for token reads; others are only logged. */
    private static final int LOUD_ALERT_SCORE = 5;
    private static volatile int blockedCount;

    private TokenGuard() {}

    public static int blockedCount() {
        return blockedCount;
    }

    public static String filterAccessToken(String value) {
        AntiRatConfig cfg = AntiRat.config();
        if (cfg == null || cfg.isOff() || !cfg.protectSessionToken || value == null) return value;

        CallerInspector.Culprit culprit = CallerInspector.findUntrusted();
        if (culprit != null && !allowedException(cfg, culprit)) {
            report(culprit, "session token (getAccessToken)");
            return TokenVault.PLACEHOLDER;
        }
        if (TokenVault.PLACEHOLDER.equals(value)) {
            String real = TokenVault.reveal();
            return real != null ? real : value;
        }
        // A real token (e.g. after an account switch) -> remember it so getSessionId can hide it too
        TokenVault.store(value);
        return value;
    }

    public static String filterSessionId(String value) {
        AntiRatConfig cfg = AntiRat.config();
        if (cfg == null || cfg.isOff() || !cfg.protectSessionToken || value == null) return value;

        String real = TokenVault.reveal();
        CallerInspector.Culprit culprit = CallerInspector.findUntrusted();
        if (culprit != null && !allowedException(cfg, culprit)) {
            report(culprit, "session id (getSessionId)");
            if (real != null && !real.isEmpty()) return value.replace(real, TokenVault.PLACEHOLDER);
            return "token:" + TokenVault.PLACEHOLDER;
        }
        if (real != null && value.contains(TokenVault.PLACEHOLDER)) {
            return value.replace(TokenVault.PLACEHOLDER, real);
        }
        return value;
    }

    /**
     * Called by AuthlibJoinMixin right before Mojang's joinServer request. If a mod passes the fake token
     * (because it got it from us), it is replaced by the real one - the real token then only goes to Mojang.
     */
    public static String restoreForMojang(String token) {
        if (token == null || !TokenVault.PLACEHOLDER.equals(token)) return token;
        String real = TokenVault.reveal();
        if (real == null) return token;
        CallerInspector.Culprit c = CallerInspector.findUntrusted();
        String who = c != null ? c.describe() : "vanilla";
        Stats.increment(Stats.MOJANG_SWAPS);
        if (MOJANG_LOGGED.add(c != null ? c.modId() : "-")) {
            AntiRatLog.info("Mojang login (joinServer) by " + who + ": fake token swapped for the real one, sent only to Mojang.");
        }
        return real;
    }

    /**
     * A mixin inside Minecraft's own code (e.g. wrapping createUserApiService) usually hands the token
     * straight back to Mojang's services. Allowed only for mods whose jar is published on Modrinth.
     */
    private static boolean allowedException(AntiRatConfig cfg, CallerInspector.Culprit culprit) {
        if (!culprit.viaMixin() || !cfg.allowVerifiedMixinTokenReads) return false;
        boolean reviewed = AntiRat.isReviewed(culprit.modId());
        if (!reviewed && !AntiRat.isModrinthVerified(culprit.modId())) return false;
        if (ALLOWED_LOGGED.add(culprit.modId())) {
            AntiRatLog.info("Allowed token read by a mixin of " + (reviewed ? "AntiRat-reviewed" : "Modrinth-verified")
                    + " mod " + culprit.describe());
        }
        return true;
    }

    private static void report(CallerInspector.Culprit culprit, String what) {
        blockedCount++;
        Stats.increment(Stats.TOKEN_BLOCKED);
        AntiRatLog.alert("BLOCKED: " + culprit.describe() + " tried to read your " + what + "!");
        if (REPORTED.add(culprit.modId())) {
            String mod = ModIndex.displayName(culprit.modId());
            String details = Lang.t("alert.token.details", mod, culprit.modId());
            if (culprit.viaMixin()) details += "\n\n" + Lang.t("alert.token.mixinHint");
            // Reading the token alone is common (mods logging in to their own API via Mojang). The mod only
            // got a fake token, so be loud only if the scanner found more than that.
            if (AntiRat.scanScore(culprit.modId()) >= LOUD_ALERT_SCORE || culprit.modId().startsWith("<")) {
                AlertCenter.alert(Lang.t("alert.token.title"), Lang.t("alert.token.short", mod), details);
            } else {
                AlertCenter.record(Lang.t("alert.tokenQuiet.title"), Lang.t("alert.tokenQuiet.short", mod),
                        Lang.t("alert.tokenQuiet.details", mod) + "\n\n" + details);
            }
        }
    }
}
