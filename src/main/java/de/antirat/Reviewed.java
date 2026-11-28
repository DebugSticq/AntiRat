package de.antirat;

import java.util.Locale;
import java.util.Set;

/**
 * Mod files that were reviewed by the AntiRat team ({@code trust|} entries of the signed rules).
 * <p>
 * Only exact files (SHA-256) are reviewed, never a mod id or name - a rat can call itself anything.
 * A file on the blocklist is never treated as reviewed, even if it is on both lists.
 */
public final class Reviewed {

    private Reviewed() {}

    /** The review entry for a file, or null if it was not reviewed (or is blocklisted). */
    public static RuleSet.Trust lookup(String sha256, Set<String> blocked) {
        if (sha256 == null) return null;
        String h = sha256.toLowerCase(Locale.ROOT);
        if (blocked != null && blocked.contains(h)) return null;
        return RuleSet.get().trusted.get(h);
    }

    public static RuleSet.Trust lookup(String sha256) {
        return lookup(sha256, Blocklist.bundled());
    }

    /** Text used in scan findings. */
    public static String finding(RuleSet.Trust t) {
        String what = t.modId().isEmpty() ? "" : " (" + t.modId() + (t.version().isEmpty() ? "" : " " + t.version()) + ")";
        return "[external] reviewed by AntiRat" + what + " - heuristic findings ignored";
    }
}
