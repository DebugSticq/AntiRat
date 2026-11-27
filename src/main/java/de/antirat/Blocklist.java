package de.antirat;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Hashes of known rats: assets/antirat/blocklist.txt plus {@code hash|} entries of the rules.
 * SHA-256 (64 hex) and, for older reports that only published those, SHA-1 (40 hex).
 */
public final class Blocklist {

    private static Set<String> bundled;

    private Blocklist() {}

    /** True if the SHA-1 or the SHA-256 of a file is on the list. */
    public static boolean matches(Set<String> blocked, String sha1, String sha256) {
        return (sha256 != null && blocked.contains(sha256.toLowerCase(Locale.ROOT)))
                || (sha1 != null && blocked.contains(sha1.toLowerCase(Locale.ROOT)));
    }

    /** Bundled blocklist plus hashes from the active (possibly updated) rule set. */
    public static synchronized Set<String> bundled() {
        if (bundled != null) {
            Set<String> all = new HashSet<>(bundled);
            all.addAll(RuleSet.get().hashes);
            return all;
        }
        Set<String> out = new HashSet<>();
        try (InputStream in = Blocklist.class.getResourceAsStream("/assets/antirat/blocklist.txt")) {
            if (in != null) {
                BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
                String line;
                while ((line = br.readLine()) != null) {
                    line = line.trim();
                    if (!line.isEmpty() && !line.startsWith("#")) out.add(line.split("\\s+")[0].toLowerCase(Locale.ROOT));
                }
            }
        } catch (Exception ignored) {
        }
        bundled = Set.copyOf(out);
        Set<String> all = new HashSet<>(bundled);
        all.addAll(RuleSet.get().hashes);
        return all;
    }
}
