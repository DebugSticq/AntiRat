package de.antirat;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/** SHA-256 hashes of known rats shipped in assets/antirat/blocklist.txt. */
public final class Blocklist {

    private static Set<String> bundled;

    private Blocklist() {}

    public static synchronized Set<String> bundled() {
        if (bundled != null) return bundled;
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
        return bundled;
    }
}
