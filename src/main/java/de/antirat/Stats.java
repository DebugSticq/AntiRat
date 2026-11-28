package de.antirat;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Local statistics only (config/antirat/stats.json). Never sent anywhere - shown in the exported report,
 * which the user can share themselves.
 */
public final class Stats {

    public static final String LAUNCHES = "launches";
    public static final String MODS_SCANNED = "modsScanned";
    public static final String SUSPICIOUS = "suspiciousModsFound";
    public static final String TOKEN_BLOCKED = "tokenReadsBlocked";
    public static final String CONNECTIONS_BLOCKED = "connectionsBlocked";
    public static final String TOKEN_LEAKS = "tokenLeaksBlocked";
    public static final String QUARANTINED = "jarsQuarantined";
    public static final String WEBHOOKS_DISABLED = "webhooksDeactivated";
    public static final String MOJANG_SWAPS = "mojangLoginsAllowed";
    public static final String HARDENED_BLOCKS = "hardenedBlocks";

    private static final Map<String, Long> COUNTERS = new LinkedHashMap<>();
    private static final Map<String, Long> RULE_HITS = new TreeMap<>();
    private static Path file;

    private Stats() {}

    static synchronized void load(Path configDir) {
        file = configDir.resolve("antirat").resolve("stats.json");
        try {
            if (Files.isRegularFile(file)) {
                Map<String, Object> json = MiniJson.parseObject(Files.readString(file, StandardCharsets.UTF_8));
                readInto(json.get("counters"), COUNTERS);
                readInto(json.get("ruleHits"), RULE_HITS);
            }
        } catch (Exception e) {
            AntiRatLog.warn("Could not read stats: " + e);
        }
    }

    private static void readInto(Object o, Map<String, Long> target) {
        if (o instanceof Map<?, ?> m) {
            m.forEach((k, v) -> {
                if (v instanceof Number n) target.put(String.valueOf(k), n.longValue());
            });
        }
    }

    public static synchronized void add(String counter, long delta) {
        if (delta == 0) return;
        COUNTERS.merge(counter, delta, Long::sum);
        save();
    }

    public static void increment(String counter) {
        add(counter, 1);
    }

    /** Counts which rules fired (one count per mod and launch). */
    static synchronized void addRuleHits(List<String> findings) {
        for (String f : findings) {
            int cut = f.indexOf(" (+");
            String rule = cut > 0 ? f.substring(0, cut) : f;
            if (rule.startsWith("[external] ")) rule = rule.substring(11);
            RULE_HITS.merge(rule, 1L, Long::sum);
        }
        save();
    }

    public static synchronized Map<String, Long> counters() {
        return new LinkedHashMap<>(COUNTERS);
    }

    public static synchronized Map<String, Long> ruleHits() {
        return new TreeMap<>(RULE_HITS);
    }

    public static synchronized void reset() {
        COUNTERS.clear();
        RULE_HITS.clear();
        save();
    }

    private static void save() {
        if (file == null) return;
        try {
            StringBuilder sb = new StringBuilder("{\n  \"counters\": ");
            write(sb, COUNTERS);
            sb.append(",\n  \"ruleHits\": ");
            write(sb, RULE_HITS);
            sb.append("\n}\n");
            Files.createDirectories(file.getParent());
            Files.writeString(file, sb.toString(), StandardCharsets.UTF_8);
        } catch (Exception ignored) {
        }
    }

    private static void write(StringBuilder sb, Map<String, Long> m) {
        sb.append('{');
        boolean first = true;
        for (Map.Entry<String, Long> e : m.entrySet()) {
            if (!first) sb.append(',');
            sb.append("\n    ").append(MiniJson.quote(e.getKey())).append(": ").append(e.getValue());
            first = false;
        }
        sb.append(m.isEmpty() ? "}" : "\n  }");
    }
}
