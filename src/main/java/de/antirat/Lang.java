package de.antirat;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Tiny translation layer (English + German). Works before Minecraft's own language system exists
 * (startup dialogs), so it reads the game language from options.txt itself.
 * Placeholders: {0}, {1}, ...
 */
public final class Lang {

    private static final Map<String, Map<String, String>> TABLES = new HashMap<>();
    private static volatile String active = "en";
    private static Path gameDir;

    private Lang() {}

    public static void init(Path gameDirectory, String setting) {
        gameDir = gameDirectory;
        apply(setting);
    }

    /** Sets the language: "en", "de" or "auto" (= Minecraft's language / system language). */
    public static void apply(String setting) {
        if (setting == null) setting = "auto";
        active = switch (setting) {
            case "en", "de" -> setting;
            default -> detectGameLanguage();
        };
    }

    public static String active() {
        return active;
    }

    public static String t(String key, Object... args) {
        String s = table(active).get(key);
        if (s == null) s = table("en").get(key);
        if (s == null) s = key;
        for (int i = 0; i < args.length; i++) s = s.replace("{" + i + "}", String.valueOf(args[i]));
        return s;
    }

    private static synchronized Map<String, String> table(String lang) {
        return TABLES.computeIfAbsent(lang, l -> {
            String file = "/assets/antirat/lang/" + (l.equals("de") ? "de_de" : "en_us") + ".json";
            try (InputStream in = Lang.class.getResourceAsStream(file)) {
                if (in == null) return Map.of();
                Map<String, String> m = new HashMap<>();
                String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                MiniJson.parseObject(json).forEach((k, v) -> m.put(k, String.valueOf(v)));
                return m;
            } catch (Exception e) {
                return Map.of();
            }
        });
    }

    private static String detectGameLanguage() {
        try {
            if (gameDir != null) {
                Path options = gameDir.resolve("options.txt");
                if (Files.isRegularFile(options)) {
                    for (String line : Files.readAllLines(options, StandardCharsets.UTF_8)) {
                        if (line.startsWith("lang:")) return line.substring(5).trim().toLowerCase(Locale.ROOT).startsWith("de") ? "de" : "en";
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return Locale.getDefault().getLanguage().equals("de") ? "de" : "en";
    }
}
