package de.antirat;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Tiny translation layer (English, German, French, Spanish). Works before Minecraft's own language system exists
 * (startup dialogs), so it reads the game language from options.txt itself.
 * Placeholders: {0}, {1}, ...
 */
public final class Lang {

    /** Supported language codes, in the order the settings button cycles through them. */
    public static final List<String> SUPPORTED = List.of("en", "de", "fr", "es");
    private static final Map<String, String> FILES = Map.of("en", "en_us", "de", "de_de", "fr", "fr_fr", "es", "es_es");
    private static final Map<String, String> NAMES = Map.of("en", "English", "de", "Deutsch", "fr", "Français", "es", "Español");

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
        active = SUPPORTED.contains(setting) ? setting : detectGameLanguage();
    }

    /** Display name of a language code ("de" -> "Deutsch"). */
    public static String displayName(String code) {
        return NAMES.getOrDefault(code, code);
    }

    /** Next value for the settings button: auto -> en -> de -> fr -> es -> auto. */
    public static String next(String setting) {
        int i = SUPPORTED.indexOf(setting);
        return i < 0 ? SUPPORTED.get(0) : i + 1 < SUPPORTED.size() ? SUPPORTED.get(i + 1) : "auto";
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
            String file = "/assets/antirat/lang/" + FILES.getOrDefault(l, "en_us") + ".json";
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
                        if (line.startsWith("lang:")) return match(line.substring(5).trim());
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return match(Locale.getDefault().getLanguage());
    }

    private static String match(String code) {
        String c = code.toLowerCase(Locale.ROOT);
        for (String s : SUPPORTED) if (c.startsWith(s)) return s;
        return "en";
    }
}
