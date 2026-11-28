package de.antirat;

import de.antirat.ScanRules.Category;
import de.antirat.ScanRules.Rule;

import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The scanner rules, exfiltration host lists and a few internal strings.
 * <p>
 * They are stored XOR-encoded in {@code assets/antirat/rules.bin} (generated from {@code src/main/rules/rules.txt}
 * at build time), so AntiRat's own jar does not look like a rat to other scanners.
 * <p>
 * Optional online updates: a newer {@code rules.bin} plus an Ed25519 signature ({@code rules.bin.sig}) can be
 * downloaded from {@code rulesUpdateUrl}. They are only used if the signature matches the public key shipped in
 * {@code assets/antirat/rules-pubkey.txt} and the version is newer than the bundled one.
 */
public final class RuleSet {

    private static final byte[] MAGIC = "ARR1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] KEY = "AntiRat/rules/v1".getBytes(StandardCharsets.US_ASCII);

    public final int version;
    public final String source;
    public final List<Rule> rules;
    public final List<String> webhookHosts;
    public final List<String> blocked;
    /** SHA-256 (or SHA-1) hashes of known rat jars. */
    public final List<String> hashes;
    /** Hash -> note from the rules file (family, file, source). */
    public final Map<String, String> hashNotes;
    /** SHA-256 -> mod files reviewed by AntiRat ({@code trust|} entries). The blocklist always wins. */
    public final Map<String, Trust> trusted;
    private final Map<String, String> consts;

    /** One reviewed file: {@code trust|<sha256>|<modId>|<version>|<note>}. */
    public record Trust(String sha256, String modId, String version, String note) {}

    private static volatile RuleSet active;

    private RuleSet(int version, String source, List<Rule> rules, List<String> webhookHosts, List<String> blocked,
                    List<String> hashes, Map<String, String> hashNotes, Map<String, Trust> trusted, Map<String, String> consts) {
        this.version = version;
        this.source = source;
        this.rules = List.copyOf(rules);
        this.webhookHosts = List.copyOf(webhookHosts);
        this.blocked = List.copyOf(blocked);
        this.hashes = List.copyOf(hashes);
        this.hashNotes = Map.copyOf(hashNotes);
        this.trusted = Map.copyOf(trusted);
        this.consts = Map.copyOf(consts);
    }

    /** The active rule set (bundled, or a newer verified online update). */
    public static RuleSet get() {
        RuleSet r = active;
        if (r == null) {
            synchronized (RuleSet.class) {
                if (active == null) active = loadBundled();
                r = active;
            }
        }
        return r;
    }

    public String constant(String name) {
        return consts.getOrDefault(name, "");
    }

    // ---------------- encoding ----------------

    /** XOR "encryption" - obfuscation against naive string scanners, not secrecy. */
    public static byte[] encode(byte[] plain) {
        byte[] out = new byte[MAGIC.length + plain.length];
        System.arraycopy(MAGIC, 0, out, 0, MAGIC.length);
        for (int i = 0; i < plain.length; i++) out[MAGIC.length + i] = (byte) (plain[i] ^ KEY[i % KEY.length]);
        return out;
    }

    public static byte[] decode(byte[] enc) {
        for (int i = 0; i < MAGIC.length; i++) {
            if (enc.length <= i || enc[i] != MAGIC[i]) throw new IllegalArgumentException("not an AntiRat rules file");
        }
        byte[] out = new byte[enc.length - MAGIC.length];
        for (int i = 0; i < out.length; i++) out[i] = (byte) (enc[MAGIC.length + i] ^ KEY[i % KEY.length]);
        return out;
    }

    // ---------------- parsing ----------------

    public static RuleSet parse(String text, String source) {
        int version = 0;
        List<Rule> rules = new ArrayList<>();
        List<String> hooks = new ArrayList<>();
        List<String> blocked = new ArrayList<>();
        List<String> hashes = new ArrayList<>();
        Map<String, String> hashNotes = new HashMap<>();
        Map<String, Trust> trusted = new HashMap<>();
        Map<String, String> consts = new HashMap<>();
        int lineNo = 0;
        for (String raw : text.split("\r?\n")) {
            lineNo++;
            String line = raw.strip();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] p = line.split("\\|", -1);
            try {
                switch (p[0]) {
                    case "version" -> version = Integer.parseInt(p[1].trim());
                    case "rule" -> rules.add(new Rule(p[3], Integer.parseInt(p[1].trim()),
                            Category.valueOf(p[2].trim().toUpperCase(Locale.ROOT)), p[4]));
                    case "webhookhost" -> hooks.add(p[1].trim().toLowerCase(Locale.ROOT));
                    case "block" -> blocked.add(p[1].trim().toLowerCase(Locale.ROOT));
                    case "const" -> consts.put(p[1].trim(), p[2]);
                    case "hash" -> {
                        String h = p[1].trim().toLowerCase(Locale.ROOT);
                        hashes.add(h);
                        if (p.length > 2) hashNotes.put(h, String.join("|", java.util.Arrays.copyOfRange(p, 2, p.length)).trim());
                    }
                    case "trust" -> {
                        String h = p[1].trim().toLowerCase(Locale.ROOT);
                        if (!h.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("trust needs a SHA-256");
                        trusted.put(h, new Trust(h, p.length > 2 ? p[2].trim() : "", p.length > 3 ? p[3].trim() : "",
                                p.length > 4 ? String.join("|", java.util.Arrays.copyOfRange(p, 4, p.length)).trim() : ""));
                    }
                    default -> AntiRatLog.warn("rules " + source + ":" + lineNo + ": unknown entry '" + p[0] + "'");
                }
            } catch (RuntimeException e) {
                AntiRatLog.warn("rules " + source + ":" + lineNo + ": invalid line (" + e + ")");
            }
        }
        if (rules.isEmpty()) throw new IllegalArgumentException("rule set " + source + " contains no rules");
        for (String h : hashes) trusted.remove(h); // a file that is on the blocklist is never "reviewed"
        return new RuleSet(version, source, rules, hooks, blocked, hashes, hashNotes, trusted, consts);
    }

    private static RuleSet loadBundled() {
        try (InputStream in = RuleSet.class.getResourceAsStream("/assets/antirat/rules.bin")) {
            if (in == null) throw new IllegalStateException("assets/antirat/rules.bin missing from the jar");
            return parse(new String(decode(in.readAllBytes()), StandardCharsets.UTF_8), "bundled");
        } catch (Exception e) {
            AntiRatLog.warn("Could not load bundled rules: " + e);
            return new RuleSet(0, "empty", List.of(), List.of(), List.of(), List.of(), Map.of(), Map.of(), Map.of());
        }
    }

    // ---------------- signed online updates ----------------

    /** The update signing key shipped in the jar, or null if updates are not set up. */
    static PublicKey bundledPublicKey() {
        try (InputStream in = RuleSet.class.getResourceAsStream("/assets/antirat/rules-pubkey.txt")) {
            if (in == null) return null;
            String b64 = new String(in.readAllBytes(), StandardCharsets.US_ASCII).lines()
                    .filter(l -> !l.isBlank() && !l.startsWith("#")).findFirst().orElse("").trim();
            if (b64.isEmpty()) return null;
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64)));
        } catch (Exception e) {
            AntiRatLog.warn("Invalid rules-pubkey.txt: " + e);
            return null;
        }
    }

    static boolean verify(byte[] data, byte[] signature, PublicKey key) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(key);
            s.update(data);
            return s.verify(signature);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Uses a previously downloaded update from {@code cacheDir} if its signature is valid and it is newer
     * than the bundled rules. Call once at startup, before scanning.
     */
    public static void useCachedUpdate(Path cacheDir) {
        PublicKey key = bundledPublicKey();
        if (key == null) return;
        Path bin = cacheDir.resolve("rules.bin");
        Path sig = cacheDir.resolve("rules.bin.sig");
        if (!Files.isRegularFile(bin) || !Files.isRegularFile(sig)) return;
        try {
            byte[] data = Files.readAllBytes(bin);
            if (!verify(data, Base64.getDecoder().decode(Files.readString(sig).trim()), key)) {
                AntiRatLog.alert("Downloaded rule update has an INVALID signature - ignored.");
                return;
            }
            RuleSet r = parse(new String(decode(data), StandardCharsets.UTF_8), "online update");
            RuleSet bundled = get();
            if (r.version > bundled.version) {
                active = r;
                AntiRatLog.info("Using online rules v" + r.version + " (bundled: v" + bundled.version + ")");
            }
        } catch (Exception e) {
            AntiRatLog.warn("Could not use cached rule update: " + e);
        }
    }

    /**
     * Downloads {@code <baseUrl>rules.bin} and {@code rules.bin.sig} in the background and stores them in
     * {@code cacheDir} if the signature is valid. Takes effect on the next launch.
     */
    static void refreshInBackground(String baseUrl, Path cacheDir, java.net.ProxySelector proxy) {
        if (baseUrl == null || baseUrl.isBlank() || bundledPublicKey() == null) return;
        Thread t = new Thread(() -> {
            try {
                String base = baseUrl.endsWith("/") ? baseUrl : baseUrl + "/";
                HttpClient client = HttpClient.newBuilder().proxy(proxy).connectTimeout(Duration.ofSeconds(5)).build();
                byte[] data = fetch(client, base + "rules.bin");
                String sig = new String(fetch(client, base + "rules.bin.sig"), StandardCharsets.US_ASCII).trim();
                if (!verify(data, Base64.getDecoder().decode(sig), bundledPublicKey())) {
                    AntiRatLog.alert("Online rule update rejected: invalid signature (" + base + ")");
                    return;
                }
                RuleSet r = parse(new String(decode(data), StandardCharsets.UTF_8), "online update");
                if (r.version <= get().version) return;
                Files.createDirectories(cacheDir);
                Files.write(cacheDir.resolve("rules.bin"), data);
                Files.writeString(cacheDir.resolve("rules.bin.sig"), sig);
                AntiRatLog.info("Downloaded rules v" + r.version + " - active from the next launch.");
            } catch (Exception e) {
                if (String.valueOf(e.getMessage()).startsWith("HTTP 404")) {
                    AntiRatLog.info("No signed online rules published yet - using the bundled rules.");
                } else {
                    AntiRatLog.warn("Rule update check failed: " + e);
                }
            }
        }, "AntiRat-RuleUpdate");
        t.setDaemon(true);
        t.start();
    }

    private static byte[] fetch(HttpClient client, String url) throws Exception {
        HttpResponse<byte[]> r = client.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10))
                .header("User-Agent", "AntiRat rule update").GET().build(), HttpResponse.BodyHandlers.ofByteArray());
        if (r.statusCode() != 200) throw new IllegalStateException("HTTP " + r.statusCode() + " for " + url);
        return r.body();
    }
}
