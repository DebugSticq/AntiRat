package de.antirat;

import de.antirat.ScanRules.Category;
import de.antirat.ScanRules.Rule;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Pure scanning logic (no Fabric / Minecraft dependencies, so it is unit-testable).
 * Feed it class files, then call {@link #finish()}.
 */
public final class ScanEngine {

    private static final int MAX_NESTED_DEPTH = 3;
    private static final int MAX_CLASS_SIZE = 8 * 1024 * 1024;
    private static final Pattern BASE64ISH = Pattern.compile("^[A-Za-z0-9+/_-]{16,}={0,2}$");

    private static final class Hit {
        String where;
        boolean libraryOnly;
        boolean hidden;
    }

    /** Scan outcome. */
    public static final class Result {
        public int score;
        public List<String> findings = new ArrayList<>();
        public Set<Category> categories = EnumSet.noneOf(Category.class);
        /** Discord webhook URLs found in the mod (also decoded from Base64 / reversed strings). */
        public Set<String> webhooks = new java.util.LinkedHashSet<>();
    }

    private final Map<Rule, Hit> hits = new LinkedHashMap<>();
    private final Set<String> webhooks = new java.util.LinkedHashSet<>();
    private final FlowAnalyzer flow = new FlowAnalyzer();
    /** String decryption: classes of the mod for the emulator (only run when the jar looks obfuscated or suspicious). */
    private final de.antirat.emu.Emulator emulator = new de.antirat.emu.Emulator();
    /** Precise token data flow (stack simulation) over the mod's own classes. */
    private final TaintFlow taint = new TaintFlow();
    private int randomStrings;
    /** String-returning methods with XOR in them, or use of javax.crypto (typical string decryptors). */
    private int decryptorShaped;
    /** Budget of the string emulator per jar (instructions, milliseconds). */
    static long emulatorSteps = 6_000_000;
    static long emulatorMillis = 2000;
    private int obfuscatedClassNames;
    private int confusableIdentifiers;
    private int malformedClasses;
    private static final Pattern CONFUSABLE = Pattern.compile("^(?:[Il1]{6,}|[O0o]{6,}|[_$]{4,})$");
    private static final java.util.Set<String> EXECUTABLE_EXT = java.util.Set.of(
            ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".scr", ".msi", ".com", ".hta", ".lnk");
    private static final java.util.Set<String> NATIVE_EXT = java.util.Set.of(".dll", ".so", ".dylib", ".jnilib");

    /** Scans all .class files (and hidden jars) below the given roots. */
    public static Result scanRoots(List<Path> roots) {
        ScanEngine engine = new ScanEngine();
        for (Path root : roots) {
            try (Stream<Path> files = Files.walk(root)) {
                files.filter(Files::isRegularFile).forEach(p -> {
                    String name = root.relativize(p).toString().replace('\\', '/');
                    try {
                        if (name.endsWith(".class")) {
                            if (Files.size(p) <= MAX_CLASS_SIZE) engine.acceptClass(Files.readAllBytes(p), name);
                        } else if (!name.endsWith(".jar")) {
                            engine.inspectResource(p, name);
                        }
                        if (name.endsWith(".jar") && !name.startsWith("META-INF/jars/")) {
                            engine.add(ScanRules.EMBEDDED_JAR, name, false, false);
                            try (InputStream in = Files.newInputStream(p)) {
                                engine.acceptZip(in, name, 1);
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                });
            } catch (Throwable t) {
                AntiRatLog.warn("Could not scan " + root + ": " + t);
            }
        }
        return engine.finish();
    }

    public void acceptZip(InputStream in, String outer, int depth) throws Exception {
        ZipInputStream zip = new ZipInputStream(in);
        ZipEntry entry;
        while ((entry = zip.getNextEntry()) != null) {
            String n = entry.getName();
            if (n.endsWith(".class")) {
                acceptClass(zip.readNBytes(MAX_CLASS_SIZE), outer + "!/" + n);
            } else if (n.endsWith(".jar") && depth < MAX_NESTED_DEPTH) {
                acceptZip(new ByteArrayInputStream(zip.readAllBytes()), outer + "!/" + n, depth + 1);
            }
        }
    }

    /** @param path path of the class inside the jar, e.g. com/example/Foo.class */
    public void acceptClass(byte[] bytes, String path) {
        String cls = path.endsWith(".class") ? path.substring(0, path.length() - 6) : path;
        boolean library = isLibraryPath(cls);
        flow.accept(bytes, library);
        if (!library && !isWellFormed(bytes)) malformedClasses++;
        String simple = cls.substring(cls.lastIndexOf('/') + 1);
        if (!library && (CONFUSABLE.matcher(simple).matches() || !cls.chars().allMatch(ch -> ch < 0x80))) obfuscatedClassNames++;
        List<String> strings = constantPoolStrings(bytes);
        if (!library) {
            de.antirat.emu.ClassModel model = de.antirat.emu.ClassModel.parse(bytes);
            if (model != null) {
                emulator.addClass(model, bytes.length, new java.util.HashSet<>(strings));
                taint.add(model, false);
                for (de.antirat.emu.ClassModel.Method m : model.methods.values()) {
                    if (m.code != null && m.desc.endsWith(")Ljava/lang/String;") && containsXor(m.code)) decryptorShaped++;
                }
            }
            if (strings.contains("javax/crypto/Cipher")) decryptorShaped++;
            for (String s : strings) if (looksRandom(s)) randomStrings++;
        }

        boolean hasTokenName = false;
        String tokenField = RuleSet.get().constant("tokenkey");
        boolean hasReflection = false;
        for (String s : strings) {
            if (!library && s.length() <= 40 && CONFUSABLE.matcher(s).matches()) confusableIdentifiers++;
            if (!tokenField.isEmpty() && s.equals(tokenField)) hasTokenName = true;
            if (s.equals("getDeclaredField") || s.equals("java/lang/reflect/Field") || s.equals("findGetter")
                    || s.equals("findVarHandle") || s.equals("objectFieldOffset")) hasReflection = true;

            String lower = s.toLowerCase(Locale.ROOT);
            matchAll(lower, cls, library, false);
            WebhookKiller.extract(s, webhooks);

            // De-obfuscation: reversed strings and Base64-looking constants
            if (s.length() >= 8) {
                matchAll(new StringBuilder(lower).reverse().toString(), cls, library, true);
                WebhookKiller.extract(new StringBuilder(s).reverse().toString(), webhooks);
            }
            if (s.length() >= 16 && s.length() <= 4096 && BASE64ISH.matcher(s).matches()) {
                String decoded = tryBase64(s);
                if (decoded != null) {
                    matchAll(decoded.toLowerCase(Locale.ROOT), cls, library, true);
                    WebhookKiller.extract(decoded, webhooks);
                }
            }
        }
        if (hasTokenName && hasReflection) add(ScanRules.TOKEN_REFLECTION, cls, library, false);
    }

    private void matchAll(String lower, String cls, boolean library, boolean hidden) {
        for (Rule rule : ScanRules.rules()) {
            if (lower.contains(rule.needle())) {
                add(rule, cls, library, hidden);
                if (hidden && rule.weight() >= 4) add(ScanRules.HIDDEN_STRINGS, cls, library, false);
            }
        }
    }

    private void add(Rule rule, String where, boolean library, boolean hidden) {
        Hit h = hits.get(rule);
        if (h == null) {
            h = new Hit();
            h.where = where;
            h.libraryOnly = library;
            h.hidden = hidden;
            hits.put(rule, h);
        } else if (h.libraryOnly && !library) {
            // prefer a hit in the mod's own code
            h.where = where;
            h.libraryOnly = false;
            h.hidden = hidden;
        }
    }

    /** Adds a finding that does not come from bytecode (Modrinth status, blocklist). */
    public void addExternal(Rule rule, String where) {
        add(rule, where, false, false);
    }

    /** Does the bytecode contain ixor/lxor (instruction-aligned)? */
    static boolean containsXor(byte[] code) {
        for (int pc = 0; pc < code.length; ) {
            int op = code[pc] & 0xFF;
            if (op == 0x82 || op == 0x83) return true;
            pc += TaintFlow.length(code, pc);
        }
        return false;
    }

    /** Long constant without spaces that looks like ciphertext (high character variety or mostly non-printable). */
    static boolean looksRandom(String s) {
        if (s.length() < 16 || s.length() > 4096 || s.indexOf(' ') >= 0) return false;
        int odd = 0;
        java.util.BitSet seen = new java.util.BitSet(128);
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch < 0x20 || ch >= 0x7F) odd++;
            else seen.set(ch);
        }
        if (odd * 3 >= s.length()) return true;
        // Base64-like blobs and random identifiers: many distinct characters, little structure
        return seen.cardinality() >= Math.min(40, s.length() * 0.7) && s.indexOf('.') < 0 && s.indexOf('/') < 0;
    }

    /** Runs the string emulator if the jar shows signs of string encryption or already has findings. */
    private void decryptStrings() {
        boolean suspiciousCode = hits.entrySet().stream().anyMatch(e -> !e.getValue().libraryOnly && e.getKey().weight() >= 3);
        boolean obfuscated = decryptorShaped > 0 || flow.stringDecryptCalls() >= 3 || obfuscatedClassNames >= 3 || confusableIdentifiers >= 10
                || randomStrings >= 2 || malformedClasses > 0;
        if (!(obfuscated || suspiciousCode) || emulator.classCount() == 0) return;
        Map<String, Set<String>> found = emulator.run(emulatorSteps, emulatorMillis);
        for (Map.Entry<String, Set<String>> e : found.entrySet()) {
            for (String s : e.getValue()) {
                boolean hidden = emulator.isDecoded(s);
                matchAll(s.toLowerCase(Locale.ROOT), e.getKey(), false, hidden);
                WebhookKiller.extract(s, webhooks);
            }
        }
    }

    public Result finish() {
        try {
            decryptStrings();
        } catch (Throwable t) {
            // emulator problems must never break the scan
        }
        for (FlowAnalyzer.Flow f : flow.findFlows()) {
            add(ScanRules.FLOW_TOKEN_TO_NETWORK, f.where(), f.library(), false);
        }
        try {
            // value-level: also through decoy joinServer calls, Netty, WebSockets, Ktor sockets
            for (FlowAnalyzer.Flow f : taint.findFlows()) add(ScanRules.FLOW_TOKEN_TO_NETWORK, f.where(), f.library(), false);
        } catch (Throwable ignored) {
        }
        for (FlowAnalyzer.Flow f : flow.findShellCommands()) add(ScanRules.SHELL_COMMAND, f.where(), f.library(), false);
        for (FlowAnalyzer.Flow f : flow.findPersistenceWrites()) add(ScanRules.PERSIST_WRITE, f.where(), f.library(), false);
        if (obfuscatedClassNames >= 5 || confusableIdentifiers >= 25) {
            add(ScanRules.OBFUSCATED_NAMES, obfuscatedClassNames + " classes, " + confusableIdentifiers + " identifiers", false, false);
        }
        if (malformedClasses > 0) add(ScanRules.MALFORMED_CLASSES, malformedClasses + " class file(s)", false, false);
        int decrypt = flow.stringDecryptCalls();
        if (decrypt >= 30) add(ScanRules.STRING_DECRYPTION, decrypt + " calls to one decryption method", false, false);
        Set<Category> cats = EnumSet.noneOf(Category.class);
        for (Map.Entry<Rule, Hit> e : hits.entrySet()) {
            // categories only count from the mod's own code (bundled libs are not evidence of intent)
            if (!e.getValue().libraryOnly) cats.add(e.getKey().category());
        }
        boolean steals = cats.contains(Category.ACCOUNT) || cats.contains(Category.DISCORD)
                || cats.contains(Category.BROWSER) || cats.contains(Category.WALLET);
        boolean sends = cats.contains(Category.EXFIL);
        // "launches PowerShell" (string) and the shell-command data flow describe the same thing: count it once
        if (hits.containsKey(ScanRules.SHELL_COMMAND)) {
            java.util.Set<String> dup = java.util.Set.of(RuleSet.get().constant("shellduplicates").toLowerCase(Locale.ROOT).split(","));
            hits.keySet().removeIf(r -> r.category() == Category.PERSIST && dup.contains(r.needle()));
        }
        // "requests the session token" alone is very common in harmless mods -> not enough for a combo
        boolean onlyWeakAccount = cats.contains(Category.ACCOUNT) && !cats.contains(Category.DISCORD)
                && !cats.contains(Category.BROWSER) && !cats.contains(Category.WALLET)
                && hits.keySet().stream().filter(r -> r.category() == Category.ACCOUNT && !hits.get(r).libraryOnly)
                .allMatch(r -> r.weight() <= 2);
        if (steals && sends && !onlyWeakAccount) add(ScanRules.COMBO_STEAL_AND_SEND, "-", false, false);
        if (steals && !onlyWeakAccount && cats.contains(Category.PERSIST)) add(ScanRules.COMBO_STEAL_AND_PERSIST, "-", false, false);
        if (cats.contains(Category.LOADER) && sends) add(ScanRules.COMBO_LOAD_AND_SEND, "-", false, false);
        if (cats.contains(Category.OBFUSCATION) && ((steals && !onlyWeakAccount) || sends)) {
            add(ScanRules.COMBO_HIDE_AND_STEAL, "-", false, false);
        }

        Result r = new Result();
        r.categories = cats;
        r.webhooks.addAll(webhooks);
        for (Map.Entry<Rule, Hit> e : hits.entrySet()) {
            Rule rule = e.getKey();
            Hit h = e.getValue();
            int w = h.libraryOnly ? Math.max(1, rule.weight() / 2) : rule.weight();
            r.score += w;
            String where = h.where.equals("-") ? "" : ", in " + h.where;
            String tags = (h.libraryOnly ? " [bundled library]" : "") + (h.hidden ? " [hidden]" : "");
            r.findings.add(rule.description() + " (+" + w + where + ")" + tags);
        }
        return r;
    }

    /** Looks at non-class files: executables, native libraries, and executables disguised as other files. */
    void inspectResource(Path p, String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        int dot = lower.lastIndexOf('.');
        String ext = dot >= 0 ? lower.substring(dot) : "";
        if (EXECUTABLE_EXT.contains(ext) && !(ext.equals(".js") && lower.contains("/assets/"))) {
            add(ScanRules.EMBEDDED_EXECUTABLE, name, false, false);
        } else if (NATIVE_EXT.contains(ext)) {
            add(ScanRules.EMBEDDED_NATIVE, name, false, false);
        }
        try (InputStream in = Files.newInputStream(p)) {
            byte[] h = in.readNBytes(4);
            boolean mz = h.length >= 2 && h[0] == 'M' && h[1] == 'Z';
            boolean elf = h.length >= 4 && h[0] == 0x7F && h[1] == 'E' && h[2] == 'L' && h[3] == 'F';
            boolean macho = h.length >= 4 && (h[0] & 0xFF) == 0xCF && (h[1] & 0xFF) == 0xFA && (h[2] & 0xFF) == 0xED && (h[3] & 0xFF) == 0xFE;
            boolean declaredBinary = EXECUTABLE_EXT.contains(ext) || NATIVE_EXT.contains(ext);
            if ((mz || elf || macho) && !declaredBinary) add(ScanRules.DISGUISED_EXECUTABLE, name, false, false);
        } catch (Exception ignored) {
        }
    }

    /** True if the constant pool of the class can be parsed completely. */
    static boolean isWellFormed(byte[] b) {
        try {
            if (b.length < 10 || (b[0] & 0xFF) != 0xCA || (b[1] & 0xFF) != 0xFE || (b[2] & 0xFF) != 0xBA || (b[3] & 0xFF) != 0xBE) return false;
            int count = u2(b, 8);
            int i = 10;
            for (int idx = 1; idx < count; idx++) {
                int tag = b[i++] & 0xFF;
                switch (tag) {
                    case 1 -> i += 2 + u2(b, i);
                    case 3, 4 -> i += 4;
                    case 5, 6 -> {
                        i += 8;
                        idx++;
                    }
                    case 7, 8, 16, 19, 20 -> i += 2;
                    case 9, 10, 11, 12, 17, 18 -> i += 4;
                    case 15 -> i += 3;
                    default -> {
                        return false;
                    }
                }
            }
            return i <= b.length;
        } catch (IndexOutOfBoundsException e) {
            return false;
        }
    }

    static boolean isLibraryPath(String cls) {
        String p = "/" + cls;
        for (String m : ScanRules.LIBRARY_MARKERS) {
            if (p.contains(m.startsWith("/") ? m : "/" + m)) return true;
        }
        return false;
    }

    private static String tryBase64(String s) {
        try {
            byte[] raw = s.indexOf('-') >= 0 || s.indexOf('_') >= 0
                    ? Base64.getUrlDecoder().decode(s.replace("=", ""))
                    : Base64.getDecoder().decode(s);
            if (raw.length < 8) return null;
            int printable = 0;
            for (byte b : raw) if (b >= 0x20 && b < 0x7F) printable++;
            return printable * 10 >= raw.length * 9 ? new String(raw, StandardCharsets.ISO_8859_1) : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** Minimal class file parser: yields all CONSTANT_Utf8 entries (strings, class and method names). */
    static List<String> constantPoolStrings(byte[] b) {
        List<String> out = new ArrayList<>();
        try {
            if (b.length < 10 || (b[0] & 0xFF) != 0xCA || (b[1] & 0xFF) != 0xFE || (b[2] & 0xFF) != 0xBA || (b[3] & 0xFF) != 0xBE) {
                return out;
            }
            int count = u2(b, 8);
            int i = 10;
            for (int idx = 1; idx < count; idx++) {
                int tag = b[i++] & 0xFF;
                switch (tag) {
                    case 1 -> {
                        int len = u2(b, i);
                        i += 2;
                        out.add(new String(b, i, len, StandardCharsets.UTF_8));
                        i += len;
                    }
                    case 3, 4 -> i += 4;
                    case 5, 6 -> {
                        i += 8;
                        idx++;
                    }
                    case 7, 8, 16, 19, 20 -> i += 2;
                    case 9, 10, 11, 12, 17, 18 -> i += 4;
                    case 15 -> i += 3;
                    default -> {
                        return out; // broken/obfuscated
                    }
                }
            }
        } catch (IndexOutOfBoundsException ignored) {
        }
        return out;
    }

    private static int u2(byte[] b, int i) {
        return ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
    }
}
