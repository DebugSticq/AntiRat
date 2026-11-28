package de.antirat;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

/**
 * Hardened mode: AntiRat's Java agent hooks the JDK's network, file, process and native-code entry points
 * (see de.antirat.agent.Hooks); this class decides what mods may do there.
 * <ul>
 *     <li>files: mods can never read Discord's token store, browser passwords/cookies, crypto wallets, launcher
 *     accounts, /proc/&lt;pid&gt;/cmdline ... and can't write to autostart locations or drop programs</li>
 *     <li>programs: mods can't start shells and system tools (cmd, PowerShell, WMIC, reg, curl, ...) or programs from
 *     temp/download folders</li>
 *     <li>network: every TCP/UDP connection is checked (also Netty, Ktor, raw NIO); plaintext and TLS data is searched
 *     for the session token and webhook requests</li>
 *     <li>native code: mods can't call GetCommandLine, CryptUnprotectData, ReadProcessMemory, ... through JNA or
 *     Panama; native libraries of mods are reported</li>
 *     <li>ProcessHandle: mods get an empty command line (it contains the real token)</li>
 * </ul>
 * The agent is attached automatically (separate helper process); if Java has no Attach API, the user can add
 * {@code -javaagent:<config>/antirat/agent/antirat-agent.jar} to the JVM arguments.
 */
public final class Hardening {

    private static final String BRIDGE = "de.antirat.boot.Bridge";
    private static final String[] AGENT_CLASSES = {
            "AgentMain", "AgentMain$Transformer", "ClassPatcher", "ClassPatcher$Hook", "Hooks", "Attacher", "BridgeBytes"};

    private static volatile String status = "off";
    private static volatile Path agentJar;
    private static volatile int blocked;
    private static volatile Class<?> bridge;
    private static final Set<String> REPORTED = ConcurrentHashMap.newKeySet();

    private Hardening() {}

    public static String status() {
        return status;
    }

    public static boolean active() {
        return status.startsWith("active");
    }

    public static int blockedCount() {
        return blocked;
    }

    /** Path for the -javaagent argument (null before start). */
    public static Path agentJar() {
        return agentJar;
    }

    /** Hooks the agent installed (from the bridge), e.g. "sun/nio/ch/Net.connect,...". */
    public static List<String> hooks() {
        try {
            if (bridge == null) return List.of();
            String h = (String) bridge.getField("hooks").get(null);
            return h == null || h.isBlank() ? List.of() : Arrays.asList(h.split(","));
        } catch (Throwable t) {
            return List.of();
        }
    }

    // ------------------------------------------------------------------------------------------ start

    static void start(AntiRatConfig cfg, Path configDir) {
        if (cfg == null || cfg.isOff() || !cfg.hardenedMode) {
            status = "disabled (config)";
            return;
        }
        long t0 = System.currentTimeMillis();
        Path dir = configDir.resolve("antirat").resolve("agent");
        try {
            agentJar = writeAgentJar(dir);
        } catch (Throwable t) {
            AntiRatLog.warn("Hardened mode: could not write the agent jar: " + t);
        }
        Class<?> b = bridgeClass();
        String how = "-javaagent";
        if (b == null && cfg.hardenedSelfAttach && agentJar != null) {
            String err = selfAttach(agentJar, dir);
            b = bridgeClass();
            how = "attached";
            if (b == null) {
                status = "not active (" + err + ")";
                AntiRatLog.warn("Hardened mode not active: " + err + ". Add this JVM argument in your launcher: -javaagent:\""
                        + agentJar + "\"");
                return;
            }
        }
        if (b == null) {
            status = "not active (agent not loaded)";
            return;
        }
        try {
            b.getField("handler").set(null, (Function<Object[], Object>) Hardening::handle);
            bridge = b;
            List<String> hooks = hooks();
            status = "active (" + how + ", " + hooks.size() + " hooks)";
            AntiRatLog.info("Hardened mode " + status + " in " + (System.currentTimeMillis() - t0) + " ms");
        } catch (Throwable t) {
            status = "not active (" + t + ")";
            AntiRatLog.warn("Hardened mode: could not register the handler: " + t);
        }
    }

    private static Class<?> bridgeClass() {
        try {
            return Class.forName(BRIDGE, true, null); // bootstrap class path only - never a copy from a mod jar
        } catch (Throwable t) {
            return null;
        }
    }

    /** Builds antirat-agent.jar from AntiRat's own agent classes (rewritten only when it changed). */
    static Path writeAgentJar(Path dir) throws IOException {
        Files.createDirectories(dir);
        Manifest mf = new Manifest();
        Attributes a = mf.getMainAttributes();
        a.put(Attributes.Name.MANIFEST_VERSION, "1.0");
        a.putValue("Premain-Class", "de.antirat.agent.AgentMain");
        a.putValue("Agent-Class", "de.antirat.agent.AgentMain");
        a.putValue("Can-Retransform-Classes", "true");
        a.putValue("Can-Redefine-Classes", "true");
        a.putValue("Implementation-Title", "AntiRat agent");
        a.putValue("Implementation-Version", SelfCheck.version());
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (JarOutputStream out = new JarOutputStream(buf, mf)) {
            for (String c : AGENT_CLASSES) {
                String name = "de/antirat/agent/" + c + ".class";
                try (InputStream in = Hardening.class.getClassLoader().getResourceAsStream(name)) {
                    if (in == null) throw new IOException("missing " + name);
                    JarEntry e = new JarEntry(name);
                    e.setTime(0);
                    out.putNextEntry(e);
                    out.write(in.readAllBytes());
                    out.closeEntry();
                }
            }
        }
        byte[] jar = buf.toByteArray();
        Path target = dir.resolve("antirat-agent.jar");
        if (Files.isRegularFile(target) && Arrays.equals(Files.readAllBytes(target), jar)) return target;
        Path tmp = dir.resolve("antirat-agent.jar.tmp");
        Files.write(tmp, jar);
        try {
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            // in use (loaded with -javaagent on Windows) - keep the old one
            Files.deleteIfExists(tmp);
            if (!Files.isRegularFile(target)) throw e;
        }
        return target;
    }

    /** Starts a helper JVM that attaches the agent to this JVM. @return error text, or "" */
    private static String selfAttach(Path jar, Path dir) {
        try {
            Path home = Path.of(System.getProperty("java.home"), "bin");
            boolean win = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
            Path java = win && Files.isRegularFile(home.resolve("javaw.exe")) ? home.resolve("javaw.exe")
                    : home.resolve(win ? "java.exe" : "java");
            Process p = new ProcessBuilder(java.toString(), "-Xmx64m", "-cp", jar.toString(), "de.antirat.agent.Attacher",
                    String.valueOf(ProcessHandle.current().pid()), jar.toString(), dir.toString())
                    .redirectErrorStream(true).start();
            if (!p.waitFor(30, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return "attach timed out";
            }
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8)
                    .replaceAll("(?m)^Picked up .*$", "").trim();
            return switch (p.exitValue()) {
                case 0 -> "";
                case 3 -> "this Java has no Attach API";
                default -> "attach failed" + (out.isEmpty() ? "" : ": " + out.lines().reduce((x, y) -> y).orElse(""));
            };
        } catch (Throwable t) {
            return "attach failed: " + t;
        }
    }

    // ------------------------------------------------------------------------------------------ policy

    /** Bridge handler: {kind, a, b, c, d} -> null (allow), Throwable (block) or override value. */
    static Object handle(Object[] x) {
        AntiRatConfig cfg = AntiRat.config();
        if (cfg == null || cfg.isOff()) return null;
        String kind = (String) x[0];
        try {
            return switch (kind) {
                case "read" -> file(str(x[1]), false, false);
                case "write" -> file(str(x[1]), true, false);
                case "raf" -> file(str(x[1]), x[2] instanceof Integer mode && (mode & 2) != 0, false);
                case "nio" -> file(str(x[1]), x[2] instanceof Set<?> opts && writes(opts), true);
                case "copy" -> {
                    Object r = file(str(x[1]), false, true);
                    yield r != null ? r : file(str(x[2]), true, true);
                }
                case "link" -> file(str(x[2]) + "/", false, true); // the link target must not be a protected file/folder
                case "exec" -> exec((ProcessBuilder) x[1]);
                case "cmdline" -> CallerInspector.findAnyMod() != null ? Optional.empty() : null;
                case "connect" -> cfg.networkGuard ? connect(x[1], cfg) : null;
                case "udp" -> {
                    if (!cfg.networkGuard) yield null;
                    Object r = connect(x[2], cfg);
                    yield r != null ? r : data(x[1], null, null, null);
                }
                case "data" -> data(x[1], x[2], x[3], null);
                case "tls" -> data(x[2], x[3], x[4], x[1]);
                case "loadlib" -> loadLibrary(x[1] instanceof Class<?> c ? c : null, x[2], cfg);
                case "sym" -> nativeCall(str(x[1]), "Panama/JNI");
                case "jna" -> nativeCall(jnaName(x[1]), "JNA");
                case "jnareg" -> jnaRegister(x[1] instanceof Class<?> c ? c : null);
                default -> null;
            };
        } catch (Throwable t) {
            return null;
        }
    }

    private static String str(Object o) {
        return o == null ? "" : o.toString();
    }

    private static boolean writes(Set<?> opts) {
        return opts.contains(StandardOpenOption.WRITE) || opts.contains(StandardOpenOption.APPEND)
                || opts.contains(StandardOpenOption.CREATE) || opts.contains(StandardOpenOption.CREATE_NEW);
    }

    private static String norm(String path) {
        return path.replace('\\', '/').toLowerCase(Locale.ROOT);
    }

    // ---- files

    private static List<String[]> protectedPaths;

    /** @return category ("discord", "browser", "wallet", "accounts", "telegram", "keys", "cmdline") or null. Pure, unit-tested. */
    static String protectedCategory(String path) {
        String p = norm(path);
        List<String[]> list = protectedPaths;
        if (list == null) {
            list = new ArrayList<>();
            for (String e : RuleSet.get().constant("protectedpaths").split(",")) {
                int c = e.indexOf(':');
                if (c > 0) list.add(new String[]{e.substring(0, c).trim(), e.substring(c + 1).trim().toLowerCase(Locale.ROOT)});
            }
            protectedPaths = list;
        }
        for (String[] e : list) if (p.contains(e[1])) return e[0];
        String proc = RuleSet.get().constant("procprefix");
        if (!proc.isEmpty() && p.startsWith(proc)) {
            for (String f : RuleSet.get().constant("procfiles").split(",")) {
                if (!f.isBlank() && p.endsWith("/" + f.trim())) return "cmdline";
            }
        }
        return null;
    }

    // no .js: map/web mods write web assets
    private static final Set<String> DROP_EXT = Set.of(".exe", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".wsf", ".scr",
            ".msi", ".hta");

    /** Why writing this path is dangerous, or null. Pure, unit-tested. */
    static String dangerousWrite(String path) {
        String p = norm(path);
        for (String m : RuleSet.get().constant("persistmarkers").split(",")) {
            if (!m.isBlank() && p.contains(norm(m.trim()))) return "autostart location";
        }
        int dot = p.lastIndexOf('.');
        if (dot > p.lastIndexOf('/') && DROP_EXT.contains(p.substring(dot))) return "executable file";
        return null;
    }

    private static Object file(String path, boolean write, boolean nio) {
        if (path.isEmpty()) return null;
        String category = protectedCategory(path);
        String danger = write ? dangerousWrite(path) : null;
        if (category == null && danger == null) return null;
        CallerInspector.Culprit c = CallerInspector.findAnyMod();
        if (c == null) return null;
        if ("accounts".equals(category) && AntiRat.isReviewed(c.modId())) return null; // reviewed account switchers
        String what = category != null ? Lang.t("hard.cat." + category) : Lang.t("hard.write", danger);
        block(c, Lang.t("hard.fileTitle"), Lang.t("hard.fileShort", ModIndex.displayName(c.modId()), what),
                Lang.t("hard.fileDetails", path, c.describe()), "file:" + (category != null ? category : danger));
        String msg = path + " (blocked by AntiRat)";
        return nio ? new AccessDeniedException(path, null, "blocked by AntiRat") : new FileNotFoundException(msg);
    }

    // ---- programs

    /** Why this command is dangerous when a mod starts it, or null. Pure, unit-tested. */
    static String dangerousCommand(List<String> cmd) {
        if (cmd == null || cmd.isEmpty()) return null;
        String exe = baseName(cmd.get(0));
        List<String> plain = new ArrayList<>(cmd);
        plain.set(0, exe);
        String joined = String.join(" ", plain).toLowerCase(Locale.ROOT);
        for (String ok : RuleSet.get().constant("execallowed").split(";")) {
            String a = ok.trim().toLowerCase(Locale.ROOT);
            if (a.isEmpty()) continue;
            // "opener" alone (one argument: the link/file), or an exact command prefix like "rundll32 url.dll,..."
            boolean allowed = a.indexOf(' ') < 0 ? exe.equals(a) && cmd.size() <= 2 : joined.startsWith(a) && cmd.size() <= 3;
            if (allowed) return null;
        }
        for (String m : RuleSet.get().constant("shellmarkers").split(",")) {
            String s = m.trim().toLowerCase(Locale.ROOT);
            if (s.isEmpty()) continue;
            if (exe.equals(s) || exe.equals(baseName(s)) || norm(cmd.get(0)).equals(s)) return "shell or system tool: " + exe;
        }
        String first = norm(cmd.get(0));
        for (String d : RuleSet.get().constant("dropdirs").split(",")) {
            if (!d.isBlank() && first.contains(d.trim().toLowerCase(Locale.ROOT))) return "program in a temp/download folder";
        }
        for (String a : cmd) {
            String l = a.toLowerCase(Locale.ROOT);
            for (String mk : RuleSet.get().constant("cmdlinemarkers").split(",")) {
                if (!mk.isBlank() && l.contains(mk.trim())) return "reads process command lines";
            }
        }
        return null;
    }

    private static String baseName(String s) {
        String n = norm(s);
        return n.substring(n.lastIndexOf('/') + 1);
    }

    private static Object exec(ProcessBuilder pb) {
        CallerInspector.Culprit c = CallerInspector.findAnyMod();
        if (c == null) return null;
        List<String> cmd = pb.command();
        String danger = dangerousCommand(cmd);
        String shown = String.join(" ", cmd);
        if (shown.length() > 300) shown = shown.substring(0, 300) + "…";
        if (danger == null || AntiRat.isReviewed(c.modId())) {
            if (REPORTED.add("exec|" + c.modId() + "|" + baseName(cmd.isEmpty() ? "?" : cmd.get(0)))) {
                AntiRatLog.info("Mod " + c.describe() + " started a program: " + shown);
                AlertCenter.record(Lang.t("hard.execInfoTitle"), ModIndex.displayName(c.modId()) + ": " + shown, c.describe());
            }
            return null;
        }
        block(c, Lang.t("hard.execTitle"), Lang.t("hard.execShort", ModIndex.displayName(c.modId()), danger),
                Lang.t("hard.execDetails", shown, danger, c.describe()), "exec:" + danger);
        return new IOException("Cannot run program \"" + (cmd.isEmpty() ? "" : cmd.get(0)) + "\": blocked by AntiRat (" + danger + ")");
    }

    // ---- network

    private static Object connect(Object target, AntiRatConfig cfg) {
        String host;
        if (target instanceof InetAddress a) {
            host = hostOf(a.toString());
        } else if (target instanceof InetSocketAddress sa) {
            host = sa.getHostString();
        } else {
            return null;
        }
        if (host == null || host.isEmpty()) return null;
        host = host.toLowerCase(Locale.ROOT);
        String reason = NetworkGuard.classify(host, "", cfg.allowedHosts, cfg.extraBlockedHosts);
        CallerInspector.Culprit c = null;
        if (reason == null) {
            boolean webhookHost = false;
            for (String h : RuleSet.get().webhookHosts) if (host.equals(h) || host.endsWith("." + h)) webhookHost = true;
            if (webhookHost || cfg.blockAllUntrustedModTraffic) {
                c = CallerInspector.findUntrusted();
                if (c != null && !AntiRat.isReviewed(c.modId()) && !AntiRat.isModrinthVerified(c.modId())) {
                    reason = webhookHost ? Lang.t("hard.rawDiscord") : "paranoid mode: connection from an untrusted mod";
                }
            }
            if (reason == null) return null;
        }
        if (c == null) c = CallerInspector.findUntrusted();
        String who = c != null ? c.describe() : "unknown (no mod on the call stack)";
        blocked++;
        Stats.increment(Stats.CONNECTIONS_BLOCKED);
        AntiRatLog.alert("CONNECTION BLOCKED (hardened): " + host + " - " + reason + " - " + who);
        if (REPORTED.add("net|" + host + "|" + (c != null ? c.modId() : "?"))) {
            String by = c != null ? ModIndex.displayName(c.modId()) : Lang.t("hard.unknownCode");
            AlertCenter.alert(Lang.t("alert.net.title"), Lang.t("alert.net.short", by, host),
                    Lang.t("alert.net.details", host, reason, who));
        }
        return new ConnectException("Connection to " + host + " blocked by AntiRat (" + reason + ")");
    }

    /** "host/1.2.3.4" -> "host" (no reverse lookup); "/1.2.3.4" -> "1.2.3.4". */
    static String hostOf(String inetToString) {
        int slash = inetToString.indexOf('/');
        if (slash < 0) return inetToString;
        return slash > 0 ? inetToString.substring(0, slash) : inetToString.substring(1);
    }

    private static volatile byte[][] tokenPatterns;
    private static volatile int patternsFor = -1;

    /** Decoy token (+ Base64 forms), real token, webhook request lines. Cached per stored token (hot path). */
    private static byte[][] patterns() {
        int v = TokenVault.version();
        byte[][] p = tokenPatterns;
        if (p != null && v == patternsFor) return p;
        String real = TokenVault.reveal();
        List<byte[]> out = new ArrayList<>();
        out.add(TokenVault.PLACEHOLDER.substring(0, 48).getBytes(StandardCharsets.US_ASCII));
        for (int pad = 0; pad < 3; pad++) {
            String b64 = Base64.getEncoder().encodeToString(("xx".substring(0, pad) + TokenVault.PLACEHOLDER)
                    .getBytes(StandardCharsets.US_ASCII));
            out.add(b64.substring(8, 56).getBytes(StandardCharsets.US_ASCII)); // offset-independent middle part
        }
        // the end (JWT signature) is unique per token - the start (header) is the same for every Minecraft token
        out.add(real != null && real.length() >= 60 ? real.substring(real.length() - 40).getBytes(StandardCharsets.US_ASCII) : new byte[0]);
        for (String w : RuleSet.get().constant("webhookposts").split(",")) {
            if (!w.isBlank()) out.add(w.trim().getBytes(StandardCharsets.US_ASCII));
        }
        p = out.toArray(new byte[0][]);
        tokenPatterns = p;
        patternsFor = v;
        return p;
    }

    /** Index of the matching pattern (0-3 decoy, 4 real token, 5+ webhook) in the data, or -1. Pure, unit-tested. */
    static int findPattern(ByteBuffer data, byte[][] patterns) {
        int start = data.position();
        int end = data.limit();
        if (end - start < 16) return -1;
        boolean[] first = new boolean[256];
        for (byte[] pat : patterns) if (pat.length > 0) first[pat[0] & 0xFF] = true;
        for (int i = start; i < end; i++) {
            byte b = data.get(i);
            if (!first[b & 0xFF]) continue;
            for (int k = 0; k < patterns.length; k++) {
                byte[] pat = patterns[k];
                if (pat.length == 0 || pat[0] != b || end - i < pat.length) continue;
                int j = 1;
                while (j < pat.length && data.get(i + j) == pat[j]) j++;
                if (j == pat.length) return k;
            }
        }
        return -1;
    }

    private static Object data(Object buf, Object off, Object len, Object sslEngine) {
        byte[][] pats = patterns();
        int hit = -1;
        if (buf instanceof byte[] arr) {
            int o = off instanceof Integer i ? i : 0;
            int l = len instanceof Integer i ? i : arr.length - o;
            if (o >= 0 && l >= 0 && o + l <= arr.length) hit = findPattern(ByteBuffer.wrap(arr, o, l), pats);
        } else if (buf instanceof ByteBuffer bb) {
            hit = findPattern(bb, pats);
        } else if (buf instanceof ByteBuffer[] arr) {
            int o = off instanceof Integer i ? i : 0;
            int l = len instanceof Integer i ? i : arr.length - o;
            for (int i = o; i < Math.min(arr.length, o + l) && hit < 0; i++) if (arr[i] != null) hit = findPattern(arr[i], pats);
        }
        if (hit < 0) return null;
        String peer = sslEngine instanceof javax.net.ssl.SSLEngine e ? e.getPeerHost() : null;
        CallerInspector.Culprit c = CallerInspector.findAnyMod();
        String reason;
        if (hit == 4) { // the real token
            // allowed to Mojang/Microsoft; without a known peer only blocked when a mod's own code sends it
            if (peer != null ? tokenHost(peer) : c == null || c.viaMixin()) return null;
            reason = Lang.t("hard.realToken");
        } else if (hit < 4) {
            if (peer != null && tokenHost(peer)) return null; // a decoy sent to Mojang just fails there
            reason = Lang.t("hard.decoyToken");
        } else {
            reason = Lang.t("hard.webhookPost");
        }
        String target = peer != null ? peer : Lang.t("hard.unknownHost");
        String who = c != null ? c.describe() : "unknown (no mod on the call stack)";
        blocked++;
        Stats.increment(hit <= 4 ? Stats.TOKEN_LEAKS : Stats.CONNECTIONS_BLOCKED);
        AntiRatLog.alert("DATA BLOCKED (hardened): " + reason + " -> " + target + " - " + who);
        if (REPORTED.add("data|" + hit + "|" + target + "|" + (c != null ? c.modId() : "?"))) {
            String by = c != null ? ModIndex.displayName(c.modId()) : Lang.t("hard.unknownCode");
            AlertCenter.alert(Lang.t(hit <= 4 ? "alert.leak.title" : "alert.net.title"), Lang.t("hard.dataShort", by, reason),
                    Lang.t("hard.dataDetails", reason, target, who));
        }
        return sslEngine != null ? new javax.net.ssl.SSLException("blocked by AntiRat: " + reason)
                : new IOException("blocked by AntiRat: " + reason);
    }

    static boolean tokenHost(String host) {
        String h = host.toLowerCase(Locale.ROOT);
        for (String t : RuleSet.get().constant("tokenhosts").split(",")) {
            String s = t.trim();
            if (!s.isEmpty() && (h.equals(s) || h.endsWith("." + s))) return true;
        }
        return false;
    }

    // ---- native code

    private static volatile Set<String> nativeBlock;

    static boolean dangerousNative(String name) {
        Set<String> s = nativeBlock;
        if (s == null) {
            s = new HashSet<>();
            for (String n : RuleSet.get().constant("nativeblock").split(",")) if (!n.isBlank()) s.add(n.trim());
            nativeBlock = s;
        }
        return name != null && s.contains(name);
    }

    private static Object nativeCall(String name, String via) {
        if (!dangerousNative(name)) return null;
        CallerInspector.Culprit c = CallerInspector.findAnyMod();
        if (c == null || AntiRat.isReviewed(c.modId())) return null;
        block(c, Lang.t("hard.nativeTitle"), Lang.t("hard.nativeShort", ModIndex.displayName(c.modId()), name),
                Lang.t("hard.nativeDetails", name, via, c.describe()), "native:" + name);
        return new UnsatisfiedLinkError(name + " blocked by AntiRat");
    }

    private static volatile Method jnaGetName;

    private static String jnaName(Object function) {
        if (function == null) return null;
        try {
            Method m = jnaGetName;
            if (m == null || m.getDeclaringClass() != function.getClass()) {
                m = function.getClass().getMethod("getName");
                jnaGetName = m;
            }
            return (String) m.invoke(function);
        } catch (Throwable t) {
            return null;
        }
    }

    private static Object jnaRegister(Class<?> cls) {
        if (cls == null) return null;
        for (Method m : cls.getDeclaredMethods()) {
            if (Modifier.isNative(m.getModifiers()) && dangerousNative(m.getName())) {
                Object r = nativeCall(m.getName(), "JNA direct mapping");
                if (r != null) return r;
            }
        }
        return null;
    }

    private static Object loadLibrary(Class<?> from, Object lib, AntiRatConfig cfg) {
        String owner = from != null ? ModIndex.ownerOf(from) : "";
        CallerInspector.Culprit c = !owner.isEmpty() && !ModIndex.isBuiltin(owner) && !ModIndex.isFabricApi(owner)
                ? new CallerInspector.Culprit(owner, from.getName(), false) : CallerInspector.findAnyMod();
        if (c == null) return null;
        String name = lib instanceof File f ? f.getPath() : str(lib);
        if (AntiRat.isReviewed(c.modId()) || AntiRat.isModrinthVerified(c.modId())) return null;
        boolean suspicious = AntiRat.scanScore(c.modId()) >= cfg.suspicionThreshold && !ModIndex.isTrusted(c.modId());
        if (cfg.hardenedBlockNativeLibraries || suspicious) {
            block(c, Lang.t("hard.nativeTitle"), Lang.t("hard.libShort", ModIndex.displayName(c.modId())),
                    Lang.t("hard.libDetails", name, c.describe()), "lib:" + name);
            return new UnsatisfiedLinkError(name + ": blocked by AntiRat");
        }
        if (REPORTED.add("lib|" + c.modId() + "|" + name)) {
            AntiRatLog.info("Mod " + c.describe() + " loads native library " + name);
            AlertCenter.record(Lang.t("hard.libInfoTitle"), ModIndex.displayName(c.modId()) + ": " + name, c.describe());
        }
        return null;
    }

    // ---- shared

    private static void block(CallerInspector.Culprit c, String title, String shortText, String details, String key) {
        blocked++;
        Stats.increment(Stats.HARDENED_BLOCKS);
        AntiRatLog.alert("BLOCKED (hardened): " + shortText + " - " + c.describe());
        if (REPORTED.add(key + "|" + c.modId())) AlertCenter.alert(title, shortText, details);
    }
}
