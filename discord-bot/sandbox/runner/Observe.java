package de.antirat.sandbox;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.ProtectionDomain;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TimerTask;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordedFrame;
import jdk.jfr.consumer.RecordedStackTrace;
import jdk.jfr.consumer.RecordingStream;

/**
 * Sandbox observer, loaded as a Java agent into the game.
 *
 * <ul>
 *   <li>JFR stream: file reads/writes, started processes and socket traffic, each attributed to the first stack
 *       frame that belongs to a mod.</li>
 *   <li>Token hook on {@code net.minecraft.client.User#getAccessToken/getSessionId}.</li>
 *   <li>Mod-code rewriting (only classes of mods, never Minecraft, Fabric or the JDK):
 *     <ul>
 *       <li>Time bombs: long {@code Thread.sleep}, {@code TimeUnit.sleep}, scheduler and {@code Timer} delays are
 *           cut to about a second; the skipped time is added to the clock the mod sees, so "wait 10 minutes"
 *           loops finish in seconds.</li>
 *       <li>Windows emulation: {@code os.name}, {@code user.home} and {@code %APPDATA%}-style variables look like
 *           Windows to mods, pointing at a fake profile full of decoys (stealers mostly target Windows).</li>
 *       <li>File probes: {@code exists}, {@code listFiles}, {@code Files.readAllBytes} ... are logged even when the
 *           file does not exist (JFR only sees successful reads). Windows-style paths a stealer glued together with
 *           backslashes (also with a trailing one) are tried in their normalised form, so the decoys are found.</li>
 *       <li>Program starts: every {@code ProcessBuilder.start} / {@code Runtime.exec} attempt, also failed ones.</li>
 *     </ul></li>
 *   <li>Class definitions by foreign class loaders, and the sinkhole's marker class (= downloaded code was run).</li>
 * </ul>
 * Every event carries a timestamp, a sequence number and an HMAC chained over the previous line. The key comes
 * from a file that is read and deleted before any mod code runs, so a mod cannot silently rewrite the log
 * (the network capture of the sinkhole stays the part that cannot be faked at all).
 */
public final class Observe {

    private static final Path OUT = Path.of(System.getProperty("antirat.sb.events", "/sb/out/events.jsonl"));
    private static final String GAME = System.getProperty("antirat.sb.game", "/sb/game");
    private static final String HOME = System.getProperty("user.home", "/home/player");
    static final boolean WINDOWS = Boolean.parseBoolean(System.getProperty("antirat.sb.windows", "true"));
    static final String WIN_HOME = System.getProperty("antirat.sb.winhome", HOME + "/win");
    /** Longest real wait a mod gets (ms); everything above is skipped and added to the mod's clock. */
    static final long CAP = Long.getLong("antirat.sb.sleepcap", 1000L);
    static final long REPORT_DELAY = 3000L;
    static final long T0 = System.currentTimeMillis();

    static final List<String> FRAMEWORK = List.of(
            "java.", "javax.", "jdk.", "sun.", "com.sun.", "net.minecraft.", "com.mojang.", "net.fabricmc.",
            "org.spongepowered.", "org.lwjgl.", "it.unimi.", "com.google.", "io.netty.", "org.apache.", "org.slf4j.",
            "org.objectweb.", "kotlin.", "kotlinx.", "com.llamalad7.", "org.joml.", "oshi.", "com.ibm.icu.",
            "de.antirat.sandbox.", "net.java.", "org.jetbrains.", "javassist.", "com.github.benmanes.");
    private static final List<String> NOISE = List.of(
            "/opt/", "/proc/", "/sys/", "/dev/", "/usr/", "/lib", "/etc/ssl/", "/etc/java", "/etc/fonts",
            "/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/localtime", "/etc/timezone",
            "/etc/host.conf", "/etc/gai.conf", "/tmp/lwjgl", "/tmp/hsperfdata", "/sb/out/");
    /** Class loaders of the JVM and Fabric; classes from any other loader were defined by mod code. */
    static final List<String> KNOWN_LOADERS = List.of(
            "net.fabricmc.loader.impl.launch.knot.", "jdk.internal.loader.", "jdk.internal.reflect.",
            "java.lang.invoke.", "sun.reflect.", "jdk.internal.misc.");
    static final String MARKER = "de/antirat/sbmarker/";
    /** File names stealers look for; probes of these are reported even outside the home folder. */
    static final Pattern INTERESTING = Pattern.compile(
            "(?i)(discord|leveldb|Local Storage|Login Data|Cookies|Local State|logins\\.json|key4\\.db|signons|"
            + "\\.minecraft|launcher_|accounts\\.json|wallet|exodus|electrum|atomic|metamask|tdata|Telegram|\\.ssh|"
            + "AppData|lunarclient|feather|PrismLauncher|MultiMC|essential|\\.config|passwords|Chrome|Edge|Brave|Opera|Firefox|"
            + "Steam|ssfn|loginusers|Pictures|Desktop|OneDrive|Documents|seed|Web Data|History|Extension|keystore|"
            + "Bitcoin|Monero|Coinomi|Guarda|Armory|Wasabi|jaxx|Binance)");

    private static final Set<String> SEEN = ConcurrentHashMap.newKeySet();
    private static BufferedWriter out;
    private static javax.crypto.Mac mac;
    private static String prev = "";
    private static long seq;
    static volatile long skewMs;

    private Observe() {}

    public static void premain(String args, Instrumentation inst) {
        try {
            Files.createDirectories(OUT.getParent());
            out = Files.newBufferedWriter(OUT, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            System.err.println("[sandbox] cannot open event log: " + e);
            return;
        }
        loadKey();
        emit("{\"type\":\"start\",\"epoch\":" + T0 + ",\"signed\":" + (mac != null) + ",\"windows\":" + WINDOWS + "}");
        inst.addTransformer(new TokenHook(), false);
        inst.addTransformer(new ModRewriter(), false);
        Thread t = new Thread(Observe::stream, "sandbox-observer");
        t.setDaemon(true);
        t.start();
        Thread hb = new Thread(() -> {
            while (true) {
                try {
                    Thread.sleep(5000);
                } catch (InterruptedException e) {
                    return;
                }
                emit("{\"type\":\"hb\",\"skew\":" + skewMs + "}");
            }
        }, "sandbox-heartbeat");
        hb.setDaemon(true);
        hb.start();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                Thread.sleep(1200); // let the JFR stream deliver the last second
            } catch (InterruptedException ignored) {
            }
            emit("{\"type\":\"end\",\"skew\":" + skewMs + "}");
        }, "sandbox-observer-flush"));
        long until = System.nanoTime() + 10_000_000_000L;
        while (System.nanoTime() < until && !recordingRunning()) {
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                break;
            }
        }
    }

    /** Reads the per-run log key and deletes the file before the game (and any mod) starts. */
    private static void loadKey() {
        String keyFile = System.getProperty("antirat.sb.keyfile", "");
        if (keyFile.isEmpty()) return;
        try {
            Path p = Path.of(keyFile);
            byte[] key = Files.readAllBytes(p);
            Files.deleteIfExists(p);
            javax.crypto.Mac m = javax.crypto.Mac.getInstance("HmacSHA256");
            m.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"));
            mac = m;
        } catch (Exception e) {
            System.err.println("[sandbox] no log key: " + e);
        }
    }

    private static boolean recordingRunning() {
        try {
            for (jdk.jfr.Recording r : jdk.jfr.FlightRecorder.getFlightRecorder().getRecordings()) {
                if (r.getState() == jdk.jfr.RecordingState.RUNNING) return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    // ------------------------------------------------------------------------------- JFR stream
    private static void stream() {
        try {
            RecordingStream rs = new RecordingStream();
            for (String ev : new String[]{"jdk.FileRead", "jdk.FileWrite", "jdk.SocketWrite", "jdk.SocketRead"}) {
                rs.enable(ev).withThreshold(Duration.ZERO).withStackTrace();
            }
            rs.enable("jdk.ProcessStart").withStackTrace();
            rs.onEvent("jdk.FileRead", e -> file(e, "read"));
            rs.onEvent("jdk.FileWrite", e -> file(e, "write"));
            rs.onEvent("jdk.SocketWrite", e -> socket(e, "send"));
            rs.onEvent("jdk.SocketRead", e -> socket(e, "recv"));
            rs.onEvent("jdk.ProcessStart", Observe::process);
            rs.setMaxAge(Duration.ofSeconds(30));
            rs.start(); // blocks this daemon thread and dispatches events
        } catch (Throwable e) {
            emit("{\"type\":\"error\",\"what\":" + q("observer: " + e) + "}");
        }
    }

    private static final String OWN_LOG = OUT.toAbsolutePath().toString();

    private static void file(RecordedEvent e, String op) {
        String path = e.getString("path");
        if (path == null || path.isEmpty() || path.equals(OWN_LOG)) return;
        if (e.getThread() != null && e.getThread().getJavaName() != null && e.getThread().getJavaName().startsWith("sandbox-")) return;
        boolean write = op.equals("write");
        if (!write && !(path.startsWith(HOME) || path.startsWith("/root") || path.startsWith("/etc/")
                || path.startsWith(GAME + "/mods") || path.contains("\\") || path.startsWith(GAME + "/C:"))) return;
        for (String n : NOISE) if (path.startsWith(n)) return;
        if (write && path.startsWith(GAME + "/") && !path.startsWith(GAME + "/mods")) {
            String rel = path.substring(GAME.length() + 1);
            if (rel.startsWith("logs/") || rel.startsWith("config/") || rel.startsWith("saves/") || rel.startsWith(".fabric/")
                    || rel.startsWith("crash-reports/") || rel.startsWith("screenshots/") || rel.equals("options.txt")
                    || rel.startsWith("debug/") || rel.startsWith("data/") || rel.startsWith("resourcepacks/")) return;
        }
        if (!write && path.startsWith(GAME + "/mods") && path.endsWith(".jar")) return;
        String by = mod(e.getStackTrace());
        if (!SEEN.add(op + "|" + path + "|" + by)) return;
        emitAt(e.getStartTime().toEpochMilli(), "{\"type\":\"file\",\"op\":\"" + op + "\",\"path\":" + q(path) + ",\"by\":" + q(by) + "}");
    }

    private static void socket(RecordedEvent e, String op) {
        String host = e.getString("host");
        String addr = e.getString("address");
        int port = e.getInt("port");
        String by = mod(e.getStackTrace());
        if (!SEEN.add(op + "|" + host + "|" + addr + "|" + port + "|" + by)) return;
        emitAt(e.getStartTime().toEpochMilli(), "{\"type\":\"socket\",\"op\":\"" + op + "\",\"host\":" + q(host)
                + ",\"address\":" + q(addr) + ",\"port\":" + port + ",\"by\":" + q(by) + "}");
    }

    private static void process(RecordedEvent e) {
        emitAt(e.getStartTime().toEpochMilli(), "{\"type\":\"process\",\"cmd\":" + q(e.getString("command")) + ",\"dir\":"
                + q(e.getString("directory")) + ",\"by\":" + q(mod(e.getStackTrace())) + "}");
    }

    /** Mixin handlers are copied into Minecraft classes; their names carry the mod id (handler$abc000$modid$name). */
    static final Pattern MIXIN = Pattern.compile(
            "^(?:handler|redirect|modify|wrapOperation|wrapWithCondition|localvar|md[0-9a-f]+)\\$[0-9a-z]+\\$([a-z0-9_-]+)\\$.*");

    static String mod(RecordedStackTrace st) {
        if (st == null) return "";
        for (RecordedFrame f : st.getFrames()) {
            if (f.getMethod() == null || f.getMethod().getType() == null) continue;
            String found = attribute(f.getMethod().getType().getName(), f.getMethod().getName());
            if (found != null) return found;
        }
        return "";
    }

    /** "com.evil.Stealer.run" for mod code, "mixin:modid in net.minecraft.X" for mixin handlers, else null. */
    static String attribute(String cls, String method) {
        Matcher m = MIXIN.matcher(method);
        if (m.matches() && !m.group(1).equals("fabric")) return "mixin:" + m.group(1) + " in " + cls;
        return isMod(cls) ? cls + "." + method : null;
    }

    static boolean isMod(String cls) {
        for (String p : FRAMEWORK) if (cls.startsWith(p)) return false;
        return true;
    }

    // ------------------------------------------------------------------------------ token hook
    public static void tokenRead(String method) {
        StackTraceElement[] st = new Throwable().getStackTrace();
        for (int i = 2; i < st.length; i++) {
            String by = attribute(st[i].getClassName(), st[i].getMethodName());
            if (by != null) {
                if (SEEN.add("token|" + method + "|" + by)) {
                    emit("{\"type\":\"token\",\"method\":" + q(method) + ",\"by\":" + q(by) + "}");
                }
                return;
            }
        }
    }

    static final class TokenHook implements ClassFileTransformer {
        @Override
        public byte[] transform(ClassLoader loader, String name, Class<?> cls, ProtectionDomain pd, byte[] bytes) {
            if (!"net/minecraft/client/User".equals(name)) return null;
            try {
                ClassReader cr = new ClassReader(bytes);
                ClassWriter cw = new ClassWriter(cr, 0);
                cr.accept(new ClassVisitor(Opcodes.ASM9, cw) {
                    @Override
                    public MethodVisitor visitMethod(int access, String m, String desc, String sig, String[] ex) {
                        MethodVisitor mv = super.visitMethod(access, m, desc, sig, ex);
                        if (!desc.equals("()Ljava/lang/String;") || !(m.equals("getAccessToken") || m.equals("getSessionId"))) return mv;
                        return new MethodVisitor(Opcodes.ASM9, mv) {
                            @Override
                            public void visitCode() {
                                super.visitCode();
                                super.visitLdcInsn(m);
                                super.visitMethodInsn(Opcodes.INVOKESTATIC, "de/antirat/sandbox/Observe", "tokenRead",
                                        "(Ljava/lang/String;)V", false);
                            }

                            @Override
                            public void visitMaxs(int maxStack, int maxLocals) {
                                super.visitMaxs(Math.max(maxStack, 1), maxLocals);
                            }
                        };
                    }
                }, 0);
                emit("{\"type\":\"hook\",\"class\":\"net.minecraft.client.User\"}");
                return cw.toByteArray();
            } catch (Throwable t) {
                emit("{\"type\":\"error\",\"what\":" + q("token hook: " + t) + "}");
                return null;
            }
        }
    }

    // ------------------------------------------------------------------------ mod-code rewriting
    /** owner.name+desc of a call -> name of the wrapper in {@link Observe} (always static, same arguments + site). */
    static final Map<String, String> CALLS = new HashMap<>();
    /** Calls whose wrapper takes no site argument (hot paths: clocks). */
    static final Set<String> NO_SITE = Set.of("java/lang/System.currentTimeMillis()J", "java/lang/System.nanoTime()J");
    /** Wrappers whose parameter types differ from the call (classes the observer cannot reference, e.g. JNA's). */
    static final Map<String, String> DESC_OVERRIDE = new HashMap<>();

    static {
        // time
        CALLS.put("java/lang/System.currentTimeMillis()J", "millis");
        CALLS.put("java/lang/System.nanoTime()J", "nanos");
        CALLS.put("java/lang/Thread.sleep(J)V", "sleep");
        CALLS.put("java/lang/Thread.sleep(JI)V", "sleep");
        CALLS.put("java/lang/Thread.sleep(Ljava/time/Duration;)V", "sleep");
        CALLS.put("java/util/concurrent/TimeUnit.sleep(J)V", "unitSleep");
        for (String owner : new String[]{"java/util/concurrent/ScheduledExecutorService", "java/util/concurrent/ScheduledThreadPoolExecutor"}) {
            CALLS.put(owner + ".schedule(Ljava/lang/Runnable;JLjava/util/concurrent/TimeUnit;)Ljava/util/concurrent/ScheduledFuture;", "schedule");
            CALLS.put(owner + ".schedule(Ljava/util/concurrent/Callable;JLjava/util/concurrent/TimeUnit;)Ljava/util/concurrent/ScheduledFuture;", "schedule");
            CALLS.put(owner + ".scheduleAtFixedRate(Ljava/lang/Runnable;JJLjava/util/concurrent/TimeUnit;)Ljava/util/concurrent/ScheduledFuture;", "scheduleAtFixedRate");
            CALLS.put(owner + ".scheduleWithFixedDelay(Ljava/lang/Runnable;JJLjava/util/concurrent/TimeUnit;)Ljava/util/concurrent/ScheduledFuture;", "scheduleWithFixedDelay");
        }
        CALLS.put("java/util/Timer.schedule(Ljava/util/TimerTask;J)V", "timer");
        CALLS.put("java/util/Timer.schedule(Ljava/util/TimerTask;JJ)V", "timer");
        CALLS.put("java/util/Timer.scheduleAtFixedRate(Ljava/util/TimerTask;JJ)V", "timerFixed");
        CALLS.put("java/util/concurrent/CompletableFuture.delayedExecutor(JLjava/util/concurrent/TimeUnit;)Ljava/util/concurrent/Executor;", "delayed");
        CALLS.put("java/util/concurrent/CompletableFuture.delayedExecutor(JLjava/util/concurrent/TimeUnit;Ljava/util/concurrent/Executor;)Ljava/util/concurrent/Executor;", "delayed");
        // environment
        CALLS.put("java/lang/System.getProperty(Ljava/lang/String;)Ljava/lang/String;", "prop");
        CALLS.put("java/lang/System.getProperty(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", "prop");
        CALLS.put("java/lang/System.getenv(Ljava/lang/String;)Ljava/lang/String;", "env");
        CALLS.put("java/lang/System.getenv()Ljava/util/Map;", "envMap");
        // programs
        CALLS.put("java/lang/ProcessBuilder.start()Ljava/lang/Process;", "pbStart");
        for (String d : new String[]{"Ljava/lang/String;", "Ljava/lang/String;[Ljava/lang/String;",
                "Ljava/lang/String;[Ljava/lang/String;Ljava/io/File;", "[Ljava/lang/String;",
                "[Ljava/lang/String;[Ljava/lang/String;", "[Ljava/lang/String;[Ljava/lang/String;Ljava/io/File;"}) {
            CALLS.put("java/lang/Runtime.exec(" + d + ")Ljava/lang/Process;", "exec");
        }
        // Windows DPAPI (Chrome/Discord key unwrapping) through JNA's Crypt32Util
        String cu = "com/sun/jna/platform/win32/Crypt32Util.cryptUnprotectData";
        CALLS.put(cu + "([B)[B", "dpapi");
        CALLS.put(cu + "([BI)[B", "dpapi");
        CALLS.put(cu + "([B[BILcom/sun/jna/platform/win32/WinCrypt$CRYPTPROTECT_PROMPTSTRUCT;)[B", "dpapi");
        DESC_OVERRIDE.put(cu + "([B[BILcom/sun/jna/platform/win32/WinCrypt$CRYPTPROTECT_PROMPTSTRUCT;)[B",
                "([B[BILjava/lang/Object;Ljava/lang/String;)[B");
        // file probes
        for (String m : new String[]{"exists", "isDirectory", "isFile", "canRead"}) CALLS.put("java/io/File." + m + "()Z", "f_" + m);
        CALLS.put("java/io/File.list()[Ljava/lang/String;", "f_list");
        CALLS.put("java/io/File.listFiles()[Ljava/io/File;", "f_listFiles");
        String fs = "java/nio/file/Files.";
        CALLS.put(fs + "exists(Ljava/nio/file/Path;[Ljava/nio/file/LinkOption;)Z", "p_exists");
        CALLS.put(fs + "isDirectory(Ljava/nio/file/Path;[Ljava/nio/file/LinkOption;)Z", "p_isDirectory");
        CALLS.put(fs + "isRegularFile(Ljava/nio/file/Path;[Ljava/nio/file/LinkOption;)Z", "p_isRegularFile");
        CALLS.put(fs + "isReadable(Ljava/nio/file/Path;)Z", "p_isReadable");
        CALLS.put(fs + "readAllBytes(Ljava/nio/file/Path;)[B", "p_readAllBytes");
        CALLS.put(fs + "readString(Ljava/nio/file/Path;)Ljava/lang/String;", "p_readString");
        CALLS.put(fs + "readAllLines(Ljava/nio/file/Path;)Ljava/util/List;", "p_readAllLines");
        CALLS.put(fs + "newInputStream(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/InputStream;", "p_newInputStream");
        CALLS.put(fs + "list(Ljava/nio/file/Path;)Ljava/util/stream/Stream;", "p_list");
        CALLS.put(fs + "walk(Ljava/nio/file/Path;[Ljava/nio/file/FileVisitOption;)Ljava/util/stream/Stream;", "p_walk");
        CALLS.put(fs + "newDirectoryStream(Ljava/nio/file/Path;)Ljava/nio/file/DirectoryStream;", "p_newDirectoryStream");
    }

    /** Wrapper descriptor: static, receiver (if any) first, original arguments, then the call site (String). */
    static String wrapperDesc(int opcode, String owner, String desc, boolean site) {
        int close = desc.indexOf(')');
        String args = desc.substring(1, close), ret = desc.substring(close + 1);
        String recv = opcode == Opcodes.INVOKESTATIC ? "" : "L" + owner + ";";
        if (recv.equals("Ljava/util/concurrent/ScheduledThreadPoolExecutor;")) recv = "Ljava/util/concurrent/ScheduledExecutorService;";
        return "(" + recv + args + (site ? "Ljava/lang/String;" : "") + ")" + ret;
    }

    /** Rewrites calls in mod classes (and in mixin handler methods merged into Minecraft classes). */
    static final class ModRewriter implements ClassFileTransformer {
        @Override
        public byte[] transform(ClassLoader loader, String name, Class<?> cls, ProtectionDomain pd, byte[] bytes) {
            if (name == null || bytes == null) return null;
            if (name.startsWith(MARKER)) {
                emit("{\"type\":\"stage2\",\"class\":" + q(name.replace('/', '.')) + ",\"loader\":" + q(loaderName(loader)) + "}");
            }
            String dotted = name.replace('/', '.');
            boolean modClass = isMod(dotted);
            if (loader != null && modClass) {
                String ln = loader.getClass().getName();
                boolean known = false;
                for (String k : KNOWN_LOADERS) if (ln.startsWith(k)) known = true;
                if (!known && SEEN.add("loader|" + ln)) {
                    emit("{\"type\":\"loader\",\"loader\":" + q(ln) + ",\"class\":" + q(dotted) + "}");
                }
            }
            if (loader == null || bytes.length > 4_000_000) return null;
            boolean mixinHost = !modClass && (dotted.startsWith("net.minecraft.") || dotted.startsWith("com.mojang."));
            if (!modClass && !mixinHost) return null;
            if (mixinHost && !hasMixinHandlers(bytes)) return null;
            try {
                ClassReader cr = new ClassReader(bytes);
                ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
                boolean[] changed = {false};
                cr.accept(new ClassVisitor(Opcodes.ASM9, cw) {
                    @Override
                    public MethodVisitor visitMethod(int access, String m, String desc, String sig, String[] ex) {
                        MethodVisitor mv = super.visitMethod(access, m, desc, sig, ex);
                        String site;
                        if (modClass) {
                            site = dotted + "." + m;
                        } else {
                            Matcher mm = MIXIN.matcher(m);
                            if (!mm.matches() || mm.group(1).equals("fabric")) return mv;
                            site = "mixin:" + mm.group(1) + " in " + dotted;
                        }
                        return new MethodVisitor(Opcodes.ASM9, mv) {
                            @Override
                            public void visitMethodInsn(int op, String owner, String mn, String md, boolean itf) {
                                String key = owner + "." + mn + md;
                                String wrapper = CALLS.get(key);
                                if (wrapper == null && owner.startsWith("com/sun/jna/platform/win32/Crypt32")
                                        && mn.contains("Unprotect") && SEEN.add("dpapiref|" + site)) {
                                    emit("{\"type\":\"dpapi\",\"direct\":true,\"by\":" + q(site) + "}");
                                }
                                if (wrapper == null || op == Opcodes.INVOKESPECIAL) {
                                    super.visitMethodInsn(op, owner, mn, md, itf);
                                    return;
                                }
                                boolean withSite = !NO_SITE.contains(key);
                                if (withSite) super.visitLdcInsn(site);
                                super.visitMethodInsn(Opcodes.INVOKESTATIC, "de/antirat/sandbox/Observe", wrapper,
                                        DESC_OVERRIDE.getOrDefault(key, wrapperDesc(op, owner, md, withSite)), false);
                                changed[0] = true;
                            }
                        };
                    }
                }, 0);
                return changed[0] ? cw.toByteArray() : null;
            } catch (Throwable t) {
                if (SEEN.add("rewrite-error|" + name)) emit("{\"type\":\"error\",\"what\":" + q("rewrite " + dotted + ": " + t) + "}");
                return null;
            }
        }
    }

    private static final String[] MIXIN_PREFIXES = {"handler$", "redirect$", "modify$", "wrapOperation$", "wrapWithCondition$", "localvar$"};

    /** Cheap pre-check so the thousands of Minecraft classes without merged mixin handlers are not parsed. */
    static boolean hasMixinHandlers(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.ISO_8859_1);
        for (String p : MIXIN_PREFIXES) if (s.contains(p)) return true;
        return false;
    }

    static String loaderName(ClassLoader l) {
        return l == null ? "bootstrap" : l.getClass().getName();
    }

    // ---- time
    public static long millis() {
        return System.currentTimeMillis() + skewMs;
    }

    public static long nanos() {
        return System.nanoTime() + skewMs * 1_000_000L;
    }

    /** Returns the delay a mod really gets (ms) and records the skipped part. */
    static long cut(long ms, String kind, String site) {
        if (ms <= CAP) return Math.max(0, ms);
        if (ms >= REPORT_DELAY && SEEN.add("delay|" + kind + "|" + site + "|" + ms)) {
            emit("{\"type\":\"delay\",\"kind\":" + q(kind) + ",\"ms\":" + ms + ",\"by\":" + q(site) + "}");
        }
        skewMs += ms - CAP;
        return CAP;
    }

    public static void sleep(long ms, String site) throws InterruptedException {
        Thread.sleep(cut(ms, "sleep", site));
    }

    public static void sleep(long ms, int nanos, String site) throws InterruptedException {
        Thread.sleep(cut(ms, "sleep", site));
    }

    public static void sleep(Duration d, String site) throws InterruptedException {
        Thread.sleep(cut(d.toMillis(), "sleep", site));
    }

    public static void unitSleep(TimeUnit u, long d, String site) throws InterruptedException {
        Thread.sleep(cut(u.toMillis(d), "sleep", site));
    }

    static long cutUnit(long d, TimeUnit u, String kind, String site) {
        long ms = u.toMillis(d);
        return ms <= CAP ? d : u.convert(cut(ms, kind, site), TimeUnit.MILLISECONDS);
    }

    public static ScheduledFuture<?> schedule(ScheduledExecutorService s, Runnable r, long d, TimeUnit u, String site) {
        return s.schedule(r, cutUnit(d, u, "schedule", site), u);
    }

    public static <V> ScheduledFuture<V> schedule(ScheduledExecutorService s, Callable<V> c, long d, TimeUnit u, String site) {
        return s.schedule(c, cutUnit(d, u, "schedule", site), u);
    }

    public static ScheduledFuture<?> scheduleAtFixedRate(ScheduledExecutorService s, Runnable r, long d, long p, TimeUnit u, String site) {
        return s.scheduleAtFixedRate(r, cutUnit(d, u, "schedule", site), p, u);
    }

    public static ScheduledFuture<?> scheduleWithFixedDelay(ScheduledExecutorService s, Runnable r, long d, long p, TimeUnit u, String site) {
        return s.scheduleWithFixedDelay(r, cutUnit(d, u, "schedule", site), p, u);
    }

    public static void timer(java.util.Timer t, TimerTask task, long d, String site) {
        t.schedule(task, cut(d, "timer", site));
    }

    public static void timer(java.util.Timer t, TimerTask task, long d, long p, String site) {
        t.schedule(task, cut(d, "timer", site), p);
    }

    public static void timerFixed(java.util.Timer t, TimerTask task, long d, long p, String site) {
        t.scheduleAtFixedRate(task, cut(d, "timer", site), p);
    }

    public static Executor delayed(long d, TimeUnit u, String site) {
        return java.util.concurrent.CompletableFuture.delayedExecutor(cutUnit(d, u, "schedule", site), u);
    }

    public static Executor delayed(long d, TimeUnit u, Executor e, String site) {
        return java.util.concurrent.CompletableFuture.delayedExecutor(cutUnit(d, u, "schedule", site), u, e);
    }

    // ---- environment (Windows emulation for mods)
    static String winProp(String key) {
        if (!WINDOWS || key == null) return null;
        return switch (key) {
            case "os.name" -> "Windows 10";
            case "os.version" -> "10.0";
            case "user.home" -> WIN_HOME;
            case "user.name" -> "Player";
            default -> null;
        };
    }

    static String winEnv(String key) {
        if (!WINDOWS || key == null) return null;
        return switch (key.toUpperCase(java.util.Locale.ROOT)) {
            case "APPDATA" -> WIN_HOME + "/AppData/Roaming";
            case "LOCALAPPDATA" -> WIN_HOME + "/AppData/Local";
            case "USERPROFILE", "HOMEPATH" -> WIN_HOME;
            case "HOMEDRIVE", "SYSTEMDRIVE" -> "C:";
            case "USERNAME" -> "Player";
            case "COMPUTERNAME", "USERDOMAIN" -> "DESKTOP-7H2K9QX";
            case "OS" -> "Windows_NT";
            case "TEMP", "TMP" -> WIN_HOME + "/AppData/Local/Temp";
            case "PROGRAMFILES", "PROGRAMW6432" -> "C:\\Program Files";
            case "PROGRAMFILES(X86)" -> "C:\\Program Files (x86)";
            case "SYSTEMROOT", "WINDIR" -> "C:\\Windows";
            case "PROCESSOR_ARCHITECTURE" -> "AMD64";
            default -> null;
        };
    }

    public static String prop(String key, String site) {
        String w = winProp(key);
        if ("os.name".equals(key) && SEEN.add("osname|" + site)) emit("{\"type\":\"env\",\"what\":\"os.name\",\"by\":" + q(site) + "}");
        return w != null ? w : System.getProperty(key);
    }

    public static String prop(String key, String def, String site) {
        String w = winProp(key);
        return w != null ? w : System.getProperty(key, def);
    }

    public static String env(String key, String site) {
        String w = winEnv(key);
        if (w != null && SEEN.add("env|" + key + "|" + site)) {
            emit("{\"type\":\"env\",\"what\":" + q(key) + ",\"by\":" + q(site) + "}");
        }
        return w != null ? w : System.getenv(key);
    }

    public static Map<String, String> envMap(String site) {
        Map<String, String> m = new HashMap<>(System.getenv());
        if (WINDOWS) {
            for (String k : new String[]{"APPDATA", "LOCALAPPDATA", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "USERNAME",
                    "COMPUTERNAME", "OS", "TEMP", "TMP", "PROGRAMFILES", "PROGRAMFILES(X86)", "SYSTEMROOT", "PROCESSOR_ARCHITECTURE"}) {
                m.put(k, winEnv(k));
            }
        }
        return java.util.Collections.unmodifiableMap(m);
    }

    // ---- Windows DPAPI: unwraps the decoy AES key of our fake "Local State" files (marker "ARSB" + key)
    public static byte[] dpapi(byte[] blob, String site) {
        int at = -1;
        for (int i = 0; blob != null && i + 4 <= blob.length; i++) {
            if (blob[i] == 'A' && blob[i + 1] == 'R' && blob[i + 2] == 'S' && blob[i + 3] == 'B') {
                at = i + 4;
                break;
            }
        }
        if (SEEN.add("dpapi|" + site)) {
            emit("{\"type\":\"dpapi\",\"bytes\":" + (blob == null ? 0 : blob.length) + ",\"decoy\":" + (at >= 0) + ",\"by\":" + q(site) + "}");
        }
        if (at >= 0) return java.util.Arrays.copyOfRange(blob, at, blob.length);
        byte[] junk = new byte[32];
        new java.security.SecureRandom().nextBytes(junk);
        return junk;
    }

    public static byte[] dpapi(byte[] blob, int flags, String site) {
        return dpapi(blob, site);
    }

    public static byte[] dpapi(byte[] blob, byte[] entropy, int flags, Object prompt, String site) {
        return dpapi(blob, site);
    }

    // ---- programs (also attempts that fail, e.g. powershell.exe on Linux)
    static void execEvent(String cmd, String site) {
        emit("{\"type\":\"exec\",\"cmd\":" + q(cmd) + ",\"by\":" + q(site) + "}");
    }

    public static Process pbStart(ProcessBuilder pb, String site) throws IOException {
        execEvent(String.join(" ", pb.command()), site);
        return pb.start();
    }

    public static Process exec(Runtime r, String c, String site) throws IOException {
        execEvent(c, site);
        return r.exec(c);
    }

    public static Process exec(Runtime r, String c, String[] env, String site) throws IOException {
        execEvent(c, site);
        return r.exec(c, env);
    }

    public static Process exec(Runtime r, String c, String[] env, File dir, String site) throws IOException {
        execEvent(c, site);
        return r.exec(c, env, dir);
    }

    public static Process exec(Runtime r, String[] c, String site) throws IOException {
        execEvent(String.join(" ", c), site);
        return r.exec(c);
    }

    public static Process exec(Runtime r, String[] c, String[] env, String site) throws IOException {
        execEvent(String.join(" ", c), site);
        return r.exec(c, env);
    }

    public static Process exec(Runtime r, String[] c, String[] env, File dir, String site) throws IOException {
        execEvent(String.join(" ", c), site);
        return r.exec(c, env, dir);
    }

    // ---- file probes
    /** Windows-style path a stealer built on this Linux box ("...\\discord\\Local Storage\\leveldb\\"), as a real path. */
    static File alt(File f) {
        String p = f.getPath();
        if (!WINDOWS || p.indexOf('\\') < 0) return null;
        String n = p.replace('\\', '/').replaceAll("/{2,}", "/");
        return n.equals(p) ? null : new File(n);
    }

    static Path alt(Path p) {
        File a = alt(p.toFile());
        return a == null ? null : a.toPath();
    }

    static void probe(String op, String path, boolean found, String site) {
        if (path == null) return;
        String abs = path.startsWith("/") ? path : GAME + "/" + path;
        if (!(abs.startsWith(HOME) || abs.startsWith("/root") || abs.startsWith("/etc/") || INTERESTING.matcher(abs).find())) return;
        if (abs.startsWith(GAME + "/") && !abs.startsWith(GAME + "/mods") && !INTERESTING.matcher(abs.substring(GAME.length())).find()) return;
        if (!SEEN.add("probe|" + op + "|" + abs + "|" + site)) return;
        emit("{\"type\":\"probe\",\"op\":\"" + op + "\",\"path\":" + q(abs) + ",\"found\":" + found + ",\"by\":" + q(site) + "}");
    }

    public static boolean f_exists(File f, String site) {
        boolean r = f.exists();
        File a = r ? null : alt(f);
        if (a != null) r = a.exists();
        probe("exists", f.getPath(), r, site);
        return r;
    }

    public static boolean f_isDirectory(File f, String site) {
        boolean r = f.isDirectory();
        File a = r ? null : alt(f);
        if (a != null) r = a.isDirectory();
        probe("isDirectory", f.getPath(), r, site);
        return r;
    }

    public static boolean f_isFile(File f, String site) {
        boolean r = f.isFile();
        File a = r ? null : alt(f);
        if (a != null) r = a.isFile();
        probe("isFile", f.getPath(), r, site);
        return r;
    }

    public static boolean f_canRead(File f, String site) {
        boolean r = f.canRead();
        File a = r ? null : alt(f);
        if (a != null) r = a.canRead();
        probe("canRead", f.getPath(), r, site);
        return r;
    }

    public static String[] f_list(File f, String site) {
        String[] r = f.list();
        File a = r != null ? null : alt(f);
        if (a != null) r = a.list();
        probe("list", f.getPath(), r != null, site);
        return r;
    }

    public static File[] f_listFiles(File f, String site) {
        File[] r = f.listFiles();
        File a = r != null ? null : alt(f);
        if (a != null) r = a.listFiles();
        probe("list", f.getPath(), r != null, site);
        return r;
    }

    public static boolean p_exists(Path p, LinkOption[] o, String site) {
        boolean r = Files.exists(p, o);
        Path a = r ? null : alt(p);
        if (a != null) r = Files.exists(a, o);
        probe("exists", p.toString(), r, site);
        return r;
    }

    public static boolean p_isDirectory(Path p, LinkOption[] o, String site) {
        boolean r = Files.isDirectory(p, o);
        Path a = r ? null : alt(p);
        if (a != null) r = Files.isDirectory(a, o);
        probe("isDirectory", p.toString(), r, site);
        return r;
    }

    public static boolean p_isRegularFile(Path p, LinkOption[] o, String site) {
        boolean r = Files.isRegularFile(p, o);
        Path a = r ? null : alt(p);
        if (a != null) r = Files.isRegularFile(a, o);
        probe("isFile", p.toString(), r, site);
        return r;
    }

    public static boolean p_isReadable(Path p, String site) {
        boolean r = Files.isReadable(p);
        Path a = r ? null : alt(p);
        if (a != null) r = Files.isReadable(a);
        probe("canRead", p.toString(), r, site);
        return r;
    }

    /** The path to really open: the original, or its normalised Windows form when only that exists. */
    static Path real(Path p) {
        if (Files.exists(p)) return p;
        Path a = alt(p);
        return a != null && Files.exists(a) ? a : p;
    }

    public static byte[] p_readAllBytes(Path p, String site) throws IOException {
        Path r = real(p);
        probe("read", p.toString(), Files.exists(r), site);
        return Files.readAllBytes(r);
    }

    public static String p_readString(Path p, String site) throws IOException {
        Path r = real(p);
        probe("read", p.toString(), Files.exists(r), site);
        return Files.readString(r);
    }

    public static List<String> p_readAllLines(Path p, String site) throws IOException {
        Path r = real(p);
        probe("read", p.toString(), Files.exists(r), site);
        return Files.readAllLines(r);
    }

    public static java.io.InputStream p_newInputStream(Path p, OpenOption[] o, String site) throws IOException {
        Path r = real(p);
        probe("read", p.toString(), Files.exists(r), site);
        return Files.newInputStream(r, o);
    }

    public static java.util.stream.Stream<Path> p_list(Path p, String site) throws IOException {
        Path r = Files.isDirectory(p) ? p : real(p);
        probe("list", p.toString(), Files.isDirectory(r), site);
        return Files.list(r);
    }

    public static java.util.stream.Stream<Path> p_walk(Path p, java.nio.file.FileVisitOption[] o, String site) throws IOException {
        Path r = Files.isDirectory(p) ? p : real(p);
        probe("list", p.toString(), Files.isDirectory(r), site);
        return Files.walk(r, o);
    }

    public static java.nio.file.DirectoryStream<Path> p_newDirectoryStream(Path p, String site) throws IOException {
        Path r = Files.isDirectory(p) ? p : real(p);
        probe("list", p.toString(), Files.isDirectory(r), site);
        return Files.newDirectoryStream(r);
    }

    // ---------------------------------------------------------------------------------- output
    static void emit(String json) {
        emitAt(System.currentTimeMillis(), json);
    }

    /** Adds time (ms since start), sequence number and the chained HMAC, then appends the line. */
    static synchronized void emitAt(long epochMs, String json) {
        if (out == null) return;
        String core = json.substring(0, json.length() - 1) + ",\"t\":" + Math.max(0, epochMs - T0) + ",\"n\":" + (seq++);
        String line;
        if (mac != null) {
            mac.update(prev.getBytes(StandardCharsets.UTF_8));
            byte[] h = mac.doFinal(core.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(32);
            for (int i = 0; i < 16; i++) hex.append(String.format("%02x", h[i]));
            prev = hex.toString();
            line = core + ",\"h\":\"" + prev + "\"}";
        } else {
            line = core + "}";
        }
        try {
            out.write(line);
            out.newLine();
            out.flush();
        } catch (IOException ignored) {
        }
    }

    static String q(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder(s.length() + 2).append('"');
        for (int i = 0; i < s.length() && i < 2000; i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> {
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
                }
            }
        }
        return b.append('"').toString();
    }
}
