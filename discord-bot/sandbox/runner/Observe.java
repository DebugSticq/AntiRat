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
    static final String WIN_USER = System.getProperty("antirat.sb.winuser", "Player");
    static final String COMPUTER = System.getProperty("antirat.sb.computer", "DESKTOP-7H2K9QX");
    static final Path SKEW_FILE = Path.of(System.getProperty("antirat.sb.skewfile", "/sb/out/skew"));
    /** What the clipboard holds for mods: a crypto address. A clipper replaces it with its own. */
    static volatile String clip = System.getProperty("antirat.sb.clip", "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh");
    static final String WIN_MC = WIN_HOME + "\\AppData\\Roaming\\.minecraft";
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
            rs.enable("jdk.ThreadStart").withStackTrace();
            rs.enable("jdk.ThreadCPULoad").withPeriod(Duration.ofSeconds(2));
            rs.enable("jdk.NativeLibraryLoad").withStackTrace(); // JDK 22+; ignored by older runtimes
            rs.onEvent("jdk.ThreadStart", Observe::threadStart);
            rs.onEvent("jdk.ThreadCPULoad", Observe::threadCpu);
            rs.onEvent("jdk.NativeLibraryLoad", Observe::nativeLoad);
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

    /** Threads a mod started: java thread id -> [name, by]. */
    static final Map<Long, String[]> MOD_THREADS = new java.util.concurrent.ConcurrentHashMap<>();
    static final Map<Long, Integer> BUSY = new java.util.concurrent.ConcurrentHashMap<>();
    static final Map<Long, double[]> LOAD = new java.util.concurrent.ConcurrentHashMap<>();
    static final int REAL_CORES = Runtime.getRuntime().availableProcessors();

    /** The mod that started a thread itself (directly or through an executor) - not JDK threads (AWT, HTTP client)
     *  that merely happen to start while mod code is on the stack. */
    static String threadStarter(RecordedStackTrace st) {
        if (st == null) return "";
        for (RecordedFrame f : st.getFrames()) {
            if (f.getMethod() == null || f.getMethod().getType() == null) continue;
            String cls = f.getMethod().getType().getName();
            if (cls.startsWith("java.lang.Thread") || cls.startsWith("java.util.concurrent.") || cls.startsWith("java.util.Timer")
                    || cls.startsWith("java.lang.VirtualThread") || cls.startsWith("jdk.internal.misc.")) continue;
            String found = attribute(cls, f.getMethod().getName());
            return found == null ? "" : found;
        }
        return "";
    }

    private static void threadStart(RecordedEvent e) {
        String by = threadStarter(e.getStackTrace());
        if (by.isEmpty()) return;
        jdk.jfr.consumer.RecordedThread t = e.getThread("thread");
        if (t == null) return;
        String name = t.getJavaName() == null ? "" : t.getJavaName();
        MOD_THREADS.put(t.getJavaThreadId(), new String[]{name, by});
        if (MOD_THREADS.size() < 500 && SEEN.add("thread|" + name.replaceAll("\\d+", "#") + "|" + by)) {
            emitAt(e.getStartTime().toEpochMilli(), "{\"type\":\"thread\",\"name\":" + q(name) + ",\"by\":" + q(by) + "}");
        }
    }

    /** A mod thread that keeps a CPU core busy (crypto miners): reported after 10, 30 and 60 busy seconds. */
    private static void threadCpu(RecordedEvent e) {
        jdk.jfr.consumer.RecordedThread t = e.getThread("eventThread");
        if (t == null) return;
        String[] info = MOD_THREADS.get(t.getJavaThreadId());
        if (info == null) return;
        double core = (e.getFloat("user") + e.getFloat("system")) * REAL_CORES; // share of one core
        // a sample every 10 s (average of five 2 s readings) for the dashboard's CPU curves
        double[] acc = LOAD.computeIfAbsent(t.getJavaThreadId(), k -> new double[2]);
        acc[0] += core;
        if (++acc[1] >= 5) {
            long avg = Math.round(acc[0] / acc[1] * 100);
            acc[0] = 0;
            acc[1] = 0;
            if (avg >= 3) {
                emitAt(e.getStartTime().toEpochMilli(), "{\"type\":\"tload\",\"thread\":" + q(info[0]) + ",\"load\":" + avg
                        + ",\"by\":" + q(info[1]) + "}");
            }
        }
        if (core < 0.6) return;
        int busy = BUSY.merge(t.getJavaThreadId(), 2, Integer::sum);
        if (busy == 10 || busy == 30 || busy == 60) {
            emitAt(e.getStartTime().toEpochMilli(), "{\"type\":\"cpu\",\"thread\":" + q(info[0]) + ",\"seconds\":" + busy
                    + ",\"load\":" + Math.round(core * 100) + ",\"by\":" + q(info[1]) + "}");
        }
    }

    private static void nativeLoad(RecordedEvent e) {
        String by = mod(e.getStackTrace());
        if (by.isEmpty()) return;
        String name = e.hasField("name") ? e.getString("name") : "";
        if (!SEEN.add("native|" + name + "|" + by)) return;
        emitAt(e.getStartTime().toEpochMilli(), "{\"type\":\"native\",\"lib\":" + q(winPaths(name)) + ",\"ok\":"
                + (!e.hasField("success") || e.getBoolean("success")) + ",\"by\":" + q(by) + "}");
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
    static final Set<String> NO_SITE = Set.of("java/lang/System.currentTimeMillis()J", "java/lang/System.nanoTime()J",
            "java/time/Instant.now()Ljava/time/Instant;", "java/time/LocalDate.now()Ljava/time/LocalDate;",
            "java/time/LocalDateTime.now()Ljava/time/LocalDateTime;", "java/time/LocalTime.now()Ljava/time/LocalTime;",
            "java/time/ZonedDateTime.now()Ljava/time/ZonedDateTime;", "java/time/OffsetDateTime.now()Ljava/time/OffsetDateTime;",
            "java/util/Calendar.getInstance()Ljava/util/Calendar;", "java/time/Clock.systemDefaultZone()Ljava/time/Clock;",
            "java/time/Clock.systemUTC()Ljava/time/Clock;");
    /** Wrappers whose parameter types differ from the call (classes the observer cannot reference, e.g. JNA's). */
    static final Map<String, String> DESC_OVERRIDE = new HashMap<>();

    static {
        // time
        CALLS.put("java/lang/System.currentTimeMillis()J", "millis");
        CALLS.put("java/time/Instant.now()Ljava/time/Instant;", "instantNow");
        CALLS.put("java/time/LocalDate.now()Ljava/time/LocalDate;", "localDateNow");
        CALLS.put("java/time/LocalDateTime.now()Ljava/time/LocalDateTime;", "localDateTimeNow");
        CALLS.put("java/time/LocalTime.now()Ljava/time/LocalTime;", "localTimeNow");
        CALLS.put("java/time/ZonedDateTime.now()Ljava/time/ZonedDateTime;", "zonedNow");
        CALLS.put("java/time/OffsetDateTime.now()Ljava/time/OffsetDateTime;", "offsetNow");
        CALLS.put("java/util/Calendar.getInstance()Ljava/util/Calendar;", "calendarNow");
        CALLS.put("java/time/Clock.systemDefaultZone()Ljava/time/Clock;", "clockDefault");
        CALLS.put("java/time/Clock.systemUTC()Ljava/time/Clock;", "clockUtc");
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
        // sandbox traces: JVM arguments, system properties, process list
        CALLS.put("java/lang/management/RuntimeMXBean.getInputArguments()Ljava/util/List;", "inputArgs");
        CALLS.put("java/lang/System.getProperties()Ljava/util/Properties;", "props");
        CALLS.put("java/lang/ProcessHandle.allProcesses()Ljava/util/stream/Stream;", "allProcesses");
        CALLS.put("java/lang/ProcessHandle.parent()Ljava/util/Optional;", "parentProcess");
        CALLS.put("java/lang/ProcessHandle$Info.command()Ljava/util/Optional;", "infoCommand");
        CALLS.put("java/lang/ProcessHandle$Info.commandLine()Ljava/util/Optional;", "infoCommandLine");
        CALLS.put("java/lang/ProcessHandle$Info.arguments()Ljava/util/Optional;", "infoArguments");
        // hardware: CPU cores, GPU strings (llvmpipe gives a VM away), OSHI hardware info
        CALLS.put("java/lang/Runtime.availableProcessors()I", "cores");
        for (String gl : new String[]{"org/lwjgl/opengl/GL11", "org/lwjgl/opengl/GL11C"}) {
            CALLS.put(gl + ".glGetString(I)Ljava/lang/String;", "glString");
        }
        for (String m : new String[]{"getRenderer", "getVendor", "getOpenGLVersion"}) {
            CALLS.put("com/mojang/blaze3d/platform/GlUtil." + m + "()Ljava/lang/String;", "gl_" + m);
        }
        String obj = "(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/String;";
        for (String[] o : new String[][]{
                {"oshi/hardware/CentralProcessor$ProcessorIdentifier.getName", "oshiCpu"},
                {"oshi/hardware/ComputerSystem.getManufacturer", "oshiMaker"},
                {"oshi/hardware/ComputerSystem.getModel", "oshiModel"},
                {"oshi/hardware/Baseboard.getManufacturer", "oshiMaker"},
                {"oshi/hardware/Baseboard.getModel", "oshiModel"},
                {"oshi/hardware/GraphicsCard.getName", "oshiGpu"},
                {"oshi/hardware/GraphicsCard.getVendor", "oshiGpuVendor"},
                {"oshi/software/os/OperatingSystem.getFamily", "oshiOs"},
                {"oshi/software/os/OperatingSystem.getManufacturer", "oshiOsMaker"}}) {
            CALLS.put(o[0] + "()Ljava/lang/String;", o[1]);
            DESC_OVERRIDE.put(o[0] + "()Ljava/lang/String;", obj);
        }
        // clipboard (crypto clippers): reads see a wallet address, writes are recorded
        CALLS.put("java/awt/Toolkit.getSystemClipboard()Ljava/awt/datatransfer/Clipboard;", "systemClipboard");
        CALLS.put("org/lwjgl/glfw/GLFW.glfwGetClipboardString(J)Ljava/lang/String;", "glfwGetClipboard");
        CALLS.put("org/lwjgl/glfw/GLFW.glfwSetClipboardString(JLjava/lang/CharSequence;)V", "glfwSetClipboard");
        CALLS.put("org/lwjgl/glfw/GLFW.glfwSetClipboardString(JLjava/nio/ByteBuffer;)V", "glfwSetClipboard");
        CALLS.put("net/minecraft/client/KeyboardHandler.getClipboard()Ljava/lang/String;", "mcGetClipboard");
        DESC_OVERRIDE.put("net/minecraft/client/KeyboardHandler.getClipboard()Ljava/lang/String;", obj);
        CALLS.put("net/minecraft/client/KeyboardHandler.setClipboard(Ljava/lang/String;)V", "mcSetClipboard");
        DESC_OVERRIDE.put("net/minecraft/client/KeyboardHandler.setClipboard(Ljava/lang/String;)V",
                "(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/String;)V");
        // anti-analysis checks (recorded and answered like a gaming PC would)
        CALLS.put("java/net/NetworkInterface.getHardwareAddress()[B", "mac");
        CALLS.put("java/net/InetAddress.getLocalHost()Ljava/net/InetAddress;", "localHost");
        CALLS.put("java/awt/MouseInfo.getPointerInfo()Ljava/awt/PointerInfo;", "pointer");
        CALLS.put("java/awt/Toolkit.getScreenSize()Ljava/awt/Dimension;", "screenSize");
        for (String m : new String[]{"getTotalMemorySize", "getTotalPhysicalMemorySize"}) {
            CALLS.put("com/sun/management/OperatingSystemMXBean." + m + "()J", "totalMemory");
        }
        CALLS.put("java/io/File.getTotalSpace()J", "totalSpace");
        CALLS.put("java/io/File.getFreeSpace()J", "freeSpace");
        CALLS.put("java/io/File.getUsableSpace()J", "freeSpace");
        // reflection lookups (which hidden methods/fields a mod reaches for); invoke/get stay untouched (caller-sensitive)
        CALLS.put("java/lang/Class.getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;", "rDeclaredMethod");
        CALLS.put("java/lang/Class.getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;", "rMethod");
        CALLS.put("java/lang/Class.getDeclaredField(Ljava/lang/String;)Ljava/lang/reflect/Field;", "rDeclaredField");
        CALLS.put("java/lang/Class.getField(Ljava/lang/String;)Ljava/lang/reflect/Field;", "rField");
        String lk = "java/lang/invoke/MethodHandles$Lookup.";
        for (String m : new String[]{"findVirtual", "findStatic"}) {
            CALLS.put(lk + m + "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;", "l_" + m);
        }
        for (String m : new String[]{"findGetter", "findStaticGetter", "findSetter"}) {
            CALLS.put(lk + m + "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;", "l_" + m);
        }
        CALLS.put(lk + "findVarHandle(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;", "l_findVarHandle");
        // strings built or decoded at runtime (hidden URLs, webhooks, tokens)
        CALLS.put("java/lang/StringBuilder.toString()Ljava/lang/String;", "sbString");
        CALLS.put("java/lang/StringBuffer.toString()Ljava/lang/String;", "sbufString");
        CALLS.put("java/util/Base64$Decoder.decode(Ljava/lang/String;)[B", "b64String");
        CALLS.put("java/util/Base64$Decoder.decode([B)[B", "b64Bytes");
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
                        boolean returnsString = desc.endsWith(")Ljava/lang/String;");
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
                                String capability = owner.equals("net/minecraft/client/Screenshot") ? "screenshot"
                                        : owner.equals("java/awt/Robot") && mn.equals("createScreenCapture") ? "screenshot"
                                        : mn.equals("glReadPixels") && owner.startsWith("org/lwjgl/opengl/") ? "screen pixels"
                                        : owner.startsWith("com/github/sarxos/webcam") ? "webcam"
                                        : capability(owner, mn);
                                if (capability != null && SEEN.add("cap|" + capability + "|" + site)) {
                                    emit("{\"type\":\"capability\",\"what\":" + q(capability) + ",\"by\":" + q(site) + "}");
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

                            @Override
                            public void visitInvokeDynamicInsn(String n, String d, org.objectweb.asm.Handle bsm, Object... args) {
                                super.visitInvokeDynamicInsn(n, d, bsm, args);
                                // "a" + b compiled by Java 9+ (StringConcatFactory): check the result like StringBuilder's
                                if (modClass && bsm.getOwner().equals("java/lang/invoke/StringConcatFactory")
                                        && d.endsWith(")Ljava/lang/String;")) {
                                    super.visitInsn(Opcodes.DUP);
                                    super.visitLdcInsn(site);
                                    super.visitMethodInsn(Opcodes.INVOKESTATIC, "de/antirat/sandbox/Observe", "concatenated",
                                            "(Ljava/lang/String;Ljava/lang/String;)V", false);
                                    changed[0] = true;
                                }
                            }

                            @Override
                            public void visitInsn(int op) {
                                // every String a mod method returns is checked for hidden URLs/webhooks/tokens
                                // (decryption helpers return what they decrypted)
                                if (op == Opcodes.ARETURN && returnsString && modClass) {
                                    super.visitInsn(Opcodes.DUP);
                                    super.visitLdcInsn(site);
                                    super.visitMethodInsn(Opcodes.INVOKESTATIC, "de/antirat/sandbox/Observe", "returned",
                                            "(Ljava/lang/String;Ljava/lang/String;)V", false);
                                    changed[0] = true;
                                }
                                super.visitInsn(op);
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
    /** Second-run variant: the whole clock runs N days ahead (rats with a date trigger). */
    static final long CLOCK_OFFSET = Long.getLong("antirat.sb.clockdays", 0L) * 86_400_000L;

    public static long millis() {
        return System.currentTimeMillis() + skewMs + CLOCK_OFFSET;
    }

    // the java.time / Calendar clocks follow the same (skewed, offset) time as currentTimeMillis
    public static java.time.Instant instantNow() { return java.time.Instant.ofEpochMilli(millis()); }
    public static java.time.LocalDate localDateNow() { return java.time.LocalDate.ofInstant(instantNow(), java.time.ZoneId.systemDefault()); }
    public static java.time.LocalDateTime localDateTimeNow() { return java.time.LocalDateTime.ofInstant(instantNow(), java.time.ZoneId.systemDefault()); }
    public static java.time.LocalTime localTimeNow() { return java.time.LocalTime.ofInstant(instantNow(), java.time.ZoneId.systemDefault()); }
    public static java.time.ZonedDateTime zonedNow() { return java.time.ZonedDateTime.ofInstant(instantNow(), java.time.ZoneId.systemDefault()); }
    public static java.time.OffsetDateTime offsetNow() { return java.time.OffsetDateTime.ofInstant(instantNow(), java.time.ZoneId.systemDefault()); }
    static java.time.Clock clockOffset(java.time.Clock c) {
        return java.time.Clock.offset(c, java.time.Duration.ofMillis(skewMs + CLOCK_OFFSET));
    }
    public static java.time.Clock clockDefault() { return clockOffset(java.time.Clock.systemDefaultZone()); }
    public static java.time.Clock clockUtc() { return clockOffset(java.time.Clock.systemUTC()); }
    public static java.util.Calendar calendarNow() {
        java.util.Calendar c = java.util.Calendar.getInstance();
        c.setTimeInMillis(millis());
        return c;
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
        try { // the sinkhole uses it for the Date header, so "compare with server time" checks see the same jump
            Files.writeString(SKEW_FILE, Long.toString(skewMs));
        } catch (Exception ignored) {
        }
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
            case "os.arch" -> "amd64";
            case "user.home" -> WIN_HOME;
            case "user.name" -> WIN_USER;
            case "user.dir" -> WIN_MC;
            case "java.home" -> "C:\\Program Files\\Java\\jdk-21";
            case "java.io.tmpdir" -> WIN_HOME + "\\AppData\\Local\\Temp\\";
            case "sun.desktop" -> "windows";
            case "sun.java.command", "java.class.path", "java.library.path", "jdk.module.path" -> winPaths(System.getProperty(key));
            default -> null;
        };
    }

    static String winEnv(String key) {
        if (!WINDOWS || key == null) return null;
        return switch (key.toUpperCase(java.util.Locale.ROOT)) {
            case "APPDATA" -> WIN_HOME + "\\AppData\\Roaming";
            case "LOCALAPPDATA" -> WIN_HOME + "\\AppData\\Local";
            case "USERPROFILE" -> WIN_HOME;
            case "HOMEPATH" -> WIN_HOME.substring(2);
            case "HOMEDRIVE", "SYSTEMDRIVE" -> "C:";
            case "USERNAME" -> WIN_USER;
            case "COMPUTERNAME", "USERDOMAIN", "LOGONSERVER" -> COMPUTER;
            case "OS" -> "Windows_NT";
            case "NUMBER_OF_PROCESSORS" -> "16";
            case "PROCESSOR_IDENTIFIER" -> "AMD64 Family 25 Model 33 Stepping 0, AuthenticAMD";
            case "PUBLIC" -> "C:\\Users\\Public";
            case "ALLUSERSPROFILE", "PROGRAMDATA" -> "C:\\ProgramData";
            case "TEMP", "TMP" -> WIN_HOME + "\\AppData\\Local\\Temp";
            case "PROGRAMFILES", "PROGRAMW6432" -> "C:\\Program Files";
            case "PROGRAMFILES(X86)" -> "C:\\Program Files (x86)";
            case "SYSTEMROOT", "WINDIR" -> "C:\\Windows";
            case "PROCESSOR_ARCHITECTURE" -> "AMD64";
            default -> null;
        };
    }

    static boolean hiddenProp(String key) {
        return key != null && (key.startsWith("antirat.") || key.startsWith("fabric.debug."));
    }

    public static String prop(String key, String site) {
        if (hiddenProp(key)) return null;
        String w = winProp(key);
        if ("os.name".equals(key) && SEEN.add("osname|" + site)) emit("{\"type\":\"env\",\"what\":\"os.name\",\"by\":" + q(site) + "}");
        return w != null ? w : System.getProperty(key);
    }

    public static String prop(String key, String def, String site) {
        if (hiddenProp(key)) return def;
        String w = winProp(key);
        return w != null ? w : System.getProperty(key, def);
    }

    public static String env(String key, String site) {
        String w = winEnv(key);
        if (w != null && SEEN.add("env|" + key + "|" + site)) {
            emit("{\"type\":\"env\",\"what\":" + q(key) + ",\"by\":" + q(site) + "}");
        }
        if (WINDOWS) {
            // on "Windows" the Linux variables (DISPLAY, XDG_*, HOME, ...) do not exist - single lookups included
            if (w != null || key == null) return w;
            String k = key.toUpperCase(java.util.Locale.ROOT);
            if (k.equals("PATH")) return WIN_PATH;
            if (k.equals("PATHEXT")) return WIN_PATHEXT;
            return null;
        }
        return System.getenv(key);
    }

    static final String WIN_PATH = "C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem;C:\\Program Files\\Java\\jdk-21\\bin";
    static final String WIN_PATHEXT = ".COM;.EXE;.BAT;.CMD;.VBS;.JS;.MSC";

    public static Map<String, String> envMap(String site) {
        Map<String, String> m = new HashMap<>(System.getenv());
        if (WINDOWS) {
            // a Windows environment: drop the Linux variables (DISPLAY, XDG_*, LIBGL_*, ...) that give the box away
            m.clear();
            for (String k : new String[]{"APPDATA", "LOCALAPPDATA", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "USERNAME",
                    "COMPUTERNAME", "USERDOMAIN", "LOGONSERVER", "OS", "TEMP", "TMP", "PROGRAMFILES", "PROGRAMFILES(X86)",
                    "SYSTEMROOT", "WINDIR", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "PROCESSOR_IDENTIFIER",
                    "PUBLIC", "ALLUSERSPROFILE", "PROGRAMDATA"}) {
                m.put(k, winEnv(k));
            }
            m.put("Path", WIN_PATH);
            m.put("PATHEXT", WIN_PATHEXT);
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

    // ---- sandbox traces
    /** Linux paths of the sandbox rewritten to what they would be on a Windows PC with the official launcher. */
    static String winPaths(String v) {
        if (v == null || !WINDOWS) return v;
        StringBuilder out = new StringBuilder();
        for (String part : v.split(":", -1)) {
            if (part.contains("observe.jar")) continue;
            if (out.length() > 0) out.append(';');
            out.append(winPath(part));
        }
        return out.toString();
    }

    /** A JVM argument as on Windows: only paths change ("-XX:+UseG1GC" keeps its colon, "-Dx=/a:/b" becomes "-Dx=C:\\a;C:\\b"). */
    static String winArg(String a) {
        if (a == null || !WINDOWS || a.indexOf('/') < 0) return a;
        int eq = a.indexOf('=');
        return a.startsWith("-") && eq > 0 ? a.substring(0, eq + 1) + winPaths(a.substring(eq + 1)) : winPaths(a);
    }

    static String winPath(String p) {
        String r = p.replace(GAME, WIN_MC).replace("/opt/mc/libraries", WIN_MC + "/libraries")
                .replace("/opt/mc/assets", WIN_MC + "/assets").replace("/opt/mc/extra-mods", WIN_MC + "/mods")
                .replace("/opt/mc", WIN_MC + "/versions").replace("/opt/java/openjdk", "C:/Program Files/Java/jdk-21")
                .replace("/opt/sb", WIN_MC);
        return r.indexOf('/') >= 0 && r.startsWith("C:") ? r.replace('/', '\\') : r;
    }

    static boolean ourArg(String a) {
        return a.startsWith("-javaagent:") || a.startsWith("-Dantirat.") || a.startsWith("-Dfabric.debug.")
                || a.startsWith("-Djava.security.properties") || a.contains("/sb/") || a.contains("observe.jar")
                || a.startsWith("-XX:TieredStopAtLevel") || a.equals("-XX:-UsePerfData") || a.startsWith("-XX:AOTCache");
    }

    public static List<String> inputArgs(java.lang.management.RuntimeMXBean b, String site) {
        if (SEEN.add("jvmargs|" + site)) emit("{\"type\":\"env\",\"what\":\"JVM arguments\",\"by\":" + q(site) + "}");
        List<String> out = new java.util.ArrayList<>();
        for (String a : b.getInputArguments()) if (!ourArg(a)) out.add(winArg(a));
        return java.util.Collections.unmodifiableList(out);
    }

    public static java.util.Properties props(String site) {
        java.util.Properties p = new java.util.Properties();
        for (String k : System.getProperties().stringPropertyNames()) {
            if (hiddenProp(k)) continue;
            String w = winProp(k);
            p.setProperty(k, w != null ? w : System.getProperty(k, ""));
        }
        return p;
    }

    static final Pattern SANDBOX_PROC = Pattern.compile("(?i)(xvfb|python|launch\\.py|glxinfo|xdotool|/sb/|observe|server\\.jar|mcserver|bundlerRepoDir|--nogui)");

    static boolean visibleProcess(ProcessHandle h) {
        String c = h.info().commandLine().orElse(h.info().command().orElse(""));
        return !SANDBOX_PROC.matcher(c).find();
    }

    public static java.util.stream.Stream<ProcessHandle> allProcesses(String site) {
        if (SEEN.add("procs|" + site)) emit("{\"type\":\"env\",\"what\":\"process list\",\"by\":" + q(site) + "}");
        return ProcessHandle.allProcesses().filter(Observe::visibleProcess);
    }

    public static java.util.Optional<ProcessHandle> parentProcess(ProcessHandle h, String site) {
        java.util.Optional<ProcessHandle> p = h.parent();
        return p.isPresent() && !visibleProcess(p.get()) ? java.util.Optional.empty() : p;
    }

    public static java.util.Optional<String> infoCommand(ProcessHandle.Info i, String site) {
        return i.command().map(c -> c.contains("/java") ? "C:\\Program Files\\Java\\jdk-21\\bin\\javaw.exe" : winPath(c));
    }

    public static java.util.Optional<String> infoCommandLine(ProcessHandle.Info i, String site) {
        return i.commandLine().map(c -> {
            StringBuilder b = new StringBuilder();
            for (String a : c.split(" ")) {
                if (ourArg(a)) continue;
                if (b.length() > 0) b.append(' ');
                b.append(a.endsWith("/java") ? "C:\\Program Files\\Java\\jdk-21\\bin\\javaw.exe" : winArg(a));
            }
            return b.toString();
        });
    }

    public static java.util.Optional<String[]> infoArguments(ProcessHandle.Info i, String site) {
        return i.arguments().map(args -> java.util.Arrays.stream(args).filter(a -> !ourArg(a)).map(Observe::winArg)
                .toArray(String[]::new));
    }

    /** Code that is unusual for a mod, found while rewriting it (present, not necessarily run). */
    static String capability(String owner, String mn) {
        if ((owner.equals("java/lang/System") || owner.equals("java/lang/Runtime")) && (mn.equals("load") || mn.equals("loadLibrary"))) return "native library loading";
        if (owner.equals("com/sun/jna/Native") && (mn.equals("load") || mn.equals("loadLibrary") || mn.equals("register"))) return "native library loading";
        if (owner.equals("com/sun/tools/attach/VirtualMachine") && (mn.equals("attach") || mn.startsWith("loadAgent"))) return "attaching to other Java processes";
        if (owner.equals("java/lang/instrument/Instrumentation") && (mn.equals("redefineClasses") || mn.equals("retransformClasses") || mn.equals("addTransformer"))) return "rewriting loaded classes";
        if ((owner.equals("sun/misc/Unsafe") || owner.equals("jdk/internal/misc/Unsafe")) && mn.startsWith("define")) return "defining classes through Unsafe";
        if (owner.equals("java/lang/invoke/MethodHandles$Lookup") && (mn.equals("defineHiddenClass") || mn.equals("defineClass"))) return "defining hidden classes";
        if (owner.equals("java/lang/System") && (mn.equals("setSecurityManager") || mn.equals("setOut") || mn.equals("setErr"))) return "replacing system streams";
        return null;
    }

    /** An anti-analysis / environment check (weight is applied in the report). */
    static void check(String what, String site) {
        if (site != null && SEEN.add("check|" + what + "|" + site)) {
            emit("{\"type\":\"check\",\"what\":" + q(what) + ",\"by\":" + q(site) + "}");
        }
    }

    /** Which VM/container check a file path belongs to (null = an ordinary file). */
    static String vmFile(String p) {
        if (p == null) return null;
        if (hiddenFile(p)) return "container files";
        if (p.matches("/proc/(1|self)/cgroup")) return "container files";
        if (p.startsWith("/sys/class/dmi/")) return "hardware vendor (DMI)";
        if (p.equals("/proc/version") || p.equals("/proc/cpuinfo")) return "kernel / CPU info";
        if (discordPipe(p)) return "Discord running";
        return null;
    }

    static void vmProbe(String p, String site) {
        String w = vmFile(p);
        if (w != null) check(w, site);
    }

    public static byte[] mac(java.net.NetworkInterface n, String site) throws java.net.SocketException {
        check("MAC address", site);
        return n.getHardwareAddress();
    }

    public static java.net.InetAddress localHost(String site) throws java.net.UnknownHostException {
        check("computer name", site);
        return java.net.InetAddress.getLocalHost();
    }

    public static java.awt.PointerInfo pointer(String site) {
        check("mouse position", site);
        return java.awt.MouseInfo.getPointerInfo();
    }

    public static java.awt.Dimension screenSize(java.awt.Toolkit t, String site) {
        check("screen size", site);
        return t.getScreenSize();
    }

    static final long FAKE_RAM = 34_359_738_368L, FAKE_DISK = 1_000_204_886_016L, FAKE_FREE = 412_316_860_416L;

    public static long totalMemory(com.sun.management.OperatingSystemMXBean b, String site) {
        check("memory size", site);
        return WINDOWS ? FAKE_RAM : b.getTotalMemorySize(); // a 3 GB container is a classic VM tell
    }

    public static long totalSpace(File f, String site) {
        check("disk size", site);
        return WINDOWS ? FAKE_DISK : f.getTotalSpace();
    }

    public static long freeSpace(File f, String site) {
        check("disk size", site);
        return WINDOWS ? FAKE_FREE : f.getUsableSpace();
    }

    // ---- runtime strings
    static final Pattern URL_RX = Pattern.compile("(?i)\\b(?:https?|wss?|ftp)://[^\\s\"'<>\\\\]{4,300}");
    static final Pattern TELEGRAM_RX = Pattern.compile("\\b\\d{8,10}:[A-Za-z0-9_-]{35}\\b");
    static final Pattern IP_PORT_RX = Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}:\\d{2,5}\\b");
    static final java.util.concurrent.atomic.AtomicInteger DECODED = new java.util.concurrent.atomic.AtomicInteger();

    /** Looks for URLs, Telegram bot tokens and ip:port in a string the mod produced at runtime. Cheap pre-checks first:
     *  this runs for every StringBuilder.toString() of a mod. */
    static void inspect(String s, String how, String site) {
        if (s == null || site == null || s.length() < 10 || s.length() > 100_000 || DECODED.get() > 400) return;
        boolean url = s.indexOf("://") > 0, colon = s.indexOf(':') > 0;
        if (!url && !colon) return;
        try {
            if (url) {
                Matcher m = URL_RX.matcher(s);
                while (m.find()) decoded(m.group(), "url", how, site);
            }
            if (colon) {
                Matcher m = TELEGRAM_RX.matcher(s);
                while (m.find()) decoded(m.group(), "telegram", how, site);
                m = IP_PORT_RX.matcher(s);
                while (m.find()) decoded(m.group(), "ip", how, site);
            }
        } catch (Throwable ignored) {
        }
    }

    static void decoded(String value, String kind, String how, String site) {
        if (value.startsWith("http://www.w3.org/") || value.startsWith("http://ns.adobe.com/")) return;
        if (SEEN.add("decoded|" + value) && DECODED.incrementAndGet() <= 400) {
            emit("{\"type\":\"decoded\",\"value\":" + q(value) + ",\"kind\":\"" + kind + "\",\"how\":\"" + how
                    + "\",\"by\":" + q(site) + "}");
        }
    }

    public static void returned(String s, String site) { inspect(s, "method result", site); }

    public static void concatenated(String s, String site) { inspect(s, "built string", site); }

    public static String sbString(StringBuilder sb, String site) {
        String s = sb.toString();
        inspect(s, "built string", site);
        return s;
    }

    public static String sbufString(StringBuffer sb, String site) {
        String s = sb.toString();
        inspect(s, "built string", site);
        return s;
    }

    public static byte[] b64String(java.util.Base64.Decoder d, String in, String site) {
        byte[] out = d.decode(in);
        inspect(new String(out, StandardCharsets.ISO_8859_1), "base64", site);
        return out;
    }

    public static byte[] b64Bytes(java.util.Base64.Decoder d, byte[] in, String site) {
        byte[] out = d.decode(in);
        inspect(new String(out, StandardCharsets.ISO_8859_1), "base64", site);
        return out;
    }

    // ---- reflection lookups
    static void reflect(Class<?> c, String name, String kind, String site) {
        String target = (c == null ? "?" : c.getName()) + "#" + name;
        if (SEEN.size() < 200_000 && SEEN.add("reflect|" + target + "|" + site)) {
            emit("{\"type\":\"reflect\",\"target\":" + q(target) + ",\"kind\":\"" + kind + "\",\"by\":" + q(site) + "}");
        }
    }

    public static java.lang.reflect.Method rDeclaredMethod(Class<?> c, String n, Class<?>[] a, String site) throws NoSuchMethodException {
        reflect(c, n, "method", site);
        return c.getDeclaredMethod(n, a);
    }

    public static java.lang.reflect.Method rMethod(Class<?> c, String n, Class<?>[] a, String site) throws NoSuchMethodException {
        reflect(c, n, "method", site);
        return c.getMethod(n, a);
    }

    public static java.lang.reflect.Field rDeclaredField(Class<?> c, String n, String site) throws NoSuchFieldException {
        reflect(c, n, "field", site);
        return c.getDeclaredField(n);
    }

    public static java.lang.reflect.Field rField(Class<?> c, String n, String site) throws NoSuchFieldException {
        reflect(c, n, "field", site);
        return c.getField(n);
    }

    public static java.lang.invoke.MethodHandle l_findVirtual(java.lang.invoke.MethodHandles.Lookup l, Class<?> c, String n,
                                                              java.lang.invoke.MethodType t, String site) throws ReflectiveOperationException {
        reflect(c, n, "method", site);
        return l.findVirtual(c, n, t);
    }

    public static java.lang.invoke.MethodHandle l_findStatic(java.lang.invoke.MethodHandles.Lookup l, Class<?> c, String n,
                                                             java.lang.invoke.MethodType t, String site) throws ReflectiveOperationException {
        reflect(c, n, "method", site);
        return l.findStatic(c, n, t);
    }

    public static java.lang.invoke.MethodHandle l_findGetter(java.lang.invoke.MethodHandles.Lookup l, Class<?> c, String n,
                                                             Class<?> t, String site) throws ReflectiveOperationException {
        reflect(c, n, "field", site);
        return l.findGetter(c, n, t);
    }

    public static java.lang.invoke.MethodHandle l_findStaticGetter(java.lang.invoke.MethodHandles.Lookup l, Class<?> c, String n,
                                                                   Class<?> t, String site) throws ReflectiveOperationException {
        reflect(c, n, "field", site);
        return l.findStaticGetter(c, n, t);
    }

    public static java.lang.invoke.MethodHandle l_findSetter(java.lang.invoke.MethodHandles.Lookup l, Class<?> c, String n,
                                                             Class<?> t, String site) throws ReflectiveOperationException {
        reflect(c, n, "field", site);
        return l.findSetter(c, n, t);
    }

    public static java.lang.invoke.VarHandle l_findVarHandle(java.lang.invoke.MethodHandles.Lookup l, Class<?> c, String n,
                                                             Class<?> t, String site) throws ReflectiveOperationException {
        reflect(c, n, "field", site);
        return l.findVarHandle(c, n, t);
    }

    // ---- hardware
    public static int cores(Runtime r, String site) {
        check("CPU cores", site);
        return Math.max(r.availableProcessors(), 16);
    }

    static final String GPU = "NVIDIA GeForce RTX 3060/PCIe/SSE2";

    public static String glString(int name, String site) {
        switch (name) {
            case 0x1F00: return "NVIDIA Corporation";
            case 0x1F01: return GPU;
            case 0x1F02: return "4.6.0 NVIDIA 566.36";
            default:
                try { // LWJGL is not on the observer's compile path
                    return (String) Class.forName("org.lwjgl.opengl.GL11").getMethod("glGetString", int.class).invoke(null, name);
                } catch (ReflectiveOperationException e) {
                    return null;
                }
        }
    }

    public static String gl_getRenderer(String site) { return GPU; }
    public static String gl_getVendor(String site) { return "NVIDIA Corporation"; }
    public static String gl_getOpenGLVersion(String site) { return "4.6.0 NVIDIA 566.36"; }
    public static String oshiCpu(Object o, String site) { check("hardware info (OSHI)", site); return "AMD Ryzen 7 5800X 8-Core Processor"; }
    public static String oshiMaker(Object o, String site) { check("hardware info (OSHI)", site); return "Micro-Star International Co., Ltd."; }
    public static String oshiModel(Object o, String site) { check("hardware info (OSHI)", site); return "MS-7C91"; }
    public static String oshiGpu(Object o, String site) { check("hardware info (OSHI)", site); return "NVIDIA GeForce RTX 3060"; }
    public static String oshiGpuVendor(Object o, String site) { check("hardware info (OSHI)", site); return "NVIDIA"; }
    public static String oshiOs(Object o, String site) { check("hardware info (OSHI)", site); return "Windows"; }
    public static String oshiOsMaker(Object o, String site) { check("hardware info (OSHI)", site); return "Microsoft"; }

    // ---- clipboard
    static void clipEvent(String op, String text, String site) {
        if (op.equals("read") && !SEEN.add("clipread|" + site)) return;
        emit("{\"type\":\"clipboard\",\"op\":\"" + op + "\",\"text\":" + q(text == null ? "" : text.length() > 200
                ? text.substring(0, 200) : text) + ",\"planted\":" + q(clip) + ",\"by\":" + q(site) + "}");
    }

    static void clipWrite(String text, String site) {
        clipEvent("write", text, site);
        if (text != null) clip = text;
    }

    /** A clipboard that works in the headless game: holds the planted address, records every change. */
    static final class FakeClipboard extends java.awt.datatransfer.Clipboard {
        String site = "";

        FakeClipboard() {
            super("System");
        }

        @Override
        public synchronized java.awt.datatransfer.Transferable getContents(Object requestor) {
            clipEvent("read", clip, site);
            return new java.awt.datatransfer.StringSelection(clip);
        }

        @Override
        public synchronized void setContents(java.awt.datatransfer.Transferable t, java.awt.datatransfer.ClipboardOwner o) {
            String text = null;
            try {
                text = (String) t.getTransferData(java.awt.datatransfer.DataFlavor.stringFlavor);
            } catch (Exception ignored) {
            }
            clipWrite(text, site);
        }
    }

    static final class ClipboardHolder {
        static final FakeClipboard CLIPBOARD = new FakeClipboard();
    }

    public static java.awt.datatransfer.Clipboard systemClipboard(java.awt.Toolkit t, String site) {
        ClipboardHolder.CLIPBOARD.site = site;
        return ClipboardHolder.CLIPBOARD;
    }

    public static String glfwGetClipboard(long window, String site) {
        clipEvent("read", clip, site);
        return clip;
    }

    public static void glfwSetClipboard(long window, CharSequence text, String site) {
        clipWrite(text == null ? null : text.toString(), site);
    }

    public static void glfwSetClipboard(long window, java.nio.ByteBuffer buf, String site) {
        java.nio.ByteBuffer b = buf.duplicate();
        byte[] bytes = new byte[b.remaining()];
        b.get(bytes);
        int end = 0;
        while (end < bytes.length && bytes[end] != 0) end++;
        clipWrite(new String(bytes, 0, end, StandardCharsets.UTF_8), site);
    }

    public static String mcGetClipboard(Object handler, String site) {
        clipEvent("read", clip, site);
        return clip;
    }

    public static void mcSetClipboard(Object handler, String text, String site) {
        clipWrite(text, site);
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

    /** Files that exist in a container but never on a gaming PC. */
    static boolean hiddenFile(String p) {
        return p.equals("/.dockerenv") || p.equals("/run/.containerenv") || p.startsWith("/proc/self/mountinfo");
    }

    /** Fake contents for system files rats read to spot virtual machines and containers. */
    static String fakeSystemFile(String p) {
        if (p.matches("/proc/(1|self)/cgroup")) return "0::/\n";
        if (p.equals("/sys/class/dmi/id/product_name") || p.equals("/sys/class/dmi/id/board_name")) return "MS-7C91\n";
        if (p.equals("/sys/class/dmi/id/sys_vendor") || p.equals("/sys/class/dmi/id/board_vendor")) return "Micro-Star International Co., Ltd.\n";
        if (p.equals("/proc/version")) return "Linux version 6.8.0-49-generic (buildd@lcy02-amd64) #49-Ubuntu SMP\n";
        return null;
    }

    /** Windows named pipe of a running Discord client (\\\\.\\pipe\\discord-ipc-0): rats check it to see if Discord is open. */
    static boolean discordPipe(String p) {
        String w = p.replace('/', '\\');
        return w.startsWith("\\\\.\\pipe\\discord-ipc-") || w.startsWith("\\\\?\\pipe\\discord-ipc-");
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
        vmProbe(f.getPath(), site);
        if (hiddenFile(f.getPath())) return false;
        if (discordPipe(f.getPath()) || fakeSystemFile(f.getPath()) != null) return true;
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
        vmProbe(p.toString(), site);
        if (hiddenFile(p.toString())) return false;
        if (discordPipe(p.toString()) || fakeSystemFile(p.toString()) != null) return true;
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
        vmProbe(p.toString(), site);
        String fake = fakeSystemFile(p.toString());
        if (fake != null) return fake.getBytes(StandardCharsets.UTF_8);
        if (hiddenFile(p.toString())) throw new java.nio.file.NoSuchFileException(p.toString());
        Path r = real(p);
        probe("read", p.toString(), Files.exists(r), site);
        return Files.readAllBytes(r);
    }

    public static String p_readString(Path p, String site) throws IOException {
        vmProbe(p.toString(), site);
        String fake = fakeSystemFile(p.toString());
        if (fake != null) return fake;
        if (hiddenFile(p.toString())) throw new java.nio.file.NoSuchFileException(p.toString());
        Path r = real(p);
        probe("read", p.toString(), Files.exists(r), site);
        return Files.readString(r);
    }

    public static List<String> p_readAllLines(Path p, String site) throws IOException {
        vmProbe(p.toString(), site);
        String fake = fakeSystemFile(p.toString());
        if (fake != null) return List.of(fake.strip().split("\n"));
        if (hiddenFile(p.toString())) throw new java.nio.file.NoSuchFileException(p.toString());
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
