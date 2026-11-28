package de.antirat.sandbox;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.BufferedWriter;
import java.io.IOException;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.ProtectionDomain;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordedFrame;
import jdk.jfr.consumer.RecordedStackTrace;
import jdk.jfr.consumer.RecordingStream;

/**
 * Sandbox observer, loaded as a Java agent into the game.
 *
 * <ul>
 *   <li>JFR stream: file reads/writes, started processes and socket traffic, each with the first stack frame that
 *       belongs to a mod (not the JDK, Minecraft, Fabric or a library).</li>
 *   <li>Bytecode hook on {@code net.minecraft.client.User#getAccessToken/getSessionId}: logs which mod asked for
 *       the (decoy) session token.</li>
 * </ul>
 * Events are appended to /sb/out/events.jsonl and flushed immediately, so they survive a hard kill.
 * The mod runs in the same JVM and could tamper with this log; the network capture of the sinkhole
 * (separate container) is the part that cannot be faked.
 */
public final class Observe {

    private static final Path OUT = Path.of(System.getProperty("antirat.sb.events", "/sb/out/events.jsonl"));
    private static final String GAME = System.getProperty("antirat.sb.game", "/sb/game");
    private static final String HOME = System.getProperty("user.home", "/home/player");
    private static final List<String> FRAMEWORK = List.of(
            "java.", "javax.", "jdk.", "sun.", "com.sun.", "net.minecraft.", "com.mojang.", "net.fabricmc.",
            "org.spongepowered.", "org.lwjgl.", "it.unimi.", "com.google.", "io.netty.", "org.apache.", "org.slf4j.",
            "org.objectweb.", "kotlin.", "kotlinx.", "com.llamalad7.", "org.joml.", "oshi.", "com.ibm.icu.",
            "de.antirat.sandbox.", "net.java.", "org.jetbrains.", "javassist.", "com.github.benmanes.");
    /** Paths that are normal for the game and the JVM. */
    private static final List<String> NOISE = List.of(
            "/opt/", "/proc/", "/sys/", "/dev/", "/usr/", "/lib", "/etc/ssl/", "/etc/java", "/etc/fonts",
            "/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/localtime", "/etc/timezone",
            "/etc/host.conf", "/etc/gai.conf", "/tmp/lwjgl", "/tmp/hsperfdata", "/sb/out/");
    private static final Set<String> SEEN = ConcurrentHashMap.newKeySet();
    private static BufferedWriter out;

    private Observe() {}

    public static void premain(String args, Instrumentation inst) {
        try {
            Files.createDirectories(OUT.getParent());
            out = Files.newBufferedWriter(OUT, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            System.err.println("[sandbox] cannot open event log: " + e);
            return;
        }
        emit("{\"type\":\"start\",\"t\":" + System.currentTimeMillis() + "}");
        inst.addTransformer(new TokenHook(), false);
        // Started from a daemon thread so the stream thread is a daemon too (otherwise the JVM never exits);
        // premain waits until the recording is active, so the game's first line of code is already observed.
        // The stream runs blocking in our own daemon thread: JFR's async stream thread is never a daemon and
        // would keep the JVM alive. premain waits until the recording is running, so the game's first line of
        // code is already observed.
        Thread t = new Thread(Observe::stream, "sandbox-observer");
        t.setDaemon(true);
        t.start();
        long until = System.nanoTime() + 10_000_000_000L;
        while (System.nanoTime() < until && !recordingRunning()) {
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                break;
            }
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

    private static RecordingStream recording;

    // ------------------------------------------------------------------------------- JFR stream
    /** Starts recording before the game's main method runs (startAsync returns once the recording is active). */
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
            recording = rs;
            rs.start(); // blocks this daemon thread and dispatches events
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                try {
                    Thread.sleep(1200); // let the stream deliver the last second
                } catch (InterruptedException ignored) {
                }
            }, "sandbox-observer-flush"));
        } catch (Throwable e) {
            emit("{\"type\":\"error\",\"what\":" + q("observer: " + e) + "}");
        }
    }

    private static final String OWN_LOG = OUT.toAbsolutePath().toString();

    private static void file(RecordedEvent e, String op) {
        String path = e.getString("path");
        if (path == null || path.isEmpty() || path.equals(OWN_LOG)) return; // never observe our own log (feedback loop)
        if (e.getThread() != null && "sandbox-observer".equals(e.getThread().getJavaName())) return;
        boolean write = op.equals("write");
        if (!write && !(path.startsWith(HOME) || path.startsWith("/root") || path.startsWith("/etc/") || path.startsWith(GAME + "/mods"))) return;
        for (String n : NOISE) if (path.startsWith(n)) return;
        if (write && path.startsWith(GAME + "/") && !path.startsWith(GAME + "/mods")) {
            String rel = path.substring(GAME.length() + 1);
            if (rel.startsWith("logs/") || rel.startsWith("config/") || rel.startsWith("saves/") || rel.startsWith(".fabric/")
                    || rel.startsWith("crash-reports/") || rel.startsWith("screenshots/") || rel.equals("options.txt")
                    || rel.startsWith("debug/") || rel.startsWith("data/") || rel.startsWith("resourcepacks/")) return;
        }
        if (!write && path.startsWith(GAME + "/mods") && path.endsWith(".jar")) return; // the loader reading mods
        String by = mod(e.getStackTrace());
        if (!SEEN.add(op + "|" + path + "|" + by)) return;
        emit("{\"type\":\"file\",\"op\":\"" + op + "\",\"path\":" + q(path) + ",\"by\":" + q(by) + "}");
    }

    private static void socket(RecordedEvent e, String op) {
        String host = e.getString("host");
        String addr = e.getString("address");
        int port = e.getInt("port");
        String by = mod(e.getStackTrace());
        String key = op + "|" + host + "|" + addr + "|" + port + "|" + by;
        if (!SEEN.add(key)) return;
        emit("{\"type\":\"socket\",\"op\":\"" + op + "\",\"host\":" + q(host) + ",\"address\":" + q(addr)
                + ",\"port\":" + port + ",\"by\":" + q(by) + "}");
    }

    private static void process(RecordedEvent e) {
        String cmd = e.getString("command");
        emit("{\"type\":\"process\",\"cmd\":" + q(cmd) + ",\"dir\":" + q(e.getString("directory"))
                + ",\"by\":" + q(mod(e.getStackTrace())) + "}");
    }

    /** Mixin handlers are copied into Minecraft classes; their names carry the mod id (handler$abc000$modid$name). */
    private static final java.util.regex.Pattern MIXIN = java.util.regex.Pattern.compile(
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
        java.util.regex.Matcher m = MIXIN.matcher(method);
        if (m.matches() && !m.group(1).equals("fabric")) return "mixin:" + m.group(1) + " in " + cls;
        return isMod(cls) ? cls + "." + method : null;
    }

    static boolean isMod(String cls) {
        for (String p : FRAMEWORK) if (cls.startsWith(p)) return false;
        return true;
    }

    // ------------------------------------------------------------------------------ token hook
    /** Called at the start of User.getAccessToken() / getSessionId() (inserted by {@link TokenHook}). */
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

    // ---------------------------------------------------------------------------------- output
    static synchronized void emit(String json) {
        if (out == null) return;
        try {
            out.write(json);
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
