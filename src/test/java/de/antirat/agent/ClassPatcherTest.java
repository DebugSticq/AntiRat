package de.antirat.agent;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClassPatcherTest {

    /** Loads the bridge and patched classes in an isolated loader (like the bootstrap path does in the game). */
    private static final class Loader extends ClassLoader {
        Loader() {
            super(ClassPatcherTest.class.getClassLoader());
        }

        Class<?> define(String name, byte[] b) {
            return defineClass(name, b, 0, b.length);
        }
    }

    @Test
    void injectsChecksAndOverridesWithoutBreakingSwitchesOrHandlers() throws Exception {
        Path out = de.antirat.TestCompiler.compile(Map.of("t/Target.java", """
                package t;
                public class Target {
                    public static int open(String path, int mode) throws java.io.IOException {
                        switch (mode) { case 0: return 10; case 1: return 11; case 2: return 12; case 3: return 13; default: break; }
                        try { return Integer.parseInt(path); } catch (NumberFormatException e) { return -1; }
                    }
                    public java.util.Optional<String> commandLine() { return mode() > 0 ? java.util.Optional.of("real --accessToken x") : java.util.Optional.empty(); }
                    int mode() { return 1; }
                }"""));
        byte[] original = Files.readAllBytes(out.resolve("t/Target.class"));
        ClassPatcher p = new ClassPatcher(original, List.of(
                new ClassPatcher.Hook("t/Target", "open", null, "read", false, false, "Ljava/lang/String;", "I"),
                new ClassPatcher.Hook("t/Target", "commandLine", null, "cmdline", true, true)));
        byte[] patched = p.patch("t/Target");
        assertNotNull(patched);
        assertEquals(2, p.patched.size());

        Loader l = new Loader();
        Class<?> bridge = l.define("de.antirat.boot.Bridge", Base64.getDecoder().decode(BridgeBytes.B64));
        Class<?> target = l.define("t.Target", patched);
        List<String> calls = new ArrayList<>();
        Function<Object[], Object> handler = x -> {
            calls.add(x[0] + ":" + x[1] + ":" + x[2]);
            if ("read".equals(x[0]) && "secret".equals(x[1])) return new IOException("blocked");
            if ("cmdline".equals(x[0])) return Optional.empty();
            return null;
        };
        bridge.getField("handler").set(null, handler);

        Method open = target.getMethod("open", String.class, int.class);
        assertEquals(12, open.invoke(null, "5", 2), "tableswitch still works after the shifted prefix");
        assertEquals(42, open.invoke(null, "42", 9));
        assertEquals(-1, open.invoke(null, "x", 9), "exception handler offsets were shifted");
        try {
            open.invoke(null, "secret", 0);
            throw new AssertionError("not blocked");
        } catch (java.lang.reflect.InvocationTargetException e) {
            assertTrue(e.getCause() instanceof IOException);
        }
        Object inst = target.getConstructor().newInstance();
        assertEquals(Optional.empty(), target.getMethod("commandLine").invoke(inst), "override hook replaced the return value");
        bridge.getField("handler").set(null, null);
        assertEquals(Optional.of("real --accessToken x"), target.getMethod("commandLine").invoke(inst), "without handler the method runs");
        assertTrue(calls.contains("read:5:2"), calls.toString());
    }

    @Test
    void ownerPatternsAndParameterParsing() {
        assertTrue(ClassPatcher.ownerMatches("sun/nio/fs/*FileSystemProvider", "sun/nio/fs/WindowsFileSystemProvider"));
        assertTrue(!ClassPatcher.ownerMatches("sun/nio/fs/*FileSystemProvider", "sun/nio/fs/sub/XFileSystemProvider"));
        assertEquals(List.of("Ljava/net/InetAddress;", "I", "[B", "J"), ClassPatcher.params("(Ljava/net/InetAddress;I[BJ)V"));
        assertTrue(Hooks.targets("sun/nio/ch/Net"));
        assertTrue(!Hooks.targets("java/lang/String"));
    }
}
