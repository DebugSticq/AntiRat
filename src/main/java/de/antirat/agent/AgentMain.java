package de.antirat.agent;

import java.io.File;
import java.io.FileOutputStream;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;

/**
 * AntiRat's hardened mode. Loaded either at JVM start ({@code -javaagent:antirat-agent.jar}) or attached by the
 * mod at runtime. Puts the bridge class on the bootstrap class path and hooks network, file, process and
 * native-code entry points of the JDK. The decisions are made by the mod (de.antirat.Hardening) through
 * the bridge's handler; until the mod registers it, every hook allows everything.
 * <p>
 * Self-contained: must not use any other AntiRat class (it runs in the system class loader, the mod in Fabric's).
 */
public final class AgentMain {

    private static final Set<String> PATCHED = java.util.Collections.synchronizedSet(new TreeSet<>());
    private static volatile Class<?> bridge;
    private static volatile boolean installed;

    private AgentMain() {}

    public static void premain(String args, Instrumentation inst) {
        install(args, inst);
    }

    public static void agentmain(String args, Instrumentation inst) {
        install(args, inst);
    }

    private static synchronized void install(String args, Instrumentation inst) {
        if (installed) return;
        try {
            bridge = loadBridge(inst, args);
            // JDK classes (named modules) must be allowed to call the bridge in the boot loader's unnamed module
            Module unnamed = bridge.getModule();
            for (String cls : new String[]{"java.lang.Object", "sun.nio.ch.Net"}) {
                try {
                    Module mod = Class.forName(cls, false, null).getModule();
                    inst.redefineModule(mod, Set.of(unnamed), Map.of(), Map.of(), Set.of(), Map.of());
                } catch (Throwable ignored) {
                }
            }
            // load our own classes before the transformer sees class loading (it must not trigger itself)
            ClassPatcher.ownerMatches("a", "a");
            ClassPatcher.params("()V");
            Hooks.targets("x");
            Transformer transformer = new Transformer();
            transformer.transform(null, "x", null, null, new byte[0]);
            inst.addTransformer(transformer, true);
            List<Class<?>> loaded = new ArrayList<>();
            for (Class<?> c : inst.getAllLoadedClasses()) {
                if (Hooks.targets(c.getName().replace('.', '/')) && inst.isModifiableClass(c)) loaded.add(c);
            }
            for (Class<?> c : loaded) {
                try {
                    inst.retransformClasses(c);
                } catch (Throwable t) {
                    System.err.println("[AntiRat agent] could not hook " + c.getName() + ": " + t);
                }
            }
            installed = true;
            publish();
        } catch (Throwable t) {
            System.err.println("[AntiRat agent] not installed: " + t);
        }
    }

    /** Writes the bridge class into a small jar next to the agent and appends it to the bootstrap class path. */
    private static Class<?> loadBridge(Instrumentation inst, String args) throws Exception {
        try {
            return Class.forName(BridgeBytes.CLASS_NAME.replace('/', '.'), true, null);
        } catch (ClassNotFoundException notYet) {
            // continue
        }
        File dir = args != null && !args.isBlank() ? new File(args) : new File(System.getProperty("java.io.tmpdir"));
        dir.mkdirs();
        File jar = new File(dir, "antirat-bridge.jar");
        byte[] cls = Base64.getDecoder().decode(BridgeBytes.B64);
        try (JarOutputStream out = new JarOutputStream(new FileOutputStream(jar))) {
            out.putNextEntry(new JarEntry(BridgeBytes.CLASS_NAME + ".class"));
            out.write(cls);
            out.closeEntry();
        }
        inst.appendToBootstrapClassLoaderSearch(new JarFile(jar));
        return Class.forName(BridgeBytes.CLASS_NAME.replace('/', '.'), true, null);
    }

    private static void publish() {
        try {
            bridge.getField("hooks").set(null, String.join(",", PATCHED));
        } catch (Throwable ignored) {
        }
    }

    private static final class Transformer implements ClassFileTransformer {
        @Override
        public byte[] transform(ClassLoader loader, String className, Class<?> redefined, ProtectionDomain pd, byte[] buf) {
            if (className == null || className.startsWith("de/antirat/") || !Hooks.targets(className)) return null;
            try {
                ClassPatcher p = new ClassPatcher(buf, Hooks.ALL);
                byte[] out = p.patch(className);
                if (out != null) {
                    PATCHED.addAll(p.patched);
                    if (installed) publish();
                }
                return out;
            } catch (Throwable t) {
                System.err.println("[AntiRat agent] skipped " + className + ": " + t);
                return null;
            }
        }
    }
}
