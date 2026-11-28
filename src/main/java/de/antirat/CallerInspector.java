package de.antirat;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Walks the call stack and finds the first untrusted mod involved in a call.
 */
public final class CallerInspector {

    /** Who is behind a call? */
    public record Culprit(String modId, String where, boolean viaMixin) {
        public String describe() {
            return ModIndex.displayName(modId) + " [" + where + "]";
        }
    }

    private static final StackWalker WALKER = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    /**
     * Mixin handlers merged into Minecraft classes carry the mod id in their name,
     * e.g. handler$zza000$ratmod$onTick. This catches mods that hook into vanilla code via mixins.
     */
    private static final Pattern MIXIN_HANDLER = Pattern.compile(
            "^(?:handler|redirect|modify|localvar|wrapOperation|wrapWithCondition|wrapMethod|modifyExpressionValue|modifyReturnValue|modifyReceiver|modifyArg|modifyArgs|modifyVariable|modifyConstant)\\$[a-z0-9]+\\$([a-z0-9_.\\-]+)\\$");

    /** Packages belonging to the JDK, Minecraft, the loader and the standard libraries. */
    private static final String[] PLATFORM_PREFIXES = {
            "java.", "javax.", "jdk.", "sun.", "com.sun.",
            "net.minecraft.", "com.mojang.", "net.fabricmc.", "org.spongepowered.", "com.llamalad7.",
            "io.netty.", "org.lwjgl.", "com.google.", "org.apache.", "it.unimi.", "org.slf4j.", "org.joml.",
            "com.ibm.icu.", "oshi.", "org.objectweb.", "joptsimple.", "org.jspecify.", "org.jetbrains.",
            "com.microsoft.", "net.java.", "kotlin.", "de.antirat."
    };

    private static final ClassLoader GAME_LOADER = CallerInspector.class.getClassLoader();

    private CallerInspector() {}

    /** @return the first untrusted mod on the stack, or null if only vanilla/trusted code is involved. */
    public static Culprit findUntrusted() {
        if (!ModIndex.isReady()) return null;
        try {
            return WALKER.walk(frames -> frames
                    .map(CallerInspector::classify)
                    .filter(c -> c != null)
                    .findFirst()
                    .orElse(null));
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * Strict variant for the hardened mode: also returns mods the user marked as trusted (a rat the user
     * trusted by mistake must still not read Discord's token store). Only Minecraft, the loader, genuine
     * Fabric API modules and AntiRat itself are excluded.
     */
    public static Culprit findAnyMod() {
        if (!ModIndex.isReady()) return null;
        try {
            return WALKER.walk(frames -> frames
                    .map(CallerInspector::classifyStrict)
                    .filter(c -> c != null)
                    .findFirst()
                    .orElse(null));
        } catch (Throwable t) {
            return null;
        }
    }

    private static boolean platformMod(String modId) {
        return ModIndex.isBuiltin(modId) || ModIndex.isFabricApi(modId);
    }

    private static Culprit classifyStrict(StackWalker.StackFrame frame) {
        Class<?> cls = frame.getDeclaringClass();
        String method = frame.getMethodName();
        String where = cls.getName() + "." + method;
        if (method.indexOf('$') > 0) {
            Matcher m = MIXIN_HANDLER.matcher(method);
            if (m.find()) {
                String modId = m.group(1);
                if (ModIndex.isKnownMod(modId) && !platformMod(modId)) return new Culprit(modId, "Mixin " + where, true);
            }
        }
        String owner = ModIndex.ownerOf(cls);
        if (!owner.isEmpty()) return platformMod(owner) ? null : new Culprit(owner, where, false);
        return isPlatformClass(cls) ? null : new Culprit("<unknown code>", where + " (loader: " + loaderName(cls) + ")", false);
    }

    private static Culprit classify(StackWalker.StackFrame frame) {
        Class<?> cls = frame.getDeclaringClass();
        String method = frame.getMethodName();
        String where = cls.getName() + "." + method;

        if (method.indexOf('$') > 0) {
            Matcher m = MIXIN_HANDLER.matcher(method);
            if (m.find()) {
                String modId = m.group(1);
                if (ModIndex.isKnownMod(modId) && !ModIndex.isTrusted(modId)) {
                    return new Culprit(modId, "Mixin " + where, true);
                }
            }
        }

        String owner = ModIndex.ownerOf(cls);
        if (!owner.isEmpty()) {
            return ModIndex.isTrusted(owner) ? null : new Culprit(owner, where, false);
        }
        return isPlatformClass(cls) ? null : new Culprit("<unknown code>", where + " (loader: " + loaderName(cls) + ")", false);
    }

    private static boolean isPlatformClass(Class<?> cls) {
        ClassLoader cl = cls.getClassLoader();
        if (cl == null || cl == ClassLoader.getPlatformClassLoader() || cl == ClassLoader.getSystemClassLoader()) {
            return true;
        }
        if (cl != GAME_LOADER) {
            // Custom class loader (e.g. URLClassLoader with downloaded code) -> suspicious
            return false;
        }
        String name = cls.getName();
        for (String prefix : PLATFORM_PREFIXES) {
            if (name.startsWith(prefix)) return true;
        }
        return false;
    }

    private static String loaderName(Class<?> cls) {
        ClassLoader cl = cls.getClassLoader();
        return cl == null ? "bootstrap" : cl.getClass().getName();
    }
}
