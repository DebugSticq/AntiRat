package de.antirat;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Removes the real token from every place rats usually read it from:
 * <ul>
 *     <li>Fabric's launch arguments ({@code FabricLoader.getLaunchArguments()})</li>
 *     <li>the system property {@code sun.java.command}</li>
 *     <li>the field inside the {@code User} object (Minecraft only receives the placeholder; the mixin hands the real token to vanilla code only)</li>
 * </ul>
 */
final class TokenProtection {

    private static final String USER_CLASS = "net.minecraft.client.User";
    private static final String HOOK_MARKER = "antiratGuardToken";
    private static Pattern cmdTokenPattern() {
        return Pattern.compile("(" + Pattern.quote(RuleSet.get().constant("tokenarg")) + "\\s+)(\\S+)");
    }

    private static volatile boolean armed;
    private static volatile String status = "inactive";

    private TokenProtection() {}

    static boolean isArmed() {
        return armed;
    }

    static String status() {
        return status;
    }

    /** Always safe: Minecraft never needs the token from sun.java.command. */
    static void scrubCommandLineProperty() {
        try {
            String prop = RuleSet.get().constant("cmdprop");
            if (prop.isEmpty()) return;
            String cmd = System.getProperty(prop);
            if (cmd == null) return;
            Matcher m = cmdTokenPattern().matcher(cmd);
            if (m.find()) {
                TokenVault.store(m.group(2));
                System.setProperty(prop, m.replaceAll("$1***"));
                AntiRatLog.info("Removed the token from the JVM command line property.");
            }
        } catch (Throwable t) {
            AntiRatLog.warn("Could not clean the command line property: " + t);
        }
    }

    /**
     * Runs in preLaunch (client), i.e. before Minecraft starts and before mods are initialized.
     * Replaces the token in the launch arguments with the placeholder - but ONLY if our mixin on
     * User.getAccessToken() is verified to be active. Otherwise logging in would break.
     */
    static void arm() {
        AntiRatConfig cfg = AntiRat.config();
        if (cfg == null || cfg.isOff() || !cfg.protectSessionToken) {
            status = "disabled (config)";
            return;
        }
        try {
            Object provider = loaderImplGameProvider();
            Object arguments = findArgumentsObject(provider);
            Method get = arguments.getClass().getMethod("get", String.class);
            Method put = arguments.getClass().getMethod("put", String.class, String.class);

            String tokenKey = RuleSet.get().constant("tokenkey");
            String token = (String) get.invoke(arguments, tokenKey);
            if (token == null || token.length() < 20 || TokenVault.PLACEHOLDER.equals(token)) {
                status = "no real token (offline/dev mode) - nothing to protect";
                return;
            }
            TokenVault.store(token);

            if (!hookIsInstalled()) {
                status = "partial (mixin on User.getAccessToken not found)";
                AntiRatLog.warn("Mixin on " + USER_CLASS + ".getAccessToken is not active - the token is NOT removed from the "
                        + "launch arguments so that logging in keeps working. The class name probably changed "
                        + "in this Minecraft version.");
                return;
            }

            put.invoke(arguments, tokenKey, TokenVault.PLACEHOLDER);
            armed = true;
            status = "active";
            AntiRatLog.info("Session token protected: mods only see a placeholder now.");
        } catch (Throwable t) {
            status = "partial (launch arguments not reachable)";
            AntiRatLog.warn("Could not secure the launch arguments (internal Fabric API changed?): " + t);
        }
    }

    /**
     * Runs in client init (inside the Minecraft constructor). Checks that Minecraft receives the real token.
     * If not, the real token is put back so multiplayer keeps working.
     */
    static void verifyAfterStartup() {
        if (!armed) return;
        try {
            Class<?> mcClass = Class.forName("net.minecraft.client.Minecraft", false, TokenProtection.class.getClassLoader());
            Object mc = mcClass.getMethod("getInstance").invoke(null);
            if (mc == null) return;
            Object user = mcClass.getMethod("getUser").invoke(mc);
            if (user == null) return;
            // This call comes from AntiRat itself (trusted) -> must return the real token
            String seen = (String) user.getClass().getMethod("getAccessToken").invoke(user);
            if (!TokenVault.PLACEHOLDER.equals(seen)) {
                AntiRatLog.info("Token protection self-test: OK");
                return;
            }
            AntiRatLog.warn("Token protection self-test failed - restoring the real token.");
            restoreField(user);
        } catch (Throwable t) {
            AntiRatLog.warn("Token protection self-test skipped: " + t);
        }
    }

    private static void restoreField(Object user) throws Exception {
        String real = TokenVault.reveal();
        for (Field f : user.getClass().getDeclaredFields()) {
            if (f.getType() != String.class || Modifier.isStatic(f.getModifiers())) continue;
            f.setAccessible(true);
            if (TokenVault.PLACEHOLDER.equals(f.get(user))) {
                f.set(user, real);
                armed = false;
                status = "partial (self-test failed)";
                AntiRatLog.warn("Real token restored.");
                return;
            }
        }
    }

    private static boolean hookIsInstalled() {
        try {
            // Loads the class -> mixin gets applied. User is a plain data class, loading it early is harmless.
            Class<?> user = Class.forName(USER_CLASS, true, TokenProtection.class.getClassLoader());
            boolean getter = false;
            boolean hook = false;
            for (Method m : user.getDeclaredMethods()) {
                if (m.getName().equals("getAccessToken") && m.getReturnType() == String.class && m.getParameterCount() == 0) getter = true;
                if (m.getName().contains(HOOK_MARKER)) hook = true;
            }
            return getter && hook;
        } catch (Throwable t) {
            return false;
        }
    }

    private static Object loaderImplGameProvider() throws Exception {
        Class<?> impl = Class.forName("net.fabricmc.loader.impl.FabricLoaderImpl");
        Object instance = impl.getField("INSTANCE").get(null);
        return impl.getMethod("getGameProvider").invoke(instance);
    }

    private static Object findArgumentsObject(Object provider) throws Exception {
        for (Class<?> c = provider.getClass(); c != null; c = c.getSuperclass()) {
            for (Field f : c.getDeclaredFields()) {
                if (f.getType().getName().endsWith(".Arguments")) {
                    f.setAccessible(true);
                    Object o = f.get(provider);
                    if (o != null) return o;
                }
            }
        }
        throw new NoSuchFieldException("Arguments field in GameProvider");
    }
}
