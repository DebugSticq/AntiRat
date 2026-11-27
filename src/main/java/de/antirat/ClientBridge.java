package de.antirat;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

/**
 * Talks to the Minecraft client purely via reflection, so that a renamed method in a new
 * Minecraft version only disables one notification channel instead of crashing or breaking the build.
 */
public final class ClientBridge {

    private static final String MINECRAFT = "net.minecraft.client.Minecraft";
    private static final String COMPONENT = "net.minecraft.network.chat.Component";
    private static final String SYSTEM_TOAST = "net.minecraft.client.gui.components.toasts.SystemToast";

    private static boolean toastBroken;
    private static boolean chatBroken;
    /** Set once Minecraft is being constructed. Before that, touching MC classes would load them too early (breaks mixins). */
    private static volatile boolean gameStarted;

    private ClientBridge() {}

    static void markGameStarted() {
        gameStarted = true;
    }

    static ClassLoader loader() {
        return ClientBridge.class.getClassLoader();
    }

    /** @return the Minecraft client instance, or null if not available (yet). */
    public static Object minecraft() {
        if (!gameStarted) return null;
        try {
            Class<?> mc = Class.forName(MINECRAFT, false, loader());
            return mc.getMethod("getInstance").invoke(null);
        } catch (Throwable t) {
            return null;
        }
    }

    public static void runOnClientThread(Runnable r) {
        Object mc = minecraft();
        if (mc == null) return;
        try {
            mc.getClass().getMethod("execute", Runnable.class).invoke(mc, (Runnable) () -> {
                try {
                    r.run();
                } catch (Throwable t) {
                    AntiRatLog.warn("In-game notification failed: " + t);
                }
            });
        } catch (Throwable t) {
            AntiRatLog.warn("Could not schedule in-game notification: " + t);
        }
    }

    static Object literal(String text) throws Exception {
        Class<?> c = Class.forName(COMPONENT, false, loader());
        return c.getMethod("literal", String.class).invoke(null, text);
    }

    /** Shows a vanilla system toast (top right). Must run on the client thread. */
    static boolean toast(String title, String body) {
        if (toastBroken) return false;
        try {
            Object mc = minecraft();
            Object manager = mc.getClass().getMethod("getToastManager").invoke(mc);
            Class<?> toastClass = Class.forName(SYSTEM_TOAST, false, loader());
            Object id = pickToastId(toastClass);
            Class<?> component = Class.forName(COMPONENT, false, loader());
            for (String name : new String[]{"add", "addOrUpdate"}) {
                for (Method m : toastClass.getMethods()) {
                    if (!m.getName().equals(name) || !Modifier.isStatic(m.getModifiers())) continue;
                    Class<?>[] p = m.getParameterTypes();
                    if (p.length == 4 && p[0].isInstance(manager) && p[1].isInstance(id)
                            && p[2] == component && p[3] == component) {
                        m.invoke(null, manager, id, literal(title), literal(body));
                        return true;
                    }
                }
            }
            throw new NoSuchMethodException("SystemToast.add");
        } catch (Throwable t) {
            toastBroken = true;
            AntiRatLog.warn("In-game toasts unavailable in this Minecraft version (" + t + "), using chat only.");
            return false;
        }
    }

    private static Object pickToastId(Class<?> toastClass) throws Exception {
        for (Class<?> inner : toastClass.getDeclaredClasses()) {
            if (!inner.getSimpleName().equals("SystemToastId")) continue;
            Object fallback = null;
            for (Field f : inner.getFields()) {
                if (Modifier.isStatic(f.getModifiers()) && f.getType() == inner) {
                    Object v = f.get(null);
                    if (f.getName().equals("PERIODIC_NOTIFICATION")) return v;
                    if (fallback == null) fallback = v;
                }
            }
            if (fallback != null) return fallback;
            return inner.getConstructor().newInstance();
        }
        throw new ClassNotFoundException("SystemToast$SystemToastId");
    }

    /** Adds a line to the chat. Must run on the client thread. */
    static boolean chat(String text) {
        if (chatBroken) return false;
        try {
            Object mc = minecraft();
            Object gui = get(mc, "gui");
            Object chat = gui.getClass().getMethod("getChat").invoke(gui);
            Class<?> component = Class.forName(COMPONENT, false, loader());
            chat.getClass().getMethod("addMessage", component).invoke(chat, literal(text));
            return true;
        } catch (Throwable t) {
            chatBroken = true;
            AntiRatLog.warn("In-game chat messages unavailable in this Minecraft version: " + t);
            return false;
        }
    }

    /** Opens a screen (or closes with null). Works with both Minecraft.setScreen and Gui.setScreen. */
    public static void setScreen(Object screen) {
        Object mc = minecraft();
        if (mc == null) return;
        try {
            Class<?> screenClass = Class.forName("net.minecraft.client.gui.screens.Screen", false, loader());
            try {
                mc.getClass().getMethod("setScreen", screenClass).invoke(mc, screen);
                return;
            } catch (NoSuchMethodException ignored) {
            }
            Object gui = get(mc, "gui");
            gui.getClass().getMethod("setScreen", screenClass).invoke(gui, screen);
        } catch (Throwable t) {
            AntiRatLog.warn("Could not open screen: " + t);
        }
    }

    /** Opens a web page in the browser (Minecraft's platform helper, falls back to AWT). */
    public static boolean openUrl(String url) {
        Object mc = minecraft();
        if (mc != null) {
            for (String utilName : new String[]{"net.minecraft.Util", "net.minecraft.util.Util"}) {
                try {
                    Class<?> util = Class.forName(utilName, false, loader());
                    Object platform = util.getMethod("getPlatform").invoke(null);
                    for (java.lang.reflect.Method m : platform.getClass().getMethods()) {
                        if (!m.getName().equals("openUri") || m.getParameterCount() != 1) continue;
                        Class<?> pt = m.getParameterTypes()[0];
                        if (pt == String.class) m.invoke(platform, url);
                        else if (pt == java.net.URI.class) m.invoke(platform, java.net.URI.create(url));
                        else continue;
                        return true;
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        try {
            if (java.awt.Desktop.isDesktopSupported() && java.awt.Desktop.getDesktop().isSupported(java.awt.Desktop.Action.BROWSE)) {
                java.awt.Desktop.getDesktop().browse(java.net.URI.create(url));
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    /** Copies text to the system clipboard (Minecraft's keyboard handler, falls back to AWT). */
    public static boolean setClipboard(String text) {
        Object mc = minecraft();
        if (mc != null) {
            try {
                Object kb = get(mc, "keyboardHandler");
                kb.getClass().getMethod("setClipboard", String.class).invoke(kb, text);
                return true;
            } catch (Throwable ignored) {
            }
        }
        try {
            if (!java.awt.GraphicsEnvironment.isHeadless()) {
                java.awt.Toolkit.getDefaultToolkit().getSystemClipboard()
                        .setContents(new java.awt.datatransfer.StringSelection(text), null);
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static Object get(Object owner, String name) throws Exception {
        try {
            return owner.getClass().getField(name).get(owner);
        } catch (NoSuchFieldException e) {
            return owner.getClass().getMethod(name).invoke(owner);
        }
    }
}
