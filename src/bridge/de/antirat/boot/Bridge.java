package de.antirat.boot;

import java.util.function.Function;

/**
 * Lives on the bootstrap class path (added by the AntiRat agent), so hooks inside JDK classes can call it.
 * <p>
 * NOT compiled into the mod: tools/gen_bridge.py compiles it and stores the bytes in
 * de.antirat.agent.BridgeBytes. If it were in the mod jar, Fabric's class loader would define a second copy.
 * Uses only java.base types. The mod registers {@link #handler} via reflection.
 */
public final class Bridge {

    /** {kind, a, b, c, d} -> null (allow), a Throwable (thrown in the hooked method) or, for overrides, a value. */
    public static volatile Function<Object[], Object> handler;
    /** Which hooks the agent installed, e.g. "connect,read,exec" (for the self check). */
    public static volatile String hooks = "";
    /** Hook calls since start (diagnostics). */
    public static volatile long calls;

    private static final ThreadLocal<Boolean> BUSY = new ThreadLocal<>();

    private Bridge() {}

    /** Called at the start of a hooked method. Throws the handler's Throwable to block the call. */
    public static void check(String kind, Object a, Object b, Object c, Object d) {
        Object r = call(kind, a, b, c, d);
        if (r instanceof Throwable t) sneaky(t);
    }

    /** Called at the start of a hooked method: a non-null result is returned instead of running the method. */
    public static Object override(String kind, Object a, Object b, Object c, Object d) {
        Object r = call(kind, a, b, c, d);
        if (r instanceof Throwable t) sneaky(t);
        return r;
    }

    private static Object call(String kind, Object a, Object b, Object c, Object d) {
        Function<Object[], Object> h = handler;
        if (h == null || BUSY.get() != null) return null;
        BUSY.set(Boolean.TRUE);
        try {
            calls++;
            return h.apply(new Object[]{kind, a, b, c, d});
        } catch (Throwable t) {
            return null; // the guard must never break the game
        } finally {
            BUSY.remove();
        }
    }

    @SuppressWarnings("unchecked")
    private static <T extends Throwable> void sneaky(Throwable t) throws T {
        throw (T) t;
    }
}
