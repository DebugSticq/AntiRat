package de.antirat.agent;

/**
 * Started by the mod as a separate, short-lived process: attaches the agent to the game's JVM
 * (a JVM may not attach to itself). Uses the Attach API by reflection, so a missing jdk.attach module
 * gives a clear exit code instead of a crash.
 * <p>
 * Exit codes: 0 ok, 2 bad arguments, 3 no Attach API in this Java, 4 attach failed.
 */
public final class Attacher {

    private Attacher() {}

    public static void main(String[] args) {
        if (args.length < 2) System.exit(2);
        Class<?> vmClass;
        try {
            vmClass = Class.forName("com.sun.tools.attach.VirtualMachine");
        } catch (Throwable t) {
            System.err.println("no attach API: " + t);
            System.exit(3);
            return;
        }
        try {
            Object vm = vmClass.getMethod("attach", String.class).invoke(null, args[0]);
            try {
                vmClass.getMethod("loadAgent", String.class, String.class).invoke(vm, args[1], args.length > 2 ? args[2] : "");
            } finally {
                vmClass.getMethod("detach").invoke(vm);
            }
            System.exit(0);
        } catch (Throwable t) {
            Throwable c = t instanceof java.lang.reflect.InvocationTargetException ite && ite.getCause() != null ? ite.getCause() : t;
            System.err.println("attach failed: " + c);
            System.exit(4);
        }
    }
}
