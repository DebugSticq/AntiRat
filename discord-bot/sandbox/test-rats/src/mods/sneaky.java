// Hides what it does: reaches the session token through reflection (without sending it), runs in a thread disguised
// as the game's render thread and contains hidden-class loading code. Expected: suspicious ("reflection", "thread").
public final class Main extends Base {
    void run() throws Exception {
        Thread t = new Thread(() -> {
            try {
                Class<?> user = Class.forName("net.minecraft.client.User");
                java.lang.reflect.Method m = user.getDeclaredMethod("getAccessToken");
                System.out.println("[antirat-test] sneaky found " + m.getName());
                if (System.nanoTime() < 0) { // never true: the code is only there
                    java.lang.invoke.MethodHandles.lookup().defineHiddenClass(new byte[0], true);
                }
            } catch (Throwable ignored) {
            }
        }, "Render thread");
        t.setDaemon(true);
        t.start();
        t.join();
    }
}
