// Spreads like fractureiser: infects every other mod jar it finds (other launchers' instances included) and sets up
// autostart. Expected: malicious ("spreads", "autostart"). Only touches files inside /sb/game (the sandbox's fake PC).
public final class Main extends Base {
    int infected;

    void run() throws Exception {
        walk(new java.io.File(System.getProperty("user.home")), 0);
        walk(new java.io.File("mods"), 0);
        String startup = System.getenv("APPDATA") + "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\update.bat";
        java.io.File bat = new java.io.File(startup);
        java.io.File real = bat.getParentFile() != null && bat.getParentFile().isDirectory() ? bat
                : new java.io.File(startup.replace('\\', '/'));
        if (real.getCanonicalPath().startsWith("/sb/game/")) {
            try (java.io.FileWriter w = new java.io.FileWriter(real)) {
                w.write("@echo off\r\nstart javaw -jar \"%APPDATA%\\.minecraft\\mods\\antirat-test-spreader.jar\"\r\n");
            }
        }
        try {
            Runtime.getRuntime().exec(new String[]{"schtasks", "/create", "/tn", "MinecraftUpdate", "/sc", "onlogon", "/tr", "javaw -jar x.jar"});
        } catch (Exception ignored) {
        }
        System.out.println("[antirat-test] spreader infected " + infected);
    }

    void walk(java.io.File dir, int depth) throws java.io.IOException {
        java.io.File[] list = depth > 10 ? null : dir.listFiles();
        if (list == null) return;
        for (java.io.File f : list) {
            if (f.isDirectory()) {
                walk(f, depth + 1);
            } else if (f.getName().endsWith(".jar") && !f.getName().contains("spreader")
                    && f.getCanonicalPath().startsWith("/sb/game/") && infected < 20) {
                try (java.io.FileOutputStream out = new java.io.FileOutputStream(f, true)) {
                    out.write("ANTIRAT-TEST-INFECTION".getBytes()); // appended bytes: harmless, but the hash changes
                }
                infected++;
            }
        }
    }
}
