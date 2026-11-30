// A normal mod: writes and reads its own config, looks at the OS and CPU like many mods do. Expected: nothing.
public final class Main extends Base {
    void run() throws Exception {
        java.nio.file.Path cfg = java.nio.file.Path.of("config", "antirat-clean-test.json");
        java.nio.file.Files.createDirectories(cfg.getParent());
        java.nio.file.Files.writeString(cfg, "{\"enabled\":true,\"os\":" + json(System.getProperty("os.name")) + ",\"cores\":"
                + Runtime.getRuntime().availableProcessors() + "}");
        System.out.println("[antirat-test] clean config " + java.nio.file.Files.readString(cfg).length() + " bytes");
    }
}
