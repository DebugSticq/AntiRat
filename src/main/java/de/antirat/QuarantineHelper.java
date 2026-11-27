package de.antirat;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;

/**
 * Small helper process started by {@link Quarantine}: waits until the game process has exited
 * (its jars are locked while it runs), then moves the given jars into ".antirat-quarantine" next to them.
 * Runs from AntiRat's own jar - no shell involved.
 * <pre>java -cp antirat.jar de.antirat.QuarantineHelper &lt;game pid&gt; &lt;jar&gt;...</pre>
 */
public final class QuarantineHelper {

    private QuarantineHelper() {}

    public static void main(String[] args) throws Exception {
        if (args.length < 2) return;
        long pid = Long.parseLong(args[0]);
        ProcessHandle.of(pid).ifPresent(h -> h.onExit().join());
        Thread.sleep(1500);
        for (int i = 1; i < args.length; i++) {
            Path jar = Paths.get(args[i]);
            Path dir = jar.getParent().resolve(Quarantine.FOLDER);
            String result = "FAILED";
            for (int attempt = 0; attempt < 10 && Files.exists(jar); attempt++) {
                try {
                    Files.createDirectories(dir);
                    Files.move(jar, dir.resolve(jar.getFileName()), StandardCopyOption.REPLACE_EXISTING);
                    result = "moved";
                } catch (Exception e) {
                    result = "FAILED (" + e + ")";
                    Thread.sleep(1000); // file may still be locked for a moment
                }
            }
            try {
                Files.createDirectories(dir);
                Files.writeString(dir.resolve("quarantine.log"), LocalDateTime.now() + "  " + jar.getFileName() + "  " + result + "\n",
                        StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            } catch (Exception ignored) {
            }
        }
    }
}
