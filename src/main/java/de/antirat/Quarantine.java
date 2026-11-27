package de.antirat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Moves mod jars into mods/.antirat-quarantine. A running game keeps its mod jars open (on Windows they are
 * locked), so the move is done by a small helper process (AntiRat's own jar) that waits until the game has exited.
 * Quarantined jars can be restored by moving them back into the mods folder.
 */
public final class Quarantine {

    public static final String FOLDER = ".antirat-quarantine";
    private static final Set<Path> SCHEDULED = new LinkedHashSet<>();

    private Quarantine() {}

    /** Standalone scanner: the game is not running, so the jar can be moved right away. */
    public static Path moveNow(Path jar) throws java.io.IOException {
        Path dir = jar.getParent().resolve(FOLDER);
        Files.createDirectories(dir);
        Path target = dir.resolve(jar.getFileName());
        Files.move(jar, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        AntiRatLog.alert("Quarantined: " + jar + " -> " + target);
        Stats.increment(Stats.QUARANTINED);
        return target;
    }

    public static synchronized boolean isScheduled(Path jar) {
        return SCHEDULED.contains(jar);
    }

    /**
     * Schedules the jars to be moved as soon as the game process exits.
     * @return true if the helper was started
     */
    public static synchronized boolean schedule(Collection<Path> jars) {
        List<Path> todo = new ArrayList<>();
        for (Path p : jars) if (p != null && Files.isRegularFile(p) && !SCHEDULED.contains(p)) todo.add(p);
        if (todo.isEmpty()) return false;
        try {
            // Start a second Java process from AntiRat's own jar that waits for the game to exit, then moves the jars.
            Path self = Paths.get(QuarantineHelper.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            String java = ProcessHandle.current().info().command().orElseGet(() ->
                    Paths.get(System.getProperty("java.home"), "bin",
                            System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win") ? "javaw.exe" : "java").toString());
            List<String> cmd = new ArrayList<>(List.of(java, "-cp", self.toString(), QuarantineHelper.class.getName(),
                    String.valueOf(ProcessHandle.current().pid())));
            for (Path jar : todo) cmd.add(jar.toAbsolutePath().toString());
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD);
            pb.start();
            SCHEDULED.addAll(todo);
            Stats.add(Stats.QUARANTINED, todo.size());
            AntiRatLog.alert("Quarantine scheduled (after the game closes): " + todo);
            return true;
        } catch (Exception e) {
            AntiRatLog.warn("Could not schedule quarantine: " + e);
            return false;
        }
    }
}
