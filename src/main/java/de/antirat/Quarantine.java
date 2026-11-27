package de.antirat;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Moves mod jars into mods/.antirat-quarantine. A running game keeps its mod jars open (on Windows they are
 * locked), so the move is done by a small helper script that waits until the game has exited.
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
            boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
            long pid = ProcessHandle.current().pid();
            Path dir = todo.get(0).getParent();
            Path script = Files.createTempFile("antirat-quarantine-", windows ? ".bat" : ".sh");
            StringBuilder sb = new StringBuilder();
            if (windows) {
                sb.append("@echo off\r\n");
                sb.append(":wait\r\n");
                sb.append("tasklist /FI \"PID eq ").append(pid).append("\" 2>nul | find \"").append(pid).append("\" >nul\r\n");
                sb.append("if not errorlevel 1 (ping -n 2 127.0.0.1 >nul & goto wait)\r\n");
                for (Path jar : todo) {
                    Path q = jar.getParent().resolve(FOLDER);
                    sb.append("if not exist \"").append(q).append("\" mkdir \"").append(q).append("\"\r\n");
                    sb.append("move /Y \"").append(jar).append("\" \"").append(q).append(File.separator).append("\" >nul\r\n");
                }
                sb.append("del \"%~f0\"\r\n");
            } else {
                sb.append("#!/bin/sh\n");
                sb.append("while kill -0 ").append(pid).append(" 2>/dev/null; do sleep 1; done\n");
                for (Path jar : todo) {
                    Path q = jar.getParent().resolve(FOLDER);
                    sb.append("mkdir -p '").append(q).append("'\n");
                    sb.append("mv -f '").append(jar).append("' '").append(q).append("/'\n");
                }
                sb.append("rm -f \"$0\"\n");
            }
            Files.writeString(script, sb.toString(), StandardCharsets.UTF_8);
            ProcessBuilder pb = windows
                    ? new ProcessBuilder("cmd.exe", "/c", "start", "", "/min", script.toString())
                    : new ProcessBuilder("sh", script.toString());
            pb.directory(dir.toFile());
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
