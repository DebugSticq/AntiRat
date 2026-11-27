package de.antirat;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Logs to the normal Minecraft log (slf4j, if available) and additionally to a log file.
 * In the standalone scanner slf4j is not on the classpath; then output goes to stdout only.
 */
public final class AntiRatLog {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final Sink SINK = createSink();
    private static Path file;
    private static volatile boolean quiet;

    private AntiRatLog() {}

    private interface Sink {
        void info(String s);

        void warn(String s);

        void error(String s);
    }

    /** Only loaded when slf4j exists. */
    private static final class Slf4jSink implements Sink {
        private final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger("AntiRat");

        public void info(String s) {
            log.info(s);
        }

        public void warn(String s) {
            log.warn(s);
        }

        public void error(String s) {
            log.error(s);
        }
    }

    private static Sink createSink() {
        try {
            Class.forName("org.slf4j.LoggerFactory", false, AntiRatLog.class.getClassLoader());
            return new Slf4jSink();
        } catch (Throwable t) {
            return new Sink() {
                public void info(String s) {
                    if (!quiet) System.out.println("[AntiRat] " + s);
                }

                public void warn(String s) {
                    if (!quiet) System.out.println("[AntiRat] WARN " + s);
                }

                public void error(String s) {
                    if (!quiet) System.out.println("[AntiRat] " + s);
                }
            };
        }
    }

    /** Standalone scanner: no console spam. */
    public static void setQuiet(boolean q) {
        quiet = q;
    }

    public static synchronized void init(Path gameDir) {
        initFile(gameDir.resolve("logs").resolve("antirat.log"));
    }

    public static synchronized void initFile(Path logFile) {
        try {
            Files.createDirectories(logFile.getParent());
            file = logFile;
            Files.writeString(file, "=== AntiRat log " + LocalDateTime.now().format(TIME) + " ===\n",
                    StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
                    StandardOpenOption.WRITE);
        } catch (Exception e) {
            file = null;
            SINK.warn("Could not create " + logFile + ": " + e);
        }
    }

    public static Path file() {
        return file;
    }

    public static void info(String msg) {
        SINK.info(msg);
        write("INFO ", msg);
    }

    public static void warn(String msg) {
        SINK.warn(msg);
        write("WARN ", msg);
    }

    /** Security-relevant event. */
    public static void alert(String msg) {
        SINK.error("[ALERT] " + msg);
        write("ALERT", msg);
    }

    private static synchronized void write(String level, String msg) {
        if (file == null) return;
        try {
            Files.writeString(file, "[" + LocalDateTime.now().format(TIME) + "] [" + level + "] " + msg + "\n",
                    StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (Exception ignored) {
        }
    }
}
