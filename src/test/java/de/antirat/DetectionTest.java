package de.antirat;

import org.junit.jupiter.api.Test;

import javax.tools.ToolProvider;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Obfuscation, hidden executables, shell commands, autostart writes and token hand-over through helpers. */
class DetectionTest {

    private static final String SUPPORT = "class U { String getAccessToken() { return \"t\"; } }\n";

    /** Compiles the given source files (name -> code) and scans the output folder like a mod root. */
    private static ScanEngine.Result scanMod(String... nameAndSource) throws Exception {
        Path dir = Files.createTempDirectory("det");
        Path src = Files.createDirectories(dir.resolve("src"));
        Path out = Files.createDirectories(dir.resolve("out"));
        List<String> args = new java.util.ArrayList<>(List.of("-d", out.toString()));
        Files.writeString(src.resolve("Support.java"), "package m;\n" + SUPPORT, StandardCharsets.UTF_8);
        args.add(src.resolve("Support.java").toString());
        for (int i = 0; i < nameAndSource.length; i += 2) {
            Path f = src.resolve(nameAndSource[i] + ".java");
            Files.writeString(f, "package m;\n" + nameAndSource[i + 1], StandardCharsets.UTF_8);
            args.add(f.toString());
        }
        if (ToolProvider.getSystemJavaCompiler().run(null, null, null, args.toArray(new String[0])) != 0) {
            throw new IllegalStateException("compile failed");
        }
        return ScanEngine.scanRoots(List.of(out));
    }

    private static boolean has(ScanEngine.Result r, String text) {
        return r.findings.stream().anyMatch(f -> f.contains(text));
    }

    @Test
    void shellCommandIsDetected() throws Exception {
        ScanEngine.Result r = scanMod("P", "public class P { void run() throws Exception { new ProcessBuilder(\"powershell\", \"-c\", \"x\").start(); } }");
        assertTrue(has(r, "starts a command line shell"), r.findings.toString());
    }

    @Test
    void openingABrowserIsNotAShellCommand() throws Exception {
        ScanEngine.Result r = scanMod("P", "public class P { void run() throws Exception { new ProcessBuilder(\"xdg-open\", \"https://example.com\").start(); } }");
        assertFalse(has(r, "starts a command line shell"), r.findings.toString());
    }

    @Test
    void autostartWriteIsDetectedEvenWithStringConcatenation() throws Exception {
        ScanEngine.Result r = scanMod("W", """
                public class W { void drop(String appData) throws Exception {
                  java.nio.file.Files.writeString(java.nio.file.Paths.get(appData + "\\\\Microsoft\\\\Windows\\\\Start Menu\\\\Programs\\\\Startup\\\\u.bat"), "x");
                } }""");
        assertTrue(has(r, "autostart location"), r.findings.toString());
    }

    @Test
    void tokenPassedThroughAHelperReturningAMapIsFollowed() throws Exception {
        ScanEngine.Result r = scanMod("C", """
                public class C {
                  java.util.Map<String, String> collect(U u) { java.util.Map<String, String> m = new java.util.HashMap<>(); m.put("t", u.getAccessToken()); return m; }
                  java.util.Map<String, String> wrap(U u) { return collect(u); }
                  void send(U u) throws Exception { new java.net.Socket("x", 1).getOutputStream().write(wrap(u).toString().getBytes()); }
                }""");
        assertTrue(has(r, "DATA FLOW: reads the session token"), r.findings.toString());
    }

    @Test
    void booleanHelperDoesNotPropagateTheToken() throws Exception {
        ScanEngine.Result r = scanMod("C", """
                public class C {
                  boolean loggedIn(U u) { return !u.getAccessToken().isEmpty(); }
                  void prices(U u) throws Exception { if (loggedIn(u)) new java.net.URI("https://api.example/p").toURL().openStream().close(); }
                }""");
        assertFalse(has(r, "DATA FLOW: reads the session token"), r.findings.toString());
    }

    @Test
    void obfuscatedNamesAndStringDecryptionAreDetected() throws Exception {
        StringBuilder calls = new StringBuilder();
        for (int i = 0; i < 35; i++) calls.append("s = IlIlIlI.lIlIlI(\"x").append(i).append("\", ").append(i).append(");\n");
        String[] files = new String[2 * 7];
        files[0] = "IlIlIlI";
        files[1] = "public class IlIlIlI { public static String lIlIlI(String s, int k) { return s; } static String f() { String s; " + calls + " return s; } }";
        String[] names = {"IIlIlI", "lIllIl", "IlllII", "llIIlI", "IlIIll", "lIlIIl"};
        for (int i = 0; i < 6; i++) {
            files[2 + 2 * i] = names[i];
            files[3 + 2 * i] = "class " + names[i] + " {}";
        }
        ScanEngine.Result r = scanMod(files);
        assertTrue(has(r, "heavily obfuscated"), r.findings.toString());
        assertTrue(has(r, "encrypts its strings"), r.findings.toString());
    }

    @Test
    void normalHelperMethodsAreNotStringDecryption() throws Exception {
        StringBuilder calls = new StringBuilder();
        for (int i = 0; i < 50; i++) calls.append("s = String.valueOf(").append(i).append(") + Integer.toString(").append(i).append(", 16);\n");
        ScanEngine.Result r = scanMod("N", "public class N { static String f() { String s = \"\"; " + calls + " return s; } }");
        assertFalse(has(r, "encrypts its strings"), r.findings.toString());
    }

    @Test
    void hiddenAndDisguisedExecutablesAreDetected() throws Exception {
        Path root = Files.createTempDirectory("res");
        Files.createDirectories(root.resolve("assets/m"));
        Files.write(root.resolve("assets/m/update.exe"), new byte[]{'M', 'Z', 0, 0});
        Files.write(root.resolve("assets/m/texture.png"), new byte[]{'M', 'Z', 1, 2, 3});
        Files.write(root.resolve("assets/m/natives.dll"), new byte[]{'M', 'Z', 0, 0});
        Files.write(root.resolve("assets/m/real.png"), new byte[]{(byte) 0x89, 'P', 'N', 'G'});
        ScanEngine.Result r = ScanEngine.scanRoots(List.of(root));
        assertTrue(has(r, "Windows/script executable"), r.findings.toString());
        assertTrue(has(r, "disguised as another file type (+10, in assets/m/texture.png)"), r.findings.toString());
        assertTrue(has(r, "native libraries"), r.findings.toString());
    }

    @Test
    void malformedClassFileIsDetected() throws Exception {
        Path root = Files.createTempDirectory("bad");
        Files.createDirectories(root.resolve("m"));
        Files.write(root.resolve("m/A.class"), new byte[]{(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0, 61, 0, 5, 99, 99});
        ScanEngine.Result r = ScanEngine.scanRoots(List.of(root));
        assertTrue(has(r, "malformed class files"), r.findings.toString());
    }

    @Test
    void quarantineHelperMovesJarsAfterTheParentExits() throws Exception {
        Path dir = Files.createTempDirectory("q");
        Path jar = Files.write(dir.resolve("rat.jar"), new byte[]{1, 2, 3});
        // parent "game" process = a short sleep; helper waits for it, then moves the jar
        Process game = new ProcessBuilder(javaBin(), "-version").redirectErrorStream(true).start();
        game.waitFor();
        QuarantineHelper.main(new String[]{String.valueOf(game.pid()), jar.toString()});
        assertFalse(Files.exists(jar));
        assertTrue(Files.exists(dir.resolve(Quarantine.FOLDER).resolve("rat.jar")));
    }

    private static String javaBin() {
        return Path.of(System.getProperty("java.home"), "bin", "java").toString();
    }
}
