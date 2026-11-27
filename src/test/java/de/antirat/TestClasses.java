package de.antirat;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Compiles small Java sources at test time, so tests can feed real class files to the scanner. */
final class TestClasses {

    private TestClasses() {}

    /** @param fqcn e.g. "com.evil.Stealer" */
    static byte[] compile(String fqcn, String source) throws Exception {
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        if (javac == null) throw new IllegalStateException("Tests need a JDK (javac)");
        Path dir = Files.createTempDirectory("antirat-test");
        Path src = dir.resolve(fqcn.substring(fqcn.lastIndexOf('.') + 1) + ".java");
        Files.writeString(src, source, StandardCharsets.UTF_8);
        int rc = javac.run(null, null, null, "-d", dir.toString(), src.toString());
        if (rc != 0) throw new IllegalStateException("compilation failed for " + fqcn);
        return Files.readAllBytes(dir.resolve(fqcn.replace('.', '/') + ".class"));
    }

    static ScanEngine.Result scan(String path, byte[] cls) {
        ScanEngine e = new ScanEngine();
        e.acceptClass(cls, path);
        return e.finish();
    }

    static boolean has(ScanEngine.Result r, String text) {
        return r.findings.stream().anyMatch(f -> f.contains(text));
    }
}
