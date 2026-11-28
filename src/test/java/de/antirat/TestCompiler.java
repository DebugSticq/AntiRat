package de.antirat;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Compiles small Java sources at test time (for obfuscated/malicious-looking test classes we don't want in the repo as .class). */
public final class TestCompiler {

    private TestCompiler() {}

    /** @param sources path inside the source tree (e.g. "rat/Foo.java") -> code. @return directory with the classes */
    public static Path compile(Map<String, String> sources) throws Exception {
        Path src = Files.createTempDirectory("antirat-src");
        Path out = Files.createTempDirectory("antirat-classes");
        List<String> args = new ArrayList<>(List.of("--release", "21", "-nowarn", "-d", out.toString()));
        for (Map.Entry<String, String> e : sources.entrySet()) {
            Path f = src.resolve(e.getKey());
            Files.createDirectories(f.getParent());
            Files.writeString(f, e.getValue());
            args.add(f.toString());
        }
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        if (javac == null) throw new IllegalStateException("tests need a JDK");
        int rc = javac.run(null, null, null, args.toArray(new String[0]));
        if (rc != 0) throw new IllegalStateException("compile failed");
        return out;
    }

    /** XOR with a key, written as octal escapes. */
    public static String xor(String s, int key) {
        StringBuilder b = new StringBuilder();
        for (char ch : s.toCharArray()) b.append(String.format("\\%03o", (int) (ch ^ key)));
        return b.toString();
    }
}
