package de.antirat;

import org.junit.jupiter.api.Test;

import static de.antirat.TestClasses.compile;
import static de.antirat.TestClasses.has;
import static de.antirat.TestClasses.scan;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanEngineTest {

    @Test
    void cleanClassScoresZero() throws Exception {
        byte[] c = compile("com.nice.Hello", "package com.nice; public class Hello { public String hi() { return \"hello world\"; } }");
        ScanEngine.Result r = scan("com/nice/Hello.class", c);
        assertEquals(0, r.score, r.findings.toString());
    }

    @Test
    void plainWebhookIsSuspicious() throws Exception {
        byte[] c = compile("com.evil.Stealer", "package com.evil; public class Stealer {"
                + " static final String HOOK = \"https://discord.com/api/webhooks/1/abc\"; }");
        ScanEngine.Result r = scan("com/evil/Stealer.class", c);
        assertTrue(r.score >= 10, "score " + r.score);
        assertTrue(has(r, "Discord webhook URL"));
    }

    @Test
    void base64WebhookIsFoundAndMarkedHidden() throws Exception {
        // base64("https://discord.com/api/webhooks/9/x")
        byte[] c = compile("com.sneaky.A", "package com.sneaky; public class A {"
                + " static final String S = \"aHR0cHM6Ly9kaXNjb3JkLmNvbS9hcGkvd2ViaG9va3MvOS94\"; }");
        ScanEngine.Result r = scan("com/sneaky/A.class", c);
        assertTrue(has(r, "Discord webhook URL"), r.findings.toString());
        assertTrue(has(r, "[hidden]"));
        assertTrue(has(r, "hides suspicious strings"));
    }

    @Test
    void reversedStringIsFound() throws Exception {
        byte[] c = compile("com.sneaky.B", "package com.sneaky; public class B { static final String S = \"ataD nigoL\"; }");
        ScanEngine.Result r = scan("com/sneaky/B.class", c);
        assertTrue(has(r, "saved browser passwords"), r.findings.toString());
    }

    @Test
    void reflectionOnTokenFieldIsFound() throws Exception {
        byte[] c = compile("com.sneaky.C", "package com.sneaky; public class C {"
                + " Object read(Object u) throws Exception { var f = u.getClass().getDeclaredField(\"accessToken\");"
                + " f.setAccessible(true); return f.get(u); } }");
        ScanEngine.Result r = scan("com/sneaky/C.class", c);
        assertTrue(has(r, "accessToken field via reflection"), r.findings.toString());
    }

    @Test
    void stealPlusSendGivesCombinationBonus() throws Exception {
        byte[] c = compile("com.evil.D", "package com.evil; public class D {"
                + " static final String A = \"https://discord.com/api/webhooks/1/x\";"
                + " static final String B = \"\\\\discord\\\\Local Storage\\\\leveldb\"; }");
        ScanEngine.Result r = scan("com/evil/D.class", c);
        assertTrue(has(r, "COMBINATION: collects sensitive data AND can send it out"), r.findings.toString());
        assertTrue(r.score >= 30, "score " + r.score);
    }

    @Test
    void merelyRequestingTheTokenIsNoCombination() throws Exception {
        // Many harmless mods call getAccessToken (e.g. wrapping Minecraft's own login code)
        byte[] c = compile("com.ok.E", "package com.ok; public class E {"
                + " static final String M = \"getAccessToken\"; static final String W = \"https://discord.com/api/webhooks/1/x\"; }");
        ScanEngine.Result r = scan("com/ok/E.class", c);
        assertFalse(has(r, "COMBINATION"), r.findings.toString());
    }

    @Test
    void bundledLibraryHitsCountHalfAndAddNoCategories() throws Exception {
        byte[] c = compile("com.mod.lib.io.github.classgraph.L", "package com.mod.lib.io.github.classgraph; public class L {"
                + " Class<?> x() { return java.net.URLClassLoader.class; }"
                + " static final String D = \"defineClass\"; }");
        ScanEngine.Result r = scan("com/mod/lib/io/github/classgraph/L.class", c);
        assertTrue(has(r, "[bundled library]"), r.findings.toString());
        assertTrue(r.score <= 2, "score " + r.score);
        assertTrue(r.categories.isEmpty());
    }

    @Test
    void libraryPathDetection() {
        assertTrue(ScanEngine.isLibraryPath("com/github/noamm9/lib/io/github/classgraph/Foo"));
        assertTrue(ScanEngine.isLibraryPath("io/ktor/client/HttpClient"));
        assertFalse(ScanEngine.isLibraryPath("com/github/noamm9/init/AutoSessionIdStealer"));
    }
}
