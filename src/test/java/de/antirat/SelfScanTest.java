package de.antirat;

import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** AntiRat itself must never look like a rat to scanners (its indicator strings are stored encoded). */
class SelfScanTest {

    @Test
    void antiratDoesNotLookLikeARat() throws Exception {
        Path classes = Paths.get(ScanEngine.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        ScanEngine.Result r = ScanEngine.scanRoots(List.of(classes));
        // only the mixin target name getAccessToken (+2) is allowed
        assertTrue(r.score <= 2, "AntiRat self-scan: " + r.score + " " + r.findings);
    }
}
