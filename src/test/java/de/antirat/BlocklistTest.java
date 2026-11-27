package de.antirat;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BlocklistTest {

    @Test
    void publishedRatHashesAreBundled() {
        Set<String> b = Blocklist.bundled();
        // Check Point, Stargazers stage 1
        assertTrue(Blocklist.matches(b, null, "05b143fd7061bdd317bd42c373c5352bec351a44fa849ded58236013126d2963"));
        // fractureiser stage 1 (SHA-1 only), upper case input
        assertTrue(Blocklist.matches(b, "DC43C4685C3F47808AC207D1667CC1EB915B2D82", null));
        assertTrue(b.size() > 80);
    }

    @Test
    void unknownFilesDoNotMatch() {
        assertFalse(Blocklist.matches(Blocklist.bundled(), "0000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000"));
        assertFalse(Blocklist.matches(Blocklist.bundled(), null, null));
    }
}
