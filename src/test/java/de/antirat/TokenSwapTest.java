package de.antirat;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class TokenSwapTest {

    @Test
    void fakeTokenIsSwappedOnlyForMojangLogin() {
        TokenVault.store("eyJrealtoken-abcdefghijklmnopqrstuvwxyz");
        assertEquals("eyJrealtoken-abcdefghijklmnopqrstuvwxyz", TokenGuard.restoreForMojang(TokenVault.PLACEHOLDER), "fake -> real");
        assertEquals("some-other-token", TokenGuard.restoreForMojang("some-other-token"), "other tokens untouched");
        assertEquals(null, TokenGuard.restoreForMojang(null), "null untouched");
    }
}
