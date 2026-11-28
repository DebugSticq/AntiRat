package de.antirat;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/**
 * Holds the real session token. It is only kept XOR-masked in memory, so that simply scanning
 * fields via reflection does not find a plain-text token.
 */
final class TokenVault {
    /**
     * What untrusted mods get to see instead: a random, real-looking token generated per launch.
     * It doubles as a honeytoken - if it ever shows up in an outgoing request, a mod is exfiltrating it.
     */
    static final String PLACEHOLDER = generateFakeToken();

    private static byte[] key;
    private static byte[] data;
    private static volatile int version;

    private TokenVault() {}

    private static String generateFakeToken() {
        SecureRandom rnd = new SecureRandom();
        java.util.Base64.Encoder b64 = java.util.Base64.getUrlEncoder().withoutPadding();
        byte[] payload = new byte[96];
        byte[] sig = new byte[32];
        rnd.nextBytes(payload);
        rnd.nextBytes(sig);
        return "eyJhbGciOiJIUzI1NiJ9." + b64.encodeToString(payload) + "." + b64.encodeToString(sig);
    }

    /** True if the text contains the fake token (or a large prefix of it). */
    static boolean containsPlaceholder(String text) {
        return text != null && text.contains(PLACEHOLDER.substring(0, 48));
    }

    static synchronized void store(String token) {
        if (token == null || token.isEmpty() || PLACEHOLDER.equals(token)) return;
        byte[] plain = token.getBytes(StandardCharsets.UTF_8);
        byte[] k = new byte[plain.length];
        new SecureRandom().nextBytes(k);
        for (int i = 0; i < plain.length; i++) plain[i] ^= k[i];
        key = k;
        data = plain;
        version++;
    }

    /** Changes whenever a (new) real token is stored - lets callers cache derived data cheaply. */
    static int version() {
        return version;
    }

    static synchronized boolean has() {
        return data != null;
    }

    static synchronized String reveal() {
        if (data == null) return null;
        byte[] out = new byte[data.length];
        for (int i = 0; i < data.length; i++) out[i] = (byte) (data[i] ^ key[i]);
        return new String(out, StandardCharsets.UTF_8);
    }
}
