package de.antirat;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetworkRulesTest {

    private static String classify(String host, String path) {
        return NetworkGuard.classify(host, path, List.of(), List.of());
    }

    @Test
    void discordWebhooksAreBlocked() {
        assertNotNull(classify("discord.com", "/api/webhooks/123/abc"));
        assertNotNull(classify("canary.discord.com", "/api/v10/webhooks/1/x"));
        assertNotNull(classify("DISCORDAPP.COM", "/api/webhooks/1/x"));
    }

    @Test
    void normalDiscordTrafficIsAllowed() {
        assertNull(classify("discord.com", "/invite/abc"));
        assertNull(classify("cdn.discordapp.com", "/attachments/1/2/img.png"));
    }

    @Test
    void exfiltrationServicesAreBlocked() {
        assertNotNull(classify("api.telegram.org", "/bot123:abc/sendDocument"));
        assertNotNull(classify("abcd.ngrok-free.app", "/"));
        assertNotNull(classify("x.trycloudflare.com", "/upload"));
    }

    @Test
    void lookalikeDomainsAreNotMatched() {
        assertNull(classify("notngrok.io.example.com", "/"));
        assertNull(classify("api.modrinth.com", "/v2/version_files"));
    }

    @Test
    void allowedHostsWin() {
        assertNull(NetworkGuard.classify("api.telegram.org", "/bot1/x", List.of("api.telegram.org"), List.of()));
    }

    @Test
    void extraBlockedHostsWithPath() {
        assertNotNull(NetworkGuard.classify("example.com", "/upload/x", List.of(), List.of("example.com/upload")));
        assertNull(NetworkGuard.classify("example.com", "/download", List.of(), List.of("example.com/upload")));
    }

    @Test
    void fakeTokenLooksRealAndIsDetectable() {
        String fake = TokenVault.PLACEHOLDER;
        assertTrue(fake.startsWith("eyJ"));
        assertTrue(fake.split("\\.").length == 3);
        assertFalse(fake.toLowerCase().contains("antirat"));
        assertTrue(TokenVault.containsPlaceholder("https://evil.example/c?t=" + fake));
        assertNotEquals(fake, TokenVault.reveal());
    }
}
