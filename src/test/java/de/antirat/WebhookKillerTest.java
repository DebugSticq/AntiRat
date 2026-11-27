package de.antirat;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static de.antirat.TestClasses.compile;
import static de.antirat.TestClasses.scan;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WebhookKillerTest {

    private static final String HOOK = "https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcdEFGH";

    @Test
    void extractsAndNormalizesWebhooks() {
        List<String> out = new ArrayList<>();
        WebhookKiller.extract("send to https://canary.discordapp.com/api/v10/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcdEFGH now", out);
        assertEquals(List.of(HOOK), out);
    }

    @Test
    void scannerFindsPlainBase64AndReversedWebhooks() throws Exception {
        String b64 = java.util.Base64.getEncoder().encodeToString(HOOK.getBytes());
        String rev = new StringBuilder(HOOK).reverse().toString();
        for (String constant : new String[]{HOOK, b64, rev}) {
            byte[] c = compile("com.evil.W", "package com.evil; public class W { static final String S = \"" + constant + "\"; }");
            ScanEngine.Result r = scan("com/evil/W.class", c);
            assertEquals(Set.of(HOOK), r.webhooks, "for constant " + constant);
        }
    }

    @Test
    void maskHidesTheSecret() {
        String m = WebhookKiller.mask(HOOK);
        assertFalse(m.contains("QrStUvWx"), m);
        assertTrue(m.startsWith("discord.com/api/webhooks/123456789012345678/AbCd..."), m);
    }

    @Test
    void refusesNonDiscordUrls() throws Exception {
        WebhookKiller.Result r = WebhookKiller.deactivate("https://example.com/api/webhooks/1/2", "x", java.net.ProxySelector.of(null)).get();
        assertEquals(WebhookKiller.Outcome.FAILED, r.outcome());
    }

    @Test
    void sendsExactlyOneDeleteAndReadsTheResult() throws Exception {
        AtomicReference<String> method = new AtomicReference<>();
        List<Integer> bodies = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            method.set(ex.getRequestMethod());
            bodies.add(ex.getRequestBody().readAllBytes().length);
            ex.sendResponseHeaders(204, -1);
            ex.close();
        });
        server.start();
        try {
            URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/api/webhooks/1/x");
            WebhookKiller.Result r = WebhookKiller.send(uri, ProxySelector.of(null));
            assertEquals(WebhookKiller.Outcome.DELETED, r.outcome(), r.detail());
            assertEquals("DELETE", method.get());
            assertEquals(List.of(0), bodies, "no message body is ever sent");
        } finally {
            server.stop(0);
        }
    }
}
