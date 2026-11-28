package de.antirat;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleSetTest {

    @Test
    void bundledRulesLoad() {
        RuleSet r = RuleSet.get();
        assertEquals("bundled", r.source);
        assertTrue(r.rules.size() >= 40, "rules: " + r.rules.size());
        assertFalse(r.webhookHosts.isEmpty());
        assertFalse(r.constant("tokenkey").isEmpty());
        assertTrue(r.rules.stream().noneMatch(x -> x.needle().startsWith("<")), "synthetic rules must not be in rules.txt");
    }

    @Test
    void encodeDecodeRoundTrip() {
        byte[] plain = "version|7\nrule|5|EXFIL|example-needle|desc\n".getBytes(StandardCharsets.UTF_8);
        byte[] enc = RuleSet.encode(plain);
        assertFalse(new String(enc, StandardCharsets.ISO_8859_1).contains("example-needle"), "encoded file must not contain plain text");
        RuleSet r = RuleSet.parse(new String(RuleSet.decode(enc), StandardCharsets.UTF_8), "test");
        assertEquals(7, r.version);
        assertEquals("example-needle", r.rules.get(0).needle());
    }

    @Test
    void trustEntriesAreParsedAndBlocklistWins() {
        String good = "a".repeat(64);
        String both = "b".repeat(64);
        RuleSet r = RuleSet.parse("""
                version|5
                rule|1|EXFIL|x|y
                trust|%s|skyblocker|5.2.0|Reviewed 2026-11-28 (#12)
                trust|%s|evil|1.0|oops
                hash|%s|known rat
                trust|deadbeef|short|1|ignored, not a sha256
                """.formatted(good.toUpperCase(), both, both), "test");
        RuleSet.Trust t = r.trusted.get(good);
        assertEquals("skyblocker", t.modId());
        assertEquals("5.2.0", t.version());
        assertEquals("Reviewed 2026-11-28 (#12)", t.note());
        assertFalse(r.trusted.containsKey(both), "a blocklisted hash must never count as reviewed");
        assertEquals(1, r.trusted.size());
        assertEquals(null, Reviewed.lookup(good, java.util.Set.of(good)), "user blocklist overrides the review too");
    }

    @Test
    void signatureCheckAcceptsOnlyTheRightKey() throws Exception {
        KeyPair good = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair evil = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] data = RuleSet.encode("version|99\nrule|1|EXFIL|x|y\n".getBytes(StandardCharsets.UTF_8));
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(good.getPrivate());
        s.update(data);
        byte[] sig = s.sign();
        assertTrue(RuleSet.verify(data, sig, good.getPublic()));
        assertFalse(RuleSet.verify(data, sig, evil.getPublic()), "signature from another key must fail");
        data[10] ^= 1;
        assertFalse(RuleSet.verify(data, sig, good.getPublic()), "tampered data must fail");
    }

    @Test
    void miniJsonParsesTypicalModrinthResponse() {
        Map<String, Object> m = MiniJson.parseObject("""
                {"abc": {"project_id": "P1", "version_number": "1.2.3", "files": [{"url": "x\\u0041"}], "featured": true, "n": 5}}
                """);
        Map<?, ?> v = (Map<?, ?>) m.get("abc");
        assertEquals("P1", v.get("project_id"));
        assertEquals("1.2.3", v.get("version_number"));
        assertEquals("xA", ((Map<?, ?>) ((List<?>) v.get("files")).get(0)).get("url"));
        assertEquals(Boolean.TRUE, v.get("featured"));
        assertEquals(5.0, v.get("n"));
        assertEquals("\"a\\\"b\\nc\"", MiniJson.quote("a\"b\nc"));
    }
}
