package de.antirat;

import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SelfCheckTest {

    @Test
    void versionsCompareNumerically() {
        assertTrue(SelfCheck.compare("1.10.0", "1.9.2") > 0);
        assertTrue(SelfCheck.compare("1.3.0", "1.3.1") < 0);
        assertEquals(0, SelfCheck.compare("1.3", "1.3.0"));
    }

    @Test
    void languageCycleCoversAllLanguages() {
        String s = "auto";
        StringBuilder seen = new StringBuilder();
        for (int i = 0; i < Lang.SUPPORTED.size() + 1; i++) {
            s = Lang.next(s);
            seen.append(s).append(' ');
        }
        assertEquals("en de fr es auto ", seen.toString());
    }

    @Test
    void everyLanguageHasEveryKey() throws Exception {
        Set<String> en = load("en_us").keySet();
        for (String f : new String[]{"de_de", "fr_fr", "es_es"}) {
            Map<String, Object> m = load(f);
            for (String k : en) assertTrue(m.containsKey(k), f + " is missing " + k);
        }
    }

    @Test
    void projectPropertiesNameTheRepository() {
        assertNotNull(SelfCheck.repo());
        assertTrue(SelfCheck.project().getProperty("rulesUrl", "").startsWith("https://"));
    }

    private static Map<String, Object> load(String name) throws Exception {
        try (InputStream in = SelfCheckTest.class.getResourceAsStream("/assets/antirat/lang/" + name + ".json")) {
            return MiniJson.parseObject(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }
}
