package de.antirat;

import java.util.List;
import java.util.Locale;

/**
 * Indicators that typically appear as strings in the bytecode of rats (token/password stealers hidden in mods).
 * Each rule counts once per mod. Single indicators are weak on purpose - the real signal comes from
 * COMBINATIONS (see {@link ScanEngine}), e.g. "reads account data" + "can send data out".
 */
public final class ScanRules {

    /** Bump when the scanning logic changes -> scan cache is discarded (rule changes bump RuleSet.version). */
    static final int VERSION = 6;

    public enum Category {
        /** ways to send data out (webhooks, bot APIs, tunnels, upload services) */
        EXFIL,
        /** Minecraft account / launcher credentials */
        ACCOUNT,
        /** Discord tokens */
        DISCORD,
        /** browser passwords / cookies */
        BROWSER,
        /** crypto wallets, messenger sessions */
        WALLET,
        /** loading extra code at runtime */
        LOADER,
        /** autostart / persistence */
        PERSIST,
        /** spying / recon */
        RECON,
        /** string hiding */
        OBFUSCATION
    }

    public record Rule(String needle, int weight, Category category, String description) {
        public Rule {
            needle = needle.toLowerCase(Locale.ROOT);
        }
    }

    /** The indicator rules (loaded from the encoded rules resource, see {@link RuleSet}). */
    static List<Rule> rules() {
        return RuleSet.get().rules;
    }

    // Synthetic rules produced by the engine
    static final Rule HIDDEN_STRINGS = new Rule("<hidden-strings>", 4, Category.OBFUSCATION, "hides suspicious strings (encrypted, Base64 or reversed)");
    static final Rule TOKEN_REFLECTION = new Rule("<token-reflection>", 8, Category.ACCOUNT, "reads the accessToken field via reflection");
    static final Rule EMBEDDED_JAR = new Rule("<embedded-jar>", 3, Category.LOADER, "jar file hidden as a resource");
    static final Rule COMBO_STEAL_AND_SEND = new Rule("<combo-steal-send>", 10, Category.EXFIL, "COMBINATION: collects sensitive data AND can send it out");
    static final Rule COMBO_STEAL_AND_PERSIST = new Rule("<combo-steal-persist>", 5, Category.PERSIST, "COMBINATION: collects sensitive data AND installs itself");
    static final Rule COMBO_LOAD_AND_SEND = new Rule("<combo-load-send>", 4, Category.LOADER, "COMBINATION: loads extra code AND talks to exfiltration services");
    static final Rule FLOW_TOKEN_TO_NETWORK = new Rule("<flow-token-network>", 12, Category.EXFIL,
            "DATA FLOW: reads the session token and sends network requests on the same code path");
    static final Rule EMBEDDED_EXECUTABLE = new Rule("<embedded-exe>", 8, Category.PERSIST,
            "contains a Windows/script executable (.exe/.bat/.ps1/.vbs/...)");
    static final Rule EMBEDDED_NATIVE = new Rule("<embedded-native>", 2, Category.LOADER,
            "contains native libraries (.dll/.so/.dylib)");
    static final Rule DISGUISED_EXECUTABLE = new Rule("<disguised-exe>", 10, Category.PERSIST,
            "contains an executable disguised as another file type");
    static final Rule OBFUSCATED_NAMES = new Rule("<obfuscated-names>", 4, Category.OBFUSCATION,
            "heavily obfuscated class/method names");
    static final Rule MALFORMED_CLASSES = new Rule("<malformed-classes>", 3, Category.OBFUSCATION,
            "contains malformed class files (anti-analysis trick)");
    static final Rule STRING_DECRYPTION = new Rule("<string-decryption>", 4, Category.OBFUSCATION,
            "encrypts its strings (many calls to string-decryption helpers)");
    // weight 3: self-updaters and "open in editor" features also start shells - only combinations are alarming
    static final Rule SHELL_COMMAND = new Rule("<shell-command>", 3, Category.PERSIST,
            "DATA FLOW: starts a command line shell or system tool");
    static final Rule PERSIST_WRITE = new Rule("<persist-write>", 8, Category.PERSIST,
            "DATA FLOW: writes files to an autostart location");
    static final Rule COMBO_HIDE_AND_STEAL = new Rule("<combo-hide-steal>", 5, Category.OBFUSCATION,
            "COMBINATION: hides its code AND touches sensitive data or exfiltration");
    static final Rule NOT_ON_MODRINTH = new Rule("<not-on-modrinth>", 3, Category.RECON, "this exact file is not published on Modrinth");
    static final Rule BLOCKLISTED = new Rule("<blocklisted>", 100, Category.EXFIL, "KNOWN RAT: file hash is on the blocklist");

    /**
     * Package fragments of libraries that mods commonly bundle (shade). Hits only found inside these
     * count half, because e.g. ClassGraph legitimately uses URLClassLoader.
     */
    static final List<String> LIBRARY_MARKERS = List.of(
            "/lib/", "/libs/", "/shadow/", "/shaded/", "/repack", "/relocated/", "/thirdparty/", "/deps/",
            "io/github/classgraph/", "io/ktor/", "okhttp3/", "okio/", "kotlin/", "kotlinx/", "com/google/",
            "org/apache/", "org/jetbrains/", "io/netty/", "org/slf4j/", "com/fasterxml/", "org/objectweb/",
            "net/bytebuddy/", "javassist/", "org/yaml/", "com/electronwill/", "org/json/", "com/squareup/",
            "org/bouncycastle/", "com/sun/jna/", "org/lwjgl/"
    );

    private ScanRules() {}
}
