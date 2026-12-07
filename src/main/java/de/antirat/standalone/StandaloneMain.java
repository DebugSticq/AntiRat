package de.antirat.standalone;

import de.antirat.AntiRatLog;
import de.antirat.IssueReport;
import de.antirat.Lang;
import de.antirat.MiniJson;
import de.antirat.RuleSet;
import de.antirat.WebhookKiller;

import java.awt.GraphicsEnvironment;
import java.io.BufferedReader;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Entry point when the mod jar is started directly ("java -jar antirat.jar" or double-click).
 * <pre>
 *   (no arguments)              scanner window
 *   --cli [folders...]          scan in the console (no folders = all launchers found); exit code 2 = suspicious mods
 *   --lang en|de|fr|es               language
 *   --no-modrinth               skip the Modrinth check
 *   --keygen &lt;folder&gt;          create a key pair for signed rule updates
 *   --encode rules.txt out.bin  encode a rules file
 *   --sign rules.bin key.pem    sign an encoded rules file (writes rules.bin.sig)
 * </pre>
 */
public final class StandaloneMain {

    private StandaloneMain() {}

    public static void main(String[] args) throws Exception {
        List<String> a = new ArrayList<>(List.of(args));
        String lang = "auto";
        int li = a.indexOf("--lang");
        if (li >= 0 && li + 1 < a.size()) {
            lang = a.get(li + 1);
            a.remove(li + 1);
            a.remove(li);
        }
        Lang.init(null, lang);
        boolean modrinth = !a.remove("--no-modrinth");

        if (a.contains("--help") || a.contains("-h")) {
            System.out.println(usage());
            return;
        }
        if (!a.isEmpty() && a.get(0).equals("--keygen")) {
            keygen(Paths.get(a.size() > 1 ? a.get(1) : "."));
            return;
        }
        if (!a.isEmpty() && a.get(0).equals("--encode") && a.size() == 3) {
            Files.write(Paths.get(a.get(2)), RuleSet.encode(Files.readAllBytes(Paths.get(a.get(1)))));
            RuleSet.parse(Files.readString(Paths.get(a.get(1))), a.get(1)); // validate
            System.out.println("Encoded " + a.get(1) + " -> " + a.get(2));
            return;
        }
        if (!a.isEmpty() && a.get(0).equals("--sign") && a.size() == 3) {
            sign(Paths.get(a.get(1)), Paths.get(a.get(2)));
            return;
        }
        int rc = a.indexOf("--rules-cache");
        if (rc >= 0 && rc + 1 < a.size()) {
            RuleSet.useCachedUpdate(Paths.get(a.get(rc + 1)));
            a.remove(rc + 1);
            a.remove(rc);
        }
        if (!a.isEmpty() && a.get(0).equals("--json")) {
            AntiRatLog.setQuiet(true);
            utf8Out().println(JsonOutput.scan(a.subList(1, a.size()), modrinth));
            return;
        }
        if (!a.isEmpty() && a.get(0).equals("--json-blocklist")) {
            AntiRatLog.setQuiet(true);
            utf8Out().println(JsonOutput.blocklist());
            return;
        }
        if (!a.isEmpty() && a.get(0).equals("--serve")) {
            AntiRatLog.setQuiet(true);
            serve();
            return;
        }
        boolean cli = a.remove("--cli");
        if (cli || GraphicsEnvironment.isHeadless()) {
            System.exit(runCli(a, modrinth));
        }
        Path log = Paths.get(System.getProperty("user.home"), ".antirat", "scanner.log");
        AntiRatLog.initFile(log);
        AntiRatLog.setQuiet(true);
        ScannerWindow.open(modrinth);
    }

    /**
     * Long-running mode for the Discord bot: the JVM and the rules stay loaded, so a scan takes milliseconds
     * instead of a JVM start. One request per line on stdin (tab-separated), one answer per line on stdout:
     * <pre>
     *   scan &lt;id&gt; &lt;1|0 modrinth&gt; &lt;file.jar&gt;   -> &lt;id&gt; TAB {same JSON as --json}
     *   blocklist &lt;id&gt;                          -> &lt;id&gt; TAB {same JSON as --json-blocklist}
     *   ping &lt;id&gt;                               -> &lt;id&gt; TAB pong
     * </pre>
     * The first line is "ready TAB version". End of input (or "quit") stops it.
     */
    private static void serve() throws IOException {
        PrintStream out = utf8Out();
        // anything else that prints must not break the protocol
        System.setOut(new PrintStream(new FileOutputStream(FileDescriptor.err), true, StandardCharsets.UTF_8));
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        out.println("ready\t" + IssueReport.version());
        String line;
        while ((line = in.readLine()) != null) {
            String[] p = line.split("\t", 4);
            if (p.length < 2) continue;
            String id = p[1];
            try {
                switch (p[0]) {
                    case "ping" -> out.println(id + "\tpong");
                    case "scan" -> out.println(id + "\t" + (p.length < 4 ? "{\"error\":\"no file\"}"
                            : JsonOutput.scan(List.of(p[3]), "1".equals(p[2]))));
                    case "blocklist" -> out.println(id + "\t" + JsonOutput.blocklist());
                    case "quit" -> { return; }
                    default -> out.println(id + "\t{\"error\":\"unknown command\"}");
                }
            } catch (Throwable t) {
                out.println(id + "\t{\"error\":" + MiniJson.quote(String.valueOf(t)) + "}");
                if (t instanceof OutOfMemoryError) return; // the bot starts a fresh one
            }
        }
    }

    /** JSON is always UTF-8, whatever the console encoding is. */
    private static java.io.PrintStream utf8Out() {
        return new java.io.PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.out), true, StandardCharsets.UTF_8);
    }

    static String usage() {
        return """
                AntiRat %s - scanner for rat mods

                  java -jar antirat.jar                    open the scanner window
                  java -jar antirat.jar --cli [folders]    scan in the console (default: all launchers found)
                      --no-modrinth                        skip the Modrinth check
                      --lang en|de|fr|es                        language
                  java -jar antirat.jar --json [--no-modrinth] <file.jar>...   scan single jars, print JSON
                  java -jar antirat.jar --json-blocklist   print the hash blocklist with notes as JSON
                  java -jar antirat.jar --serve            keep running, answer scan requests on stdin (for the bot)
                      --rules-cache <folder>               use a downloaded, signed rules.bin from this folder
                  java -jar antirat.jar --keygen <folder>  create a key pair for signed rule updates
                  java -jar antirat.jar --encode rules.txt rules.bin
                  java -jar antirat.jar --sign rules.bin private-key.txt
                """.formatted(IssueReport.version());
    }

    private static int runCli(List<String> folders, boolean modrinth) {
        List<LauncherLocator.Location> locs = new ArrayList<>();
        if (folders.isEmpty()) {
            locs.addAll(LauncherLocator.find());
        } else {
            for (String f : folders) {
                Path p = Paths.get(f).toAbsolutePath().normalize();
                if (Files.isDirectory(p)) locs.add(new LauncherLocator.Location("folder", p.getFileName().toString(), p));
                else System.err.println("Not a folder: " + f);
            }
        }
        if (locs.isEmpty()) {
            System.out.println(Lang.t("sa.noFolders"));
            return 1;
        }
        System.out.println("AntiRat " + IssueReport.version() + " | rules v" + RuleSet.get().version + " | " + locs.size() + " mods folder(s)");
        for (LauncherLocator.Location l : locs) System.out.println("  " + l.launcher() + " / " + l.instance() + ": " + l.modsDir());
        if (modrinth) {
            de.antirat.SelfCheck.run(true, null);
            System.out.println(Lang.t("sa.integrity", Lang.t("self.int." + de.antirat.SelfCheck.integrity().name().toLowerCase(java.util.Locale.ROOT))));
            String newer = de.antirat.SelfCheck.newerVersion();
            if (newer != null) System.out.println(Lang.t("self.updateShort", newer, de.antirat.SelfCheck.version()));
        }
        List<StandaloneScanner.JarResult> results = StandaloneScanner.scan(locs, modrinth, null);
        int suspicious = 0;
        System.out.println();
        for (StandaloneScanner.JarResult r : results) {
            boolean bad = r.score >= StandaloneScanner.THRESHOLD;
            if (bad) suspicious++;
            if (r.score <= 0 && r.error == null) continue;
            System.out.printf("%s %3d  %-40s %s / %s%n", bad ? "!!" : "  ", r.score, r.name + " (" + r.modId + ")",
                    r.location.launcher(), r.location.instance());
            System.out.println("        " + r.file.getFileName() + "  sha256=" + r.sha256 + "  modrinth=" + r.modrinth);
            r.findings.forEach(f -> System.out.println("        - " + f));
            r.webhooks.forEach(w -> System.out.println("        webhook: " + WebhookKiller.mask(w)));
            if (r.error != null) System.out.println("        error: " + r.error);
        }
        System.out.println();
        System.out.println(Lang.t("sa.summary", results.size(), suspicious));
        return suspicious > 0 ? 2 : 0;
    }

    private static void keygen(Path dir) throws Exception {
        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Files.createDirectories(dir);
        Path priv = dir.resolve("rules-private-key.txt");
        Path pub = dir.resolve("rules-pubkey.txt");
        if (Files.exists(priv)) throw new IllegalStateException(priv + " already exists - not overwriting it");
        Files.writeString(priv, Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()) + "\n");
        String pubB64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        Files.writeString(pub, "# AntiRat rule update key\n" + pubB64 + "\n");
        System.out.println("Private key (KEEP SECRET, never commit): " + priv.toAbsolutePath());
        System.out.println("Public key: " + pub.toAbsolutePath());
        System.out.println("Copy it to src/main/resources/assets/antirat/rules-pubkey.txt and rebuild.");
    }

    private static void sign(Path bin, Path keyFile) throws Exception {
        byte[] data = Files.readAllBytes(bin);
        RuleSet.parse(new String(RuleSet.decode(data), StandardCharsets.UTF_8), bin.toString()); // validate
        String b64 = Files.readAllLines(keyFile).stream().filter(l -> !l.isBlank() && !l.startsWith("#")).findFirst().orElseThrow().trim();
        PrivateKey key = KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(b64)));
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(key);
        s.update(data);
        Path sig = bin.resolveSibling(bin.getFileName() + ".sig");
        Files.writeString(sig, Base64.getEncoder().encodeToString(s.sign()) + "\n");
        System.out.println("Signed: " + sig);
    }
}
