package de.antirat.standalone;

import de.antirat.AntiRatLog;
import de.antirat.Blocklist;
import de.antirat.Hashes;
import de.antirat.MiniJson;
import de.antirat.ModrinthVerifier;
import de.antirat.Reviewed;
import de.antirat.RuleSet;
import de.antirat.ScanEngine;

import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntConsumer;
import java.util.stream.Stream;

/**
 * Scans mod jars outside the game (no Fabric/Minecraft classes needed), with the same engine as the mod.
 */
public final class StandaloneScanner {

    /** Result for one jar file. */
    public static final class JarResult {
        public LauncherLocator.Location location;
        public Path file;
        public String modId = "?";
        public String name;
        public String version = "";
        public int score;
        public List<String> findings = new ArrayList<>();
        public List<String> webhooks = new ArrayList<>();
        public String sha1;
        public String sha256;
        public String modrinth = "unknown";
        public String modrinthVersion;
        public boolean disabled;
        public String error;
        /** Minecraft versions and dependencies declared in fabric.mod.json (for the sandbox). */
        public String minecraftDep = "";
        public List<String> depends = new ArrayList<>();
        /** fabric, quilt, forge, neoforge or "" (unknown). */
        public String loader = "";
        /** "modId version" if this exact file was reviewed by AntiRat, else null. */
        public String reviewed;
        /** Note of the review entry (who reviewed, when). */
        public String reviewNote;

        public boolean isReviewed() {
            return reviewed != null;
        }

        public boolean verified() {
            return "verified".equals(modrinth);
        }
    }

    public static final int THRESHOLD = 10;

    private StandaloneScanner() {}

    public static List<Path> jarsIn(Path modsDir) {
        List<Path> jars = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(modsDir)) {
            for (Path p : ds) {
                String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
                if (Files.isRegularFile(p) && (n.endsWith(".jar") || n.endsWith(".jar.disabled"))) jars.add(p);
            }
        } catch (Exception ignored) {
        }
        jars.sort(Comparator.comparing(Path::toString));
        return jars;
    }

    /**
     * @param progress receives the number of finished jars (may be null)
     */
    public static List<JarResult> scan(List<LauncherLocator.Location> locations, boolean modrinth, IntConsumer progress) {
        List<JarResult> todo = new ArrayList<>();
        for (LauncherLocator.Location loc : locations) {
            for (Path jar : jarsIn(loc.modsDir())) {
                JarResult r = new JarResult();
                r.location = loc;
                r.file = jar;
                r.name = jar.getFileName().toString();
                r.disabled = r.name.toLowerCase(Locale.ROOT).endsWith(".disabled");
                todo.add(r);
            }
        }
        int threads = Math.max(1, Math.min(6, Runtime.getRuntime().availableProcessors()));
        ExecutorService pool = Executors.newFixedThreadPool(threads, run -> {
            Thread t = new Thread(run, "AntiRat-Scan");
            t.setDaemon(true);
            return t;
        });
        AtomicInteger done = new AtomicInteger();
        List<Future<?>> futures = new ArrayList<>();
        for (JarResult r : todo) {
            futures.add(pool.submit(() -> {
                scanJar(r);
                if (progress != null) progress.accept(done.incrementAndGet());
            }));
        }
        for (Future<?> f : futures) {
            try {
                f.get();
            } catch (Exception ignored) {
            }
        }
        pool.shutdown();
        finish(todo, modrinth);
        return todo;
    }

    /** Scans single jar files (used by --json, e.g. for the Discord bot). */
    public static List<JarResult> scanFiles(List<Path> files, boolean modrinth) {
        List<JarResult> todo = new ArrayList<>();
        for (Path jar : files) {
            JarResult r = new JarResult();
            r.file = jar;
            r.name = jar.getFileName().toString();
            scanJar(r);
            todo.add(r);
        }
        finish(todo, modrinth);
        return todo;
    }

    /** Modrinth status, blocklist and sorting on top of the bytecode results. */
    private static void finish(List<JarResult> todo, boolean modrinth) {
        Set<String> blocked = Blocklist.bundled();
        if (modrinth) {
            Set<String> ask = new HashSet<>();
            for (JarResult r : todo) if (r.sha1 != null) ask.add(r.sha1);
            Map<String, ModrinthVerifier.Status> st = ModrinthVerifier.lookup(ask);
            for (JarResult r : todo) {
                ModrinthVerifier.Status s = r.sha1 != null ? st.get(r.sha1) : null;
                if (s == null) continue;
                if (s.published()) {
                    r.modrinth = "verified";
                    r.modrinthVersion = s.version();
                } else {
                    r.modrinth = s.reachable() ? "not_found" : "unknown";
                }
            }
        }
        for (JarResult r : todo) {
            boolean onBlocklist = Blocklist.matches(blocked, r.sha1, r.sha256);
            if (onBlocklist) {
                r.score += 100;
                r.findings.add(0, "[external] KNOWN RAT: file hash is on the blocklist (+100)");
            }
            RuleSet.Trust review = onBlocklist ? null : Reviewed.lookup(r.sha256, blocked);
            if (review != null) {
                r.reviewed = (review.modId() + " " + review.version()).trim();
                r.reviewNote = review.note();
                r.findings.add(Reviewed.finding(review));
                r.score = 0;
                continue;
            }
            if (r.verified()) {
                if (r.score > 0) r.findings.add("[external] published on Modrinth (" + r.modrinthVersion + ") - score halved");
                r.score /= 2;
            } else if ("not_found".equals(r.modrinth) && r.score > 0) {
                r.score += 3;
                r.findings.add("[external] this exact file is not published on Modrinth (+3)");
            }
        }
        todo.sort(Comparator.comparingInt((JarResult r) -> r.score).reversed().thenComparing(r -> r.name.toLowerCase(Locale.ROOT)));
    }

    /** Scans one jar: the jar itself and every nested jar (META-INF/jars) like the game would load them. */
    static void scanJar(JarResult r) {
        String[] h = Hashes.sha1AndSha256(r.file);
        if (h != null) {
            r.sha1 = h[0];
            r.sha256 = h[1];
        }
        try (FileSystem fs = FileSystems.newFileSystem(r.file)) {
            Path root = fs.getPath("/");
            readMetadata(root, r);
            ScanEngine.Result top = ScanEngine.scanRoots(List.of(root));
            r.score = top.score;
            r.findings.addAll(top.findings);
            r.webhooks.addAll(top.webhooks);
            Path nested = root.resolve("META-INF/jars");
            if (Files.isDirectory(nested)) {
                try (Stream<Path> s = Files.list(nested)) {
                    for (Path n : s.filter(p -> p.toString().endsWith(".jar")).toList()) {
                        Path tmp = Files.createTempFile("antirat-nested", ".jar");
                        try {
                            Files.copy(n, tmp, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                            try (FileSystem nfs = FileSystems.newFileSystem(tmp)) {
                                ScanEngine.Result nr = ScanEngine.scanRoots(List.of(nfs.getPath("/")));
                                if (nr.score > 0) {
                                    String tag = "[nested " + n.getFileName() + "] ";
                                    nr.findings.forEach(f -> r.findings.add(tag + f));
                                    r.webhooks.addAll(nr.webhooks);
                                    r.score = Math.max(r.score, nr.score);
                                }
                            }
                        } finally {
                            Files.deleteIfExists(tmp);
                        }
                    }
                }
            }
        } catch (Exception e) {
            r.error = e.toString();
            AntiRatLog.warn("Could not scan " + r.file + ": " + e);
        }
    }

    /** Reads id/name/version from fabric.mod.json or quilt.mod.json, if present. */
    private static void readMetadata(Path root, JarResult r) {
        for (String meta : new String[]{"fabric.mod.json", "quilt.mod.json"}) {
            Path p = root.resolve(meta);
            if (!Files.isRegularFile(p)) continue;
            try {
                Map<String, Object> json = MiniJson.parseObject(Files.readString(p, StandardCharsets.UTF_8));
                if (meta.startsWith("quilt") && json.get("quilt_loader") instanceof Map<?, ?> q) {
                    Object id = q.get("id");
                    if (id != null) r.modId = id.toString();
                    Object v = q.get("version");
                    if (v != null) r.version = v.toString();
                    if (q.get("metadata") instanceof Map<?, ?> md && md.get("name") != null) r.name = md.get("name").toString();
                } else {
                    if (json.get("id") != null) r.modId = json.get("id").toString();
                    if (json.get("name") != null) r.name = json.get("name").toString();
                    if (json.get("version") != null) r.version = json.get("version").toString();
                    if (json.get("depends") instanceof Map<?, ?> deps) {
                        for (Map.Entry<?, ?> d : deps.entrySet()) {
                            String id = String.valueOf(d.getKey());
                            if (id.equals("minecraft")) r.minecraftDep = String.valueOf(d.getValue());
                            r.depends.add(id);
                        }
                    }
                }
                r.loader = meta.startsWith("quilt") ? "quilt" : "fabric";
                return;
            } catch (Exception ignored) {
                // some mods ship slightly invalid JSON (comments, trailing commas)
                r.loader = meta.startsWith("quilt") ? "quilt" : "fabric";
                return;
            }
        }
        if (Files.isRegularFile(root.resolve("META-INF/neoforge.mods.toml"))) r.loader = "neoforge";
        else if (Files.isRegularFile(root.resolve("META-INF/mods.toml")) || Files.isRegularFile(root.resolve("mcmod.info"))) r.loader = "forge";
    }
}
