package de.antirat;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import net.fabricmc.loader.api.FabricLoader;
import net.fabricmc.loader.api.ModContainer;
import net.fabricmc.loader.api.metadata.ModOrigin;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.io.Writer;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Scans every mod: bytecode indicators ({@link ScanEngine}), Modrinth publication status and the hash blocklist.
 */
final class JarScanner {

    /** Result for one mod (also the scan cache format). */
    static final class Report {
        String modId;
        String name;
        int score;
        /** score before the Modrinth adjustment */
        int rawScore;
        List<String> findings = new ArrayList<>();
        /** Discord webhook URLs found in the bytecode */
        List<String> webhooks = new ArrayList<>();
        /** top-level jar file the mod is loaded from (null in dev environments) */
        String file;
        String sha1;
        String sha256;
        /** "verified", "not_found", "unknown" */
        String modrinth = "unknown";
        String modrinthProject;
        String modrinthVersion;
        /** "modId version" if this exact file was reviewed by AntiRat (signed allowlist), else null */
        String reviewed;
        /** mod version from fabric.mod.json */
        String version;
    }

    private JarScanner() {}

    static List<Report> scanAll(AntiRatConfig cfg) {
        long start = System.currentTimeMillis();
        Path cacheFile = FabricLoader.getInstance().getConfigDir().resolve("antirat").resolve("scan-cache.json");
        Map<String, Report> cache = loadCache(cacheFile);
        Map<String, Report> newCache = new HashMap<>();
        Set<String> blocked = loadBlocklist(cfg);

        // Collect the mods to check, then hash + scan them in parallel (independent per mod)
        List<ModContainer> todo = new ArrayList<>();
        for (ModContainer mod : FabricLoader.getInstance().getAllMods()) {
            String id = mod.getMetadata().getId();
            if (ModIndex.BUILTIN.contains(id)) continue;
            if (id.startsWith("fabric-") && ModIndex.isTrusted(id)) continue; // genuine Fabric API modules
            todo.add(mod);
        }
        Map<Path, String[]> hashCache = new java.util.concurrent.ConcurrentHashMap<>();
        java.util.concurrent.atomic.AtomicInteger scanned = new java.util.concurrent.atomic.AtomicInteger();
        int threads = Math.max(1, Math.min(4, Runtime.getRuntime().availableProcessors() - 1));
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(threads, r -> {
            Thread t = new Thread(r, "AntiRat-Scan");
            t.setDaemon(true);
            return t;
        });
        List<java.util.concurrent.Future<Report>> futures = new ArrayList<>();
        for (ModContainer mod : todo) {
            futures.add(pool.submit(() -> {
                String id = mod.getMetadata().getId();
                Path jar = topLevelJar(mod);
                String[] hashes = jar != null ? hashCache.computeIfAbsent(jar, JarScanner::hash) : null;
                String key = cacheKey(mod, hashes);
                Report r = key != null ? cache.get(key) : null;
                if (r == null) {
                    ScanEngine.Result res = ScanEngine.scanRoots(mod.getRootPaths());
                    r = new Report();
                    r.rawScore = res.score;
                    r.findings = res.findings;
                    r.webhooks = new ArrayList<>(res.webhooks);
                    scanned.incrementAndGet();
                }
                r.modId = id;
                r.name = mod.getMetadata().getName();
                r.version = mod.getMetadata().getVersion().getFriendlyString();
                r.file = jar != null ? jar.toString() : null;
                if (hashes != null) {
                    r.sha1 = hashes[0];
                    r.sha256 = hashes[1];
                }
                if (key != null) {
                    synchronized (newCache) {
                        newCache.put(key, r);
                    }
                }
                return r;
            }));
        }
        List<Report> reports = new ArrayList<>();
        for (java.util.concurrent.Future<Report> f : futures) {
            try {
                reports.add(f.get());
            } catch (Exception e) {
                AntiRatLog.warn("Scan of a mod failed: " + e);
            }
        }
        pool.shutdown();

        // Modrinth: one batched request for all jars that are not known to be verified yet
        if (cfg.verifyWithModrinth) {
            Set<String> ask = new HashSet<>();
            for (Report r : reports) if (r.sha1 != null && !"verified".equals(r.modrinth)) ask.add(r.sha1);
            Map<String, ModrinthVerifier.Status> status = ModrinthVerifier.lookup(ask);
            for (Report r : reports) {
                ModrinthVerifier.Status s = r.sha1 != null ? status.get(r.sha1) : null;
                if (s == null) continue;
                if (s.published()) {
                    r.modrinth = "verified";
                    r.modrinthProject = s.projectId();
                    r.modrinthVersion = s.version();
                } else {
                    r.modrinth = s.reachable() ? "not_found" : "unknown";
                }
            }
        }

        for (Report r : reports) finalizeScore(r, blocked);
        saveCache(cacheFile, newCache);
        reports.sort(Comparator.comparingInt((Report r) -> r.score).reversed());
        AntiRatLog.info("Mod scan finished: " + reports.size() + " mods checked (" + scanned.get() + " freshly scanned, " + threads + " threads) in "
                + (System.currentTimeMillis() - start) + " ms.");
        return reports;
    }

    /** Applies Modrinth + blocklist on top of the (cached) bytecode score. */
    private static void finalizeScore(Report r, Set<String> blocked) {
        List<String> findings = new ArrayList<>();
        for (String f : r.findings) {
            if (!f.startsWith("[external] ")) findings.add(f);
        }
        int score = r.rawScore;
        r.reviewed = null;
        boolean onBlocklist = Blocklist.matches(blocked, r.sha1, r.sha256);
        if (onBlocklist) {
            score += ScanRules.BLOCKLISTED.weight();
            findings.add(0, "[external] " + ScanRules.BLOCKLISTED.description() + " (+" + ScanRules.BLOCKLISTED.weight() + ")");
        }
        RuleSet.Trust review = onBlocklist ? null : Reviewed.lookup(r.sha256, blocked);
        if (review != null) {
            r.reviewed = (review.modId() + " " + review.version()).trim();
            findings.add(Reviewed.finding(review));
            r.score = 0;
            r.findings = findings;
            return;
        }
        if ("verified".equals(r.modrinth)) {
            int before = score;
            score = score / 2;
            if (before > 0) findings.add("[external] published on Modrinth (" + r.modrinthVersion + ") - score halved");
        } else if ("not_found".equals(r.modrinth) && score > 0) {
            score += ScanRules.NOT_ON_MODRINTH.weight();
            findings.add("[external] " + ScanRules.NOT_ON_MODRINTH.description() + " (+" + ScanRules.NOT_ON_MODRINTH.weight() + ")");
        }
        r.score = score;
        r.findings = findings;
    }

    static Path topLevelJar(ModContainer mod) {
        ModContainer top = mod;
        Optional<ModContainer> parent = top.getContainingMod();
        while (parent.isPresent()) {
            top = parent.get();
            parent = top.getContainingMod();
        }
        try {
            ModOrigin origin = top.getOrigin();
            if (origin.getKind() != ModOrigin.Kind.PATH) return null;
            for (Path p : origin.getPaths()) {
                if (Files.isRegularFile(p) && p.toString().toLowerCase(Locale.ROOT).endsWith(".jar")) return p;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    /** @return {sha1, sha256} hex, or null */
    public static String[] hash(Path file) {
        return Hashes.sha1AndSha256(file);
    }

    private static Set<String> loadBlocklist(AntiRatConfig cfg) {
        Set<String> out = new HashSet<>(Blocklist.bundled());
        for (String h : cfg.blockedHashes) if (h != null) out.add(h.trim().toLowerCase(Locale.ROOT));
        return out;
    }

    // ---------------- Cache ----------------

    private static String cacheKey(ModContainer mod, String[] hashes) {
        if (hashes == null) return null; // never cache folders (dev environment)
        return ScanRules.VERSION + "." + RuleSet.get().version + "|" + mod.getMetadata().getId() + "|" + mod.getMetadata().getVersion().getFriendlyString()
                + "|" + hashes[1];
    }

    private static Map<String, Report> loadCache(Path file) {
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            Type type = new TypeToken<LinkedHashMap<String, Report>>() {}.getType();
            Map<String, Report> m = new Gson().fromJson(r, type);
            return m != null ? m : new HashMap<>();
        } catch (Throwable t) {
            return new HashMap<>();
        }
    }

    private static void saveCache(Path file, Map<String, Report> cache) {
        try {
            Files.createDirectories(file.getParent());
            try (Writer w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
                new Gson().toJson(cache, w);
            }
        } catch (Throwable ignored) {
        }
    }
}
