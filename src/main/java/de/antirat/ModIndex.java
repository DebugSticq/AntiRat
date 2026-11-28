package de.antirat;

import net.fabricmc.loader.api.FabricLoader;
import net.fabricmc.loader.api.ModContainer;
import net.fabricmc.loader.api.metadata.ModOrigin;

import java.net.URI;
import java.net.URL;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.CodeSource;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Maps a class to the mod whose jar it was loaded from.
 */
public final class ModIndex {

    /** Mods that are always trusted. */
    static final Set<String> BUILTIN = Set.of("minecraft", "java", "fabricloader", "mixinextras", AntiRat.MOD_ID);

    private static final Map<Path, String> PATH_OWNERS = new HashMap<>();
    private static final List<Map.Entry<String, List<Path>>> NESTED_ROOTS = new ArrayList<>();
    private static final Map<String, ModContainer> MODS = new HashMap<>();
    private static volatile boolean ready;

    private static final ClassValue<String> OWNER_CACHE = new ClassValue<>() {
        @Override
        protected String computeValue(Class<?> type) {
            return lookup(type);
        }
    };

    private ModIndex() {}

    static synchronized void init() {
        if (ready) return;
        for (ModContainer mod : FabricLoader.getInstance().getAllMods()) {
            String id = mod.getMetadata().getId();
            MODS.put(id, mod);
            boolean pathKnown = false;
            try {
                ModOrigin origin = mod.getOrigin();
                if (origin.getKind() == ModOrigin.Kind.PATH) {
                    for (Path p : origin.getPaths()) {
                        PATH_OWNERS.putIfAbsent(norm(p), id);
                        pathKnown = true;
                    }
                }
            } catch (Throwable ignored) {
            }
            List<Path> roots = new ArrayList<>();
            try {
                for (Path root : mod.getRootPaths()) {
                    if (root.getFileSystem() == FileSystems.getDefault()) {
                        PATH_OWNERS.putIfAbsent(norm(root), id); // dev environment: class output folder
                    } else {
                        roots.add(root);
                    }
                }
            } catch (Throwable ignored) {
            }
            if (!pathKnown && !roots.isEmpty()) {
                NESTED_ROOTS.add(Map.entry(id, roots));
            }
        }
        ready = true;
    }

    static boolean isReady() {
        return ready;
    }

    public static Optional<ModContainer> mod(String id) {
        return Optional.ofNullable(MODS.get(id));
    }

    public static boolean isBuiltin(String id) {
        return BUILTIN.contains(id);
    }

    public static boolean isKnownMod(String id) {
        return MODS.containsKey(id);
    }

    public static String displayName(String id) {
        ModContainer m = MODS.get(id);
        if (m == null) return id;
        return m.getMetadata().getName() + " (" + id + ")";
    }

    /** @return mod id, or "" if the class belongs to no mod (JDK, libraries, dynamically defined code). */
    public static String ownerOf(Class<?> c) {
        if (!ready) return "";
        return OWNER_CACHE.get(c);
    }

    /** May this mod read sensitive data? */
    public static boolean isTrusted(String modId) {
        if (BUILTIN.contains(modId)) return true;
        AntiRatConfig cfg = AntiRat.config();
        if (cfg != null && cfg.trustedMods.contains(modId)) return true;
        return isFabricApi(modId);
    }

    /** Fabric API itself, or one of its modules - only if it really lives inside Fabric API (rats like "fabric-xyz"). */
    public static boolean isFabricApi(String modId) {
        if (modId.equals("fabric-api")) return true;
        if (modId.startsWith("fabric-")) {
            ModContainer m = MODS.get(modId);
            if (m != null) {
                Optional<ModContainer> parent = m.getContainingMod();
                while (parent.isPresent()) {
                    if (parent.get().getMetadata().getId().equals("fabric-api")) return true;
                    parent = parent.get().getContainingMod();
                }
            }
        }
        return false;
    }

    private static String lookup(Class<?> c) {
        try {
            CodeSource cs = c.getProtectionDomain().getCodeSource();
            if (cs != null && cs.getLocation() != null) {
                Path p = toPath(cs.getLocation());
                if (p != null) {
                    String owner = PATH_OWNERS.get(p);
                    if (owner != null) return owner;
                }
            }
        } catch (Throwable ignored) {
        }
        String resource = c.getName().replace('.', '/') + ".class";
        for (Map.Entry<String, List<Path>> e : NESTED_ROOTS) {
            for (Path root : e.getValue()) {
                try {
                    if (Files.exists(root.resolve(resource))) return e.getKey();
                } catch (Throwable ignored) {
                }
            }
        }
        return "";
    }

    private static Path toPath(URL url) {
        try {
            URI uri = url.toURI();
            if ("jar".equals(uri.getScheme())) {
                String s = uri.getRawSchemeSpecificPart();
                int i = s.indexOf("!/");
                if (i >= 0) s = s.substring(0, i);
                uri = new URI(s);
            }
            if ("file".equals(uri.getScheme())) return norm(Paths.get(uri));
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static Path norm(Path p) {
        try {
            return p.toAbsolutePath().normalize();
        } catch (Throwable t) {
            return p;
        }
    }
}
