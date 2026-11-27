package de.antirat.standalone;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Finds the mods folders of common Minecraft launchers and all their instances. */
public final class LauncherLocator {

    /** One mods folder. */
    public record Location(String launcher, String instance, Path modsDir) {}

    private LauncherLocator() {}

    public static List<Location> find() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        Path home = Paths.get(System.getProperty("user.home"));
        Path appData;
        if (os.contains("win")) {
            String env = System.getenv("APPDATA");
            appData = env != null ? Paths.get(env) : home.resolve("AppData").resolve("Roaming");
        } else if (os.contains("mac")) {
            appData = home.resolve("Library").resolve("Application Support");
        } else {
            appData = home.resolve(".local").resolve("share");
        }
        Path xdgConfig = home.resolve(".config");

        // launcher name -> path templates ("*" = every instance folder)
        Map<String, List<Path>> templates = new LinkedHashMap<>();
        templates.put("Minecraft Launcher", List.of(
                appData.resolve(".minecraft/mods"), appData.resolve("minecraft/mods"), home.resolve(".minecraft/mods")));
        // MultiMC-style launchers; names come from the encoded rules (they are also scanner indicators)
        for (String prism : de.antirat.RuleSet.get().constant("multimclaunchers").split(",")) {
            if (prism.isBlank()) continue;
            templates.put(prism, List.of(
                    appData.resolve(prism + "/instances/*/.minecraft/mods"), appData.resolve(prism + "/instances/*/minecraft/mods"),
                    xdgConfig.resolve(prism + "/instances/*/.minecraft/mods")));
        }
        templates.put("Pandora", List.of(
                appData.resolve("PandoraLauncher/instances/*/.minecraft/mods"), appData.resolve("PandoraLauncher/instances/*/minecraft/mods"),
                appData.resolve("PandoraLauncher/instances/*/mods")));
        templates.put("Modrinth App", List.of(
                appData.resolve("ModrinthApp/profiles/*/mods"), appData.resolve("com.modrinth.theseus/profiles/*/mods")));
        templates.put("CurseForge", List.of(
                home.resolve("curseforge/minecraft/Instances/*/mods"), home.resolve("Documents/curseforge/minecraft/Instances/*/mods")));
        templates.put("ATLauncher", List.of(appData.resolve("ATLauncher/instances/*/mods")));
        templates.put("GDLauncher", List.of(
                appData.resolve("gdlauncher_next/instances/*/mods"), appData.resolve("gdlauncher_carbon/data/instances/*/instance/mods")));
        templates.put("SKlauncher", List.of(appData.resolve(".sklauncher/instances/*/mods")));
        templates.put("TLauncher", List.of(appData.resolve(".tlauncher/legacy/Minecraft/game/mods")));
        templates.put("Lunar Client", List.of(home.resolve(".lunarclient/profiles/*/mods/fabric-*")));

        List<Location> out = new ArrayList<>();
        for (Map.Entry<String, List<Path>> e : templates.entrySet()) {
            for (Path template : e.getValue()) expand(e.getKey(), template, out);
        }
        return out;
    }

    private static void expand(String launcher, Path template, List<Location> out) {
        String t = template.toString().replace('\\', '/');
        int star = t.indexOf('*');
        if (star < 0) {
            add(out, launcher, "-", Paths.get(t));
            return;
        }
        int slashBefore = t.lastIndexOf('/', star);
        int slashAfter = t.indexOf('/', star);
        Path parent = Paths.get(t.substring(0, slashBefore));
        String glob = slashAfter < 0 ? t.substring(slashBefore + 1) : t.substring(slashBefore + 1, slashAfter);
        String rest = slashAfter < 0 ? "" : t.substring(slashAfter + 1);
        if (!Files.isDirectory(parent)) return;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(parent, glob)) {
            for (Path inst : ds) {
                if (!Files.isDirectory(inst)) continue;
                Path mods = rest.isEmpty() ? inst : inst.resolve(rest);
                add(out, launcher, inst.getFileName().toString(), mods);
            }
        } catch (IOException ignored) {
        }
    }

    private static void add(List<Location> out, String launcher, String instance, Path mods) {
        if (!Files.isDirectory(mods)) return;
        Path norm = mods.toAbsolutePath().normalize();
        for (Location l : out) if (l.modsDir().equals(norm)) return;
        out.add(new Location(launcher, instance, norm));
    }
}
