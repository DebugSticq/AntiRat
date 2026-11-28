package de.antirat;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Collects what is actually working right now, for the in-game self-check page. */
public final class HookStatus {

    /** level: 0 = ok, 1 = warning, 2 = problem */
    public record Line(int level, String key, String value) {}

    private HookStatus() {}

    public static List<Line> collect() {
        List<Line> out = new ArrayList<>();
        AntiRatConfig cfg = AntiRat.config();
        boolean on = cfg != null && !cfg.isOff();
        out.add(new Line(on ? 0 : 2, "self.started", on ? cfg.mode : "off"));

        RuleSet rules = RuleSet.get();
        out.add(new Line(rules.rules.isEmpty() ? 2 : 0, "self.rules", "v" + rules.version + " (" + rules.source + ", " + rules.rules.size() + ")"));
        String url = cfg == null ? "" : cfg.effectiveRulesUrl();
        boolean keyed = RuleSet.bundledPublicKey() != null;
        out.add(new Line(url.isEmpty() || !keyed ? 1 : 0, "self.ruleUpdates",
                url.isEmpty() ? Lang.t("gui.off") : keyed ? Lang.t("gui.on") : Lang.t("self.noKey")));

        out.add(hook("self.userHook", "net.minecraft.client.User", cfg != null && cfg.protectSessionToken));
        out.add(new Line(TokenProtection.isArmed() ? 0 : (cfg != null && cfg.protectSessionToken ? 2 : 1), "self.tokenSwap",
                TokenProtection.status()));
        boolean joinHook = has("com.mojang.authlib.yggdrasil.YggdrasilMinecraftSessionService")
                || has("com.mojang.authlib.services.MinecraftServicesSessionService");
        out.add(new Line(joinHook ? 0 : (TokenProtection.isArmed() ? 2 : 1), "self.joinHook", yes(joinHook)));
        out.add(hook("self.titleHook", "net.minecraft.client.gui.screens.TitleScreen", cfg != null && cfg.menuButton));
        out.add(hook("self.pauseHook", "net.minecraft.client.gui.screens.PauseScreen", cfg != null && cfg.menuButton));

        boolean guard = NetworkGuard.isActive();
        out.add(new Line(guard ? 0 : (cfg != null && cfg.networkGuard ? 2 : 1), "self.network",
                guard ? Lang.t("gui.on") + " (" + NetworkGuard.blockedCount() + ")" : Lang.t("gui.off")));

        boolean hardOn = cfg != null && cfg.hardenedMode;
        out.add(new Line(Hardening.active() ? 0 : (hardOn ? 2 : 1), "self.hardened",
                Hardening.active() ? Hardening.status() + " · " + Lang.t("self.blocked", Hardening.blockedCount()) : Hardening.status()));

        List<AntiRat.ScanResult> scans = AntiRat.scanResults();
        long verified = scans.stream().filter(r -> "verified".equals(r.modrinth())).count();
        long offline = scans.stream().filter(r -> "unknown".equals(r.modrinth())).count();
        out.add(new Line(cfg != null && cfg.scanMods ? 0 : 1, "self.scanned", scans.size() + " / " + AntiRat.suspiciousModCount()));
        out.add(new Line(offline > 0 ? 1 : 0, "self.modrinth", offline > 0 ? Lang.t("self.offline") : verified + "/" + scans.size()));
        out.add(new Line(cfg != null && (cfg.inGameToasts || cfg.inGameChat) ? 0 : 1, "self.notify",
                (cfg != null && cfg.inGameToasts ? "toast " : "") + (cfg != null && cfg.inGameChat ? "chat" : "")));

        SelfCheck.Integrity i = SelfCheck.integrity();
        int lvl = switch (i) {
            case OFFICIAL -> 0;
            case MODIFIED, UNKNOWN_VERSION -> 2;
            default -> 1;
        };
        out.add(new Line(lvl, "self.integrity", Lang.t("self.int." + i.name().toLowerCase(Locale.ROOT))));
        String newer = SelfCheck.newerVersion();
        out.add(new Line(newer == null ? 0 : 1, "self.version", SelfCheck.version() + (newer == null ? "" : " → " + newer)));
        return out;
    }

    private static Line hook(String key, String cls, boolean wanted) {
        boolean ok = has(cls);
        return new Line(ok ? 0 : (wanted ? 2 : 1), key, yes(ok));
    }

    private static String yes(boolean b) {
        return b ? Lang.t("gui.on") : Lang.t("gui.off");
    }

    /** Whether one of our mixin handlers ended up in the class (loads the class; only call from the client). */
    static boolean has(String className) {
        try {
            Class<?> c = Class.forName(className, false, HookStatus.class.getClassLoader());
            for (Method m : c.getDeclaredMethods()) {
                if (m.getName().toLowerCase(Locale.ROOT).contains("antirat")) return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }
}
