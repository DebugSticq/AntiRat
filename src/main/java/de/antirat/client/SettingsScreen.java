package de.antirat.client;

import de.antirat.AlertCenter;
import de.antirat.AntiRat;
import de.antirat.AntiRatConfig;
import de.antirat.ClientBridge;
import de.antirat.Lang;
import de.antirat.ReportExporter;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;

import java.nio.file.Path;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/** Main AntiRat settings screen (Mod Menu > AntiRat > Config, or the AntiRat button in the menus). */
public final class SettingsScreen extends BaseScreen {

    private static final int[] THRESHOLDS = {5, 8, 10, 15, 20, 30};

    public SettingsScreen(Screen parent) {
        super("AntiRat", parent);
    }

    @Override
    protected void init() {
        AntiRatConfig cfg = AntiRat.config();
        int l = left();
        int r = l + 160;
        int row = rowFor(13);
        int y = 6;

        label(l, y, 310, "§6§lAntiRat§r - " + Lang.t("gui.tokenStatus") + ": " + statusColor(AntiRat.tokenProtectionStatus()),
                Lang.t("gui.subtitle") + "\n\n" + Lang.t("tip.status", AntiRat.blockedTokenAccesses(),
                        AntiRat.blockedConnections(), AntiRat.suspiciousModCount()));
        y += row + 2;

        if (cfg == null) {
            label(l, y, 310, "§c" + Lang.t("gui.notStarted"), null);
            button(l, y + row, 310, Lang.t("gui.done"), null, b -> close());
            return;
        }

        button(l, y, 150, modeLabel(cfg), Lang.t("tip.mode"), b -> {
            cfg.mode = switch (cfg.mode) {
                case "block" -> "warn";
                case "warn" -> "off";
                default -> "block";
            };
            cfg.save();
            b.setMessage(Component.literal(modeLabel(cfg)));
        });
        button(r, y, 150, thresholdLabel(cfg), Lang.t("tip.threshold"), b -> {
            int next = THRESHOLDS[0];
            for (int i = 0; i < THRESHOLDS.length; i++) {
                if (THRESHOLDS[i] == cfg.suspicionThreshold) {
                    next = THRESHOLDS[(i + 1) % THRESHOLDS.length];
                    break;
                }
            }
            cfg.suspicionThreshold = next;
            cfg.save();
            b.setMessage(Component.literal(thresholdLabel(cfg)));
        });
        y += row;

        toggle(l, y, cfg, "opt.scanner", () -> cfg.scanMods, v -> cfg.scanMods = v);
        toggle(r, y, cfg, "opt.token", () -> cfg.protectSessionToken, v -> cfg.protectSessionToken = v);
        y += row;
        toggle(l, y, cfg, "opt.network", () -> cfg.networkGuard, v -> cfg.networkGuard = v);
        toggle(r, y, cfg, "opt.paranoid", () -> cfg.blockAllUntrustedModTraffic, v -> cfg.blockAllUntrustedModTraffic = v);
        y += row;
        toggle(l, y, cfg, "opt.modrinth", () -> cfg.verifyWithModrinth, v -> cfg.verifyWithModrinth = v);
        toggle(r, y, cfg, "opt.mixinException", () -> cfg.allowVerifiedMixinTokenReads, v -> cfg.allowVerifiedMixinTokenReads = v);
        y += row;
        toggle(l, y, cfg, "opt.toasts", () -> cfg.inGameToasts, v -> cfg.inGameToasts = v);
        toggle(r, y, cfg, "opt.chat", () -> cfg.inGameChat, v -> cfg.inGameChat = v);
        y += row;
        toggle(l, y, cfg, "opt.popups", () -> cfg.desktopPopups, v -> cfg.desktopPopups = v);
        toggle(r, y, cfg, "opt.logConnections", () -> cfg.logModConnections, v -> cfg.logModConnections = v);
        y += row;
        toggle(l, y, cfg, "opt.menuButton", () -> cfg.menuButton, v -> cfg.menuButton = v);
        button(r, y, 150, languageLabel(cfg), Lang.t("tip.language"), b -> {
            cfg.language = Lang.next(cfg.language);
            cfg.save();
            Lang.apply(cfg.language);
            rebuild();
        });
        y += row;
        toggle(l, y, cfg, "opt.updates", () -> cfg.checkForUpdates, v -> cfg.checkForUpdates = v);
        toggle(r, y, cfg, "opt.hardened", () -> cfg.hardenedMode, v -> cfg.hardenedMode = v);
        y += row + 2;

        button(l, y, 150, Lang.t("gui.trusted", cfg.trustedMods.size()), Lang.t("tip.trusted"),
                b -> ClientBridge.setScreen(new TrustedModsScreen(this)));
        button(r, y, 150, Lang.t("gui.alerts", AlertCenter.history().size()), Lang.t("tip.alerts"),
                b -> ClientBridge.setScreen(new AlertsScreen(this)));
        y += row;
        button(l, y, 102, Lang.t("gui.help"), Lang.t("tip.help"), b -> ClientBridge.setScreen(new HelpScreen(this)));
        button(l + 104, y, 102, Lang.t("gui.export"), Lang.t("tip.export"), b -> {
            Path file = ReportExporter.export();
            b.setMessage(Component.literal("§a" + Lang.t("gui.exported")));
            if (file != null) b.setTooltip(net.minecraft.client.gui.components.Tooltip.create(Component.literal(file.toString())));
        });
        String newer = de.antirat.SelfCheck.newerVersion();
        button(l + 208, y, 102, (newer != null || selfCheckBad() ? "§e" : "") + Lang.t("gui.selfcheck"), Lang.t("tip.selfcheck"),
                b -> ClientBridge.setScreen(new SelfCheckScreen(this)));
        y += row;
        button(l, y, 102, Lang.t("gui.rescan"), Lang.t("tip.rescan"), btn -> {
            AntiRat.clearScanCache();
            btn.setMessage(Component.literal("§a✔"));
            btn.active = false;
        });
        int hooks = AntiRat.scanResults().stream().mapToInt(x -> x.webhooks().size()).sum();
        button(l + 104, y, 102, (hooks > 0 ? "§c" : "") + Lang.t("gui.webhooks", hooks), Lang.t("tip.webhooks"),
                btn -> ClientBridge.setScreen(new WebhooksScreen(this)));
        button(l + 208, y, 102, Lang.t("gui.hosts"), Lang.t("tip.hosts"), btn -> ClientBridge.setScreen(new HostsScreen(this)));
        y += row;
        discordButton(l, y, 150, "discord.join");
        button(r, y, 150, Lang.t("gui.done"), null, btn -> close());
    }

    private void toggle(int x, int y, AntiRatConfig cfg, String key, BooleanSupplier get, Consumer<Boolean> set) {
        button(x, y, 150, Lang.t(key) + ": " + onOff(get.getAsBoolean()), Lang.t(key + ".tip"), (Button b) -> {
            set.accept(!get.getAsBoolean());
            cfg.save();
            b.setMessage(Component.literal(Lang.t(key) + ": " + onOff(get.getAsBoolean())));
        });
    }

    private static String modeLabel(AntiRatConfig cfg) {
        return Lang.t("opt.mode") + ": " + switch (cfg.mode) {
            case "block" -> "§a" + Lang.t("mode.block");
            case "warn" -> "§e" + Lang.t("mode.warn");
            default -> "§c" + Lang.t("mode.off");
        };
    }

    private static String thresholdLabel(AntiRatConfig cfg) {
        return Lang.t("opt.threshold", cfg.suspicionThreshold);
    }

    private static String languageLabel(AntiRatConfig cfg) {
        return Lang.t("opt.language") + ": " + (cfg.language.equals("auto") ? Lang.t("lang.auto") : Lang.displayName(cfg.language));
    }

    private static boolean selfCheckBad() {
        var i = de.antirat.SelfCheck.integrity();
        return i == de.antirat.SelfCheck.Integrity.MODIFIED || i == de.antirat.SelfCheck.Integrity.UNKNOWN_VERSION;
    }

    private static String statusColor(String status) {
        if (status.startsWith("active")) return "§a" + status;
        if (status.startsWith("partial")) return "§e" + status;
        return "§7" + status;
    }
}
