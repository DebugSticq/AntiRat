package de.antirat.client;

import de.antirat.AlertCenter;
import de.antirat.ClientBridge;
import de.antirat.HookStatus;
import de.antirat.Lang;
import de.antirat.SelfCheck;
import net.minecraft.client.gui.screens.Screen;

import java.util.List;

/** Shows whether every protection is actually active right now (hooks applied, guard installed, jar genuine...). */
public final class SelfCheckScreen extends BaseScreen {

    public SelfCheckScreen(Screen parent) {
        super("AntiRat - Self check", parent);
    }

    @Override
    protected void init() {
        List<HookStatus.Line> lines = HookStatus.collect();
        int l = left();
        int y = 8;
        int problems = (int) lines.stream().filter(x -> x.level() == 2).count();
        label(l, y, 310, "§6" + Lang.t("self.title") + "§r - " + (problems == 0 ? "§a" + Lang.t("self.allOk") : "§c" + Lang.t("self.problems", problems)),
                Lang.t("self.tip"));
        y += ROW + 4;

        int perPage = Math.max(3, (height - y - ROW * 2 - 8) / ROW);
        pages = Math.max(1, (lines.size() + perPage - 1) / perPage);
        page = Math.min(page, pages - 1);
        for (int i = page * perPage; i < Math.min(lines.size(), (page + 1) * perPage); i++) {
            HookStatus.Line line = lines.get(i);
            String mark = switch (line.level()) {
                case 0 -> "§a✔ ";
                case 1 -> "§e• ";
                default -> "§c✘ ";
            };
            label(l, y, 310, mark + "§r" + Lang.t(line.key()) + ": §7" + line.value(), Lang.t(line.key() + ".tip"));
            y += ROW;
        }

        int bottom = height - ROW - 4;
        var prev = button(l, bottom, 76, Lang.t("gui.prev"), null, b -> {
            page--;
            rebuild();
        });
        prev.active = page > 0;
        button(l + 78, bottom, 76, Lang.t("self.testToast"), Lang.t("self.testToast.tip"), b -> AlertCenter.alert(
                Lang.t("self.testTitle"), Lang.t("self.testShort"), Lang.t("self.testShort"), false));
        String newer = SelfCheck.newerVersion();
        String repo = SelfCheck.project().getProperty("repository", "");
        var dl = button(l + 156, bottom, 76, (newer != null ? "§e" : "") + Lang.t("self.download"), Lang.t("self.download.tip"),
                b -> ClientBridge.openUrl("https://github.com/" + repo + "/releases/latest"));
        dl.active = !repo.isEmpty();
        var next = button(l + 234, bottom, 76, Lang.t("gui.next"), null, b -> {
            page++;
            rebuild();
        });
        next.active = page < pages - 1;
        java.nio.file.Path agent = de.antirat.Hardening.agentJar();
        if (!de.antirat.Hardening.active() && agent != null) {
            // hardened mode could not attach itself: offer the JVM argument for the launcher
            String arg = "-javaagent:\"" + agent + "\"";
            button(l, bottom - ROW, 205, Lang.t("gui.done"), null, b -> close());
            button(l + 210, bottom - ROW, 100, "§e" + Lang.t("self.copyAgent"), Lang.t("self.copyAgent.tip", arg), b -> {
                if (ClientBridge.setClipboard(arg)) b.setMessage(net.minecraft.network.chat.Component.literal("§a" + Lang.t("report.copied")));
            });
        } else {
            button(l, bottom - ROW, 310, Lang.t("gui.done"), null, b -> close());
        }
    }
}
