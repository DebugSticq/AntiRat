package de.antirat.client;

import de.antirat.AlertCenter;
import de.antirat.Lang;
import net.minecraft.client.gui.screens.Screen;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;

/** History of everything AntiRat blocked or flagged in this session. */
public final class AlertsScreen extends BaseScreen {


    public AlertsScreen(Screen parent) {
        super("AntiRat - Alerts", parent);
    }

    @Override
    protected void init() {
        List<AlertCenter.Alert> alerts = AlertCenter.history();
        int l = left();
        int y = 8;
        label(l, y, 310, "§6" + Lang.t("alerts.title") + "§r - " + Lang.t("alerts.hint"), null);
        y += ROW + 4;

        int perPage = Math.max(3, (height - y - ROW * 2 - 8) / ROW);
        pages = Math.max(1, (alerts.size() + perPage - 1) / perPage);
        page = Math.min(page, pages - 1);

        if (alerts.isEmpty()) {
            label(l, y, 310, "§a" + Lang.t("alerts.none"), null);
        } else {
            SimpleDateFormat time = new SimpleDateFormat("HH:mm:ss");
            for (int i = page * perPage; i < Math.min(alerts.size(), (page + 1) * perPage); i++) {
                AlertCenter.Alert a = alerts.get(i);
                String text = "§7" + time.format(new Date(a.time())) + " §c" + a.title() + "§r: " + a.shortText();
                label(l, y, 310, text, a.details());
                y += ROW;
            }
        }

        int bottom = height - ROW - 4;
        var prev = button(l, bottom, 100, Lang.t("gui.prev"), null, b -> {
            page--;
            rebuild();
        });
        prev.active = page > 0;
        var clear = button(l + 105, bottom, 100, Lang.t("alerts.clear"), null, b -> {
            AlertCenter.clearHistory();
            page = 0;
            rebuild();
        });
        clear.active = !alerts.isEmpty();
        var next = button(l + 210, bottom, 100, Lang.t("gui.next"), null, b -> {
            page++;
            rebuild();
        });
        next.active = page < pages - 1;
        button(l, bottom - ROW, 205, Lang.t("gui.done"), null, b -> close());
        discordButton(l + 210, bottom - ROW, 100, "discord.short");
    }
}
