package de.antirat.client;

import de.antirat.AntiRat;
import de.antirat.ClientBridge;
import de.antirat.Lang;
import de.antirat.ModIndex;
import de.antirat.WebhookKiller;
import net.minecraft.client.gui.screens.Screen;

import java.util.ArrayList;
import java.util.List;

/** All Discord webhooks found in mods; untrusted, unverified ones can be deactivated after confirmation. */
public final class WebhooksScreen extends BaseScreen {

    record Entry(String modId, String modName, String url, boolean allowed, String blockedReason) {}

    private final List<Entry> entries = new ArrayList<>();

    public WebhooksScreen(Screen parent) {
        super("AntiRat - Webhooks", parent);
        for (AntiRat.ScanResult r : AntiRat.scanResults()) {
            for (String url : r.webhooks()) {
                String reason = null;
                if (ModIndex.isTrusted(r.modId())) reason = Lang.t("webhooks.blockedTrusted");
                else if (r.isReviewed()) reason = Lang.t("webhooks.blockedReviewed");
                else if (r.verified()) reason = Lang.t("webhooks.blockedVerified");
                entries.add(new Entry(r.modId(), r.name(), url, reason == null, reason));
            }
        }
    }

    /** Called when a deactivation finished. */
    void refresh() {
        rebuild();
    }

    @Override
    protected void init() {
        int l = left();
        int y = 8;
        label(l, y, 310, "§6" + Lang.t("webhooks.title") + "§r - " + Lang.t("webhooks.hint"), Lang.t("webhooks.tip"));
        y += ROW + 4;

        int perPage = Math.max(3, (height - y - ROW * 2 - 8) / ROW);
        pages = Math.max(1, (entries.size() + perPage - 1) / perPage);
        page = Math.min(page, pages - 1);

        if (entries.isEmpty()) {
            label(l, y, 310, "§a" + Lang.t("webhooks.none"), null);
        } else {
            for (int i = page * perPage; i < Math.min(entries.size(), (page + 1) * perPage); i++) {
                Entry e = entries.get(i);
                label(l, y, 246, e.modName() + ": §7" + WebhookKiller.mask(e.url()) + " " + status(e.url()),
                        ModIndex.displayName(e.modId()) + "\n" + WebhookKiller.mask(e.url()));
                WebhookKiller.Result res = WebhookKiller.result(e.url());
                boolean done = res != null && res.outcome() != WebhookKiller.Outcome.FAILED;
                var b = button(l + 250, y, 60, "§c" + Lang.t("webhooks.disable"),
                        e.allowed() ? Lang.t("webhooks.disableTip") : e.blockedReason(),
                        btn -> ClientBridge.setScreen(new ConfirmWebhookScreen(this, e)));
                b.active = e.allowed() && !done && !WebhookKiller.isRunning(e.url());
                y += ROW;
            }
        }

        int bottom = height - ROW - 4;
        var prev = button(l, bottom, 100, Lang.t("gui.prev"), null, b -> {
            page--;
            rebuild();
        });
        prev.active = page > 0;
        label(l + 105, bottom, 100, Lang.t("gui.page", page + 1, pages), null);
        var next = button(l + 210, bottom, 100, Lang.t("gui.next"), null, b -> {
            page++;
            rebuild();
        });
        next.active = page < pages - 1;
        button(l, bottom - ROW, 310, Lang.t("gui.done"), null, b -> close());
    }

    private static String status(String url) {
        if (WebhookKiller.isRunning(url)) return "§e" + Lang.t("webhooks.running");
        WebhookKiller.Result r = WebhookKiller.result(url);
        if (r == null) return "";
        return switch (r.outcome()) {
            case DELETED -> "§a" + Lang.t("webhooks.deleted");
            case ALREADY_GONE -> "§2" + Lang.t("webhooks.gone");
            case FAILED -> "§c" + Lang.t("webhooks.failed", r.detail());
        };
    }
}
