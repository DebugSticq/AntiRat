package de.antirat.client;

import de.antirat.AlertCenter;
import de.antirat.AntiRat;
import de.antirat.ClientBridge;
import de.antirat.Lang;
import de.antirat.ModIndex;
import de.antirat.WebhookKiller;

/** "Really deactivate this webhook?" - nothing is sent before the user clicks the red button here. */
final class ConfirmWebhookScreen extends BaseScreen {

    private final WebhooksScreen list;
    private final WebhooksScreen.Entry entry;

    ConfirmWebhookScreen(WebhooksScreen list, WebhooksScreen.Entry entry) {
        super("AntiRat - Deactivate webhook", list);
        this.list = list;
        this.entry = entry;
    }

    @Override
    protected void init() {
        int l = left();
        int row = rowFor(9);
        int y = 10;
        label(l, y, 310, "§c§l" + Lang.t("confirm.title"), null);
        y += row + 4;
        label(l, y, 310, Lang.t("confirm.mod", ModIndex.displayName(entry.modId())), null);
        y += row;
        label(l, y, 310, "§7" + WebhookKiller.mask(entry.url()), Lang.t("confirm.urlTip"));
        y += row + 4;
        label(l, y, 310, "§e" + Lang.t("confirm.w1"), Lang.t("confirm.w1.tip"));
        y += row;
        label(l, y, 310, "§e" + Lang.t("confirm.w2"), Lang.t("confirm.w2.tip"));
        y += row;
        label(l, y, 310, "§e" + Lang.t("confirm.w3"), Lang.t("confirm.w3.tip"));
        y += row + 6;

        button(l, y, 150, "§c" + Lang.t("confirm.yes"), Lang.t("confirm.yesTip"), b -> {
            b.active = false;
            String mod = ModIndex.displayName(entry.modId());
            WebhookKiller.deactivate(entry.url(), mod, AntiRat.unguardedProxy()).thenAccept(res -> ClientBridge.runOnClientThread(() -> {
                String key = switch (res.outcome()) {
                    case DELETED -> "confirm.done";
                    case ALREADY_GONE -> "confirm.gone";
                    case FAILED -> "confirm.failed";
                };
                AlertCenter.alert(Lang.t("confirm.resultTitle"), Lang.t(key, mod, res.detail()),
                        Lang.t(key, mod, res.detail()) + "\n" + WebhookKiller.mask(entry.url()));
                list.refresh();
            }));
            ClientBridge.setScreen(list);
        });
        button(l + 160, y, 150, Lang.t("confirm.cancel"), null, b -> close());
    }
}
