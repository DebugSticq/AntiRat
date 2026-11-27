package de.antirat.client;

import de.antirat.AntiRat;
import de.antirat.AntiRatConfig;
import de.antirat.Lang;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/** Edit allowedHosts / extraBlockedHosts in-game. */
public final class HostsScreen extends BaseScreen {

    private static final Pattern HOST = Pattern.compile("^(\\*\\.)?[a-z0-9.-]+\\.[a-z]{2,}(/\\S*)?$");

    private record Entry(boolean allowed, String host) {}

    private EditBox input;
    private String draft = "";
    private int page;

    public HostsScreen(Screen parent) {
        super("AntiRat - Hosts", parent);
    }

    @Override
    protected void init() {
        AntiRatConfig cfg = AntiRat.config();
        int l = left();
        int y = 8;
        label(l, y, 310, "§6" + Lang.t("hosts.title"), Lang.t("hosts.tip"));
        y += ROW + 4;
        if (cfg == null) {
            button(l, y, 310, Lang.t("gui.done"), null, b -> close());
            return;
        }

        input = new EditBox(this.font, l, y, 310, 20, Component.literal(Lang.t("hosts.input")));
        input.setMaxLength(255);
        input.setValue(draft);
        addRenderableWidget(input);
        y += ROW;
        button(l, y, 153, "§a" + Lang.t("hosts.addAllowed"), Lang.t("hosts.addAllowedTip"), b -> add(cfg.allowedHosts));
        button(l + 157, y, 153, "§c" + Lang.t("hosts.addBlocked"), Lang.t("hosts.addBlockedTip"), b -> add(cfg.extraBlockedHosts));
        y += ROW + 4;

        List<Entry> entries = new ArrayList<>();
        cfg.allowedHosts.forEach(h -> entries.add(new Entry(true, h)));
        cfg.extraBlockedHosts.forEach(h -> entries.add(new Entry(false, h)));
        int perPage = Math.max(2, (height - y - ROW * 2 - 8) / ROW);
        int pages = Math.max(1, (entries.size() + perPage - 1) / perPage);
        page = Math.min(page, pages - 1);
        if (entries.isEmpty()) {
            label(l, y, 310, "§7" + Lang.t("hosts.none"), null);
        }
        for (int i = page * perPage; i < Math.min(entries.size(), (page + 1) * perPage); i++) {
            Entry e = entries.get(i);
            label(l, y, 246, (e.allowed() ? "§a" + Lang.t("hosts.allowed") : "§c" + Lang.t("hosts.blocked")) + "§r " + e.host(), null);
            button(l + 250, y, 60, Lang.t("hosts.remove"), null, b -> {
                (e.allowed() ? cfg.allowedHosts : cfg.extraBlockedHosts).remove(e.host());
                cfg.save();
                keepDraft();
                rebuild();
            });
            y += ROW;
        }

        int bottom = height - ROW - 4;
        var prev = button(l, bottom, 100, Lang.t("gui.prev"), null, b -> {
            page--;
            keepDraft();
            rebuild();
        });
        prev.active = page > 0;
        label(l + 105, bottom, 100, Lang.t("gui.page", page + 1, pages), null);
        var next = button(l + 210, bottom, 100, Lang.t("gui.next"), null, b -> {
            page++;
            keepDraft();
            rebuild();
        });
        next.active = page < pages - 1;
        button(l, bottom - ROW, 310, Lang.t("gui.done"), null, b -> close());
    }

    private void keepDraft() {
        if (input != null) draft = input.getValue();
    }

    private void add(List<String> list) {
        String h = input.getValue().trim().toLowerCase(Locale.ROOT).replaceFirst("^[a-z]+://", "");
        if (!HOST.matcher(h).matches()) {
            input.setValue("");
            draft = "";
            input.setSuggestion(Lang.t("hosts.invalid"));
            return;
        }
        if (!list.contains(h)) list.add(h);
        AntiRat.config().save();
        draft = "";
        rebuild();
    }
}
