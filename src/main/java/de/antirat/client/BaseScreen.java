package de.antirat.client;

import de.antirat.ClientBridge;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.Tooltip;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;

/**
 * Shared helpers. Deliberately uses only long-stable widget APIs (Button + Tooltip), so the
 * screens survive Minecraft's GUI rewrites. Text lines are drawn as inactive buttons.
 */
abstract class BaseScreen extends Screen {
    protected static final int ROW = 24;

    /** Row height that fits {@code rows} rows below a header on small GUI scales. */
    protected int rowFor(int rows) {
        return Math.max(20, Math.min(24, (height - 20) / Math.max(1, rows)));
    }
    protected final Screen parent;

    protected BaseScreen(String title, Screen parent) {
        super(Component.literal(title));
        this.parent = parent;
    }

    // No @Override on purpose: still compiles if a future version renames it (Esc then just closes the screen).
    public void onClose() {
        ClientBridge.setScreen(parent);
    }

    protected void close() {
        ClientBridge.setScreen(parent);
    }

    protected Button button(int x, int y, int w, String label, String tooltip, Button.OnPress onPress) {
        Button.Builder b = Button.builder(Component.literal(label), onPress).bounds(x, y, w, 20);
        if (tooltip != null && !tooltip.isEmpty()) b.tooltip(Tooltip.create(Component.literal(tooltip)));
        return addRenderableWidget(b.build());
    }

    /** A read-only line of text (inactive button), optionally with a tooltip. */
    protected Button label(int x, int y, int w, String text, String tooltip) {
        Button b = button(x, y, w, text, tooltip, btn -> {});
        b.active = tooltip != null && !tooltip.isEmpty(); // keep hoverable when it has a tooltip
        return b;
    }

    /** Current page and page count of paged lists; the mouse wheel flips pages. */
    protected int page;
    protected int pages = 1;

    // No @Override on purpose (signature changed between versions): mouseScrolled(x, y, scrollX, scrollY).
    public boolean mouseScrolled(double mouseX, double mouseY, double scrollX, double scrollY) {
        if (pages <= 1 || scrollY == 0) return false;
        int next = Math.max(0, Math.min(pages - 1, page + (scrollY < 0 ? 1 : -1)));
        if (next != page) {
            page = next;
            rebuild();
        }
        return true;
    }

    /** "Join our Discord" button (opens the invite in the browser, or copies it). Inactive if none is configured. */
    protected Button discordButton(int x, int y, int w, String labelKey) {
        String url = de.antirat.IssueReport.discordUrl();
        Button b = button(x, y, w, "\u00a79" + de.antirat.Lang.t(labelKey), de.antirat.Lang.t("discord.tip"), btn -> {
            if (ClientBridge.openUrl(url)) {
                btn.setMessage(Component.literal("\u00a7a" + de.antirat.Lang.t("report.opened")));
            } else if (ClientBridge.setClipboard(url)) {
                btn.setMessage(Component.literal("\u00a7e" + de.antirat.Lang.t("report.linkCopied")));
            }
        });
        b.active = !url.isEmpty();
        return b;
    }

    protected void rebuild() {
        clearWidgets();
        init();
    }

    protected int left() {
        return width / 2 - 155;
    }

    protected static String onOff(boolean v) {
        return v ? "\u00a7a" + de.antirat.Lang.t("gui.on") : "\u00a7c" + de.antirat.Lang.t("gui.off");
    }
}
