package de.antirat.client;

import de.antirat.ClientBridge;
import de.antirat.Lang;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;

/** "I think I got ratted - what now?" Step-by-step recovery guide. Hover a step for details. */
public final class HelpScreen extends BaseScreen {

    private static final String[][] STEPS = {
            {"help.s1", "help.s1.tip", null},
            {"help.s2", "help.s2.tip", "https://account.live.com/password/change"},
            {"help.s3", "help.s3.tip", "https://account.live.com/proofs/manage"},
            {"help.s4", "help.s4.tip", null},
            {"help.s5", "help.s5.tip", null},
            {"help.s6", "help.s6.tip", null},
    };

    public HelpScreen(Screen parent) {
        super("AntiRat - Help", parent);
    }

    @Override
    protected void init() {
        int l = left();
        int y = 8;
        int row = rowFor(STEPS.length + 4);
        label(l, y, 310, "§6" + Lang.t("help.title"), Lang.t("help.tip"));
        y += row + 4;
        for (int i = 0; i < STEPS.length; i++) {
            String[] s = STEPS[i];
            String text = (i + 1) + ". " + Lang.t(s[0]);
            String tip = Lang.t(s[1]) + (s[2] != null ? "\n\n" + Lang.t("help.copyLink", s[2]) : "");
            String url = s[2];
            var b = button(l, y, 310, text, tip, btn -> {
                if (url != null && ClientBridge.setClipboard(url)) {
                    btn.setMessage(Component.literal("§a" + Lang.t("help.copied")));
                }
            });
            if (url == null) b.active = true; // keep hover tooltip
            y += row;
        }
        discordButton(l, height - ROW * 2 - 6, 310, "discord.help");
        button(l, height - ROW - 4, 310, Lang.t("gui.done"), null, b -> close());
    }
}
