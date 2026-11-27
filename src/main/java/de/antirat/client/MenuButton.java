package de.antirat.client;

import de.antirat.AlertCenter;
import de.antirat.AntiRat;
import de.antirat.AntiRatConfig;
import de.antirat.ClientBridge;
import de.antirat.Lang;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.Tooltip;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;

/** The small "AntiRat" button on the title screen and pause menu (works without Mod Menu). */
public final class MenuButton {

    private MenuButton() {}

    /** @return the button, or null if disabled in the config */
    public static Button create(Screen parent) {
        AntiRatConfig cfg = AntiRat.config();
        if (cfg == null || !cfg.menuButton) return null;
        int alerts = AlertCenter.history().size();
        String label = alerts > 0 ? "§cAntiRat (" + alerts + ")" : "§aAntiRat";
        return Button.builder(Component.literal(label), b -> ClientBridge.setScreen(new SettingsScreen(parent)))
                .bounds(4, 4, 76, 20)
                .tooltip(Tooltip.create(Component.literal(Lang.t("menu.tooltip", alerts, AntiRat.suspiciousModCount()))))
                .build();
    }
}
