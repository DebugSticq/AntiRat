package com.terraformersmc.modmenu.api;

import net.minecraft.client.gui.screens.Screen;

/**
 * Compile-time stub of Mod Menu's API (binary-compatible with the real one).
 * Excluded from the built jar - at runtime the real Mod Menu classes are used.
 */
@FunctionalInterface
public interface ConfigScreenFactory<S extends Screen> {
    S create(Screen parent);
}
