package com.terraformersmc.modmenu.api;

/**
 * Compile-time stub of Mod Menu's API (binary-compatible with the real one).
 * Excluded from the built jar - at runtime the real Mod Menu classes are used.
 */
public interface ModMenuApi {
    default ConfigScreenFactory<?> getModConfigScreenFactory() {
        return parent -> null;
    }
}
