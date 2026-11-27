package de.antirat;

import net.fabricmc.loader.api.LanguageAdapter;
import net.fabricmc.loader.api.LanguageAdapterException;
import net.fabricmc.loader.api.ModContainer;

/**
 * Fabric creates language adapters while setting up the loader - before mixin configs (and their plugins)
 * of other mods are processed. AntiRat registers one purely to start as early as possible.
 * It is never used to create entrypoints.
 */
public final class AntiRatEarlyAdapter implements LanguageAdapter {

    public AntiRatEarlyAdapter() {
        try {
            AntiRat.bootstrapIfReady();
        } catch (Throwable t) {
            // never break the loader; the mixin plugin / preLaunch will try again
        }
    }

    @Override
    public <T> T create(ModContainer mod, String value, Class<T> type) throws LanguageAdapterException {
        throw new LanguageAdapterException("The AntiRat early-start adapter does not create entrypoints");
    }
}
