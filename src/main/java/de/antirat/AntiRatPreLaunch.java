package de.antirat;

import net.fabricmc.api.EnvType;
import net.fabricmc.loader.api.FabricLoader;
import net.fabricmc.loader.api.entrypoint.PreLaunchEntrypoint;

public final class AntiRatPreLaunch implements PreLaunchEntrypoint {
    @Override
    public void onPreLaunch() {
        AntiRat.bootstrap(); // in case the mixin plugin did not run
        AntiRatConfig cfg = AntiRat.config();
        if (cfg == null || cfg.isOff()) return;
        if (FabricLoader.getInstance().getEnvironmentType() == EnvType.CLIENT) {
            TokenProtection.arm();
        }
    }
}
