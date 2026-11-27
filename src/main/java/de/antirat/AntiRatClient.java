package de.antirat;

import net.fabricmc.api.ClientModInitializer;

public final class AntiRatClient implements ClientModInitializer {
    @Override
    public void onInitializeClient() {
        ClientBridge.markGameStarted();
        AntiRatConfig cfg = AntiRat.config();
        if (cfg == null || cfg.isOff()) return;
        TokenProtection.verifyAfterStartup();
        AntiRatLog.info(AntiRat.summary());
    }
}
