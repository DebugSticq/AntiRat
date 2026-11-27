package de.antirat.mixin;

import de.antirat.TokenGuard;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.ModifyVariable;

/**
 * Many legit mods (SkyBlock API mods etc.) authenticate against their own backend via Mojang's
 * session server: they read the token and pass it to authlib's joinServer(profileId, token, serverId).
 * They only ever get the fake token from AntiRat - this hook swaps it for the real one right at
 * Mojang's own login call, so the real token goes to Mojang and nowhere else.
 * Both class names are listed because authlib renamed its session service; missing targets are ignored.
 */
@Mixin(targets = {
        "com.mojang.authlib.yggdrasil.YggdrasilMinecraftSessionService",
        "com.mojang.authlib.services.MinecraftServicesSessionService"
})
public abstract class AuthlibJoinMixin {

    @ModifyVariable(method = "joinServer", at = @At("HEAD"), argsOnly = true, ordinal = 0, require = 0)
    private String antiratRestoreTokenForMojang(String token) {
        return TokenGuard.restoreForMojang(token);
    }
}
