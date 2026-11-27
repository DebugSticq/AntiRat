package de.antirat.mixin;

import de.antirat.TokenGuard;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

/**
 * Hooks the session token getters. The target is a string so the mod does not depend on
 * Minecraft classes at compile time. require = 0: if a method is missing, the game still starts.
 */
@Mixin(targets = "net.minecraft.client.User")
public abstract class UserMixin {

    @Inject(method = "getAccessToken", at = @At("RETURN"), cancellable = true, require = 0)
    private void antiratGuardToken(CallbackInfoReturnable<String> cir) {
        cir.setReturnValue(TokenGuard.filterAccessToken(cir.getReturnValue()));
    }

    @Inject(method = "getSessionId", at = @At("RETURN"), cancellable = true, require = 0)
    private void antiratGuardSession(CallbackInfoReturnable<String> cir) {
        cir.setReturnValue(TokenGuard.filterSessionId(cir.getReturnValue()));
    }
}
