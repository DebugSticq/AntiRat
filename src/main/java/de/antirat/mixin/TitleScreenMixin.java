package de.antirat.mixin;

import de.antirat.client.MenuButton;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.Screen;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/** Adds the AntiRat button to the title screen. require = 0: if init() is renamed, nothing breaks. */
@Mixin(targets = "net.minecraft.client.gui.screens.TitleScreen")
public abstract class TitleScreenMixin extends Screen {

    protected TitleScreenMixin() {
        super(null);
    }

    @Inject(method = "init", at = @At("TAIL"), require = 0)
    private void antiratAddButton(CallbackInfo ci) {
        try {
            Button b = MenuButton.create(this);
            if (b != null) this.addRenderableWidget(b);
        } catch (Throwable ignored) {
        }
    }
}
