package de.antirat;

import net.fabricmc.api.EnvType;
import net.fabricmc.loader.api.FabricLoader;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * Collects all alerts and delivers them to the player: as in-game toast + chat message once the game
 * is running, or as a desktop popup during startup (before the game window exists).
 */
public final class AlertCenter {

    public record Alert(long time, String title, String shortText, String details) {}

    private static final int MAX_HISTORY = 100;
    private static final Deque<Alert> HISTORY = new ArrayDeque<>();
    private static final LinkedBlockingQueue<Alert> PENDING = new LinkedBlockingQueue<>();
    private static Thread deliverer;

    private AlertCenter() {}

    /**
     * @param title     short headline (toast title)
     * @param shortText one short line (toast body / chat)
     * @param details   longer explanation (desktop popup / alert history)
     */
    public static void alert(String title, String shortText, String details) {
        alert(title, shortText, details, true);
    }

    /** @param allowDesktopPopup false if the user has already seen this in a dialog */
    public static void alert(String title, String shortText, String details, boolean allowDesktopPopup) {
        Alert a = new Alert(System.currentTimeMillis(), title, shortText, details);
        synchronized (HISTORY) {
            HISTORY.addFirst(a);
            while (HISTORY.size() > MAX_HISTORY) HISTORY.removeLast();
        }
        if (!isClient()) return;

        AntiRatConfig cfg = AntiRat.config();
        boolean gameUp = ClientBridge.minecraft() != null;
        if (allowDesktopPopup && !gameUp && (cfg == null || cfg.desktopPopups)) {
            Notifier.popupAsync("AntiRat: " + title, shortText + "\n\n" + details);
        }
        PENDING.add(a);
        startDeliverer();
    }

    /** Adds an entry to the alert history only (no toast/chat/popup). */
    public static void record(String title, String shortText, String details) {
        synchronized (HISTORY) {
            HISTORY.addFirst(new Alert(System.currentTimeMillis(), title, shortText, details));
            while (HISTORY.size() > MAX_HISTORY) HISTORY.removeLast();
        }
    }

    public static List<Alert> history() {
        synchronized (HISTORY) {
            return new ArrayList<>(HISTORY);
        }
    }

    public static void clearHistory() {
        synchronized (HISTORY) {
            HISTORY.clear();
        }
    }

    private static boolean isClient() {
        try {
            return FabricLoader.getInstance().getEnvironmentType() == EnvType.CLIENT;
        } catch (Throwable t) {
            return false;
        }
    }

    private static synchronized void startDeliverer() {
        if (deliverer != null) return;
        deliverer = new Thread(AlertCenter::deliverLoop, "AntiRat-Alerts");
        deliverer.setDaemon(true);
        deliverer.start();
    }

    private static void deliverLoop() {
        while (true) {
            try {
                Alert a = PENDING.take();
                // Wait until the game exists, then hand over to the render thread
                while (ClientBridge.minecraft() == null) Thread.sleep(1000);
                Thread.sleep(250); // let bursts collect
                List<Alert> batch = new ArrayList<>();
                batch.add(a);
                PENDING.drainTo(batch);
                ClientBridge.runOnClientThread(() -> deliverInGame(batch));
            } catch (InterruptedException e) {
                return;
            } catch (Throwable ignored) {
            }
        }
    }

    private static void deliverInGame(List<Alert> batch) {
        AntiRatConfig cfg = AntiRat.config();
        boolean toasts = cfg == null || cfg.inGameToasts;
        boolean chat = cfg == null || cfg.inGameChat;
        int toastCount = 0;
        for (Alert a : batch) {
            if (toasts && toastCount < 3) {
                if (ClientBridge.toast("AntiRat: " + a.title(), a.shortText())) toastCount++;
            }
            if (chat) ClientBridge.chat("§c[AntiRat]§r " + a.title() + ": §e" + a.shortText());
        }
        if (toasts && batch.size() > toastCount && toastCount > 0) {
            ClientBridge.toast("AntiRat", Lang.t("alert.more", batch.size() - toastCount));
        }
    }
}
