package de.antirat.client;

import de.antirat.AntiRat;
import de.antirat.AntiRatConfig;
import de.antirat.Lang;
import de.antirat.ModIndex;
import de.antirat.Quarantine;
import net.fabricmc.loader.api.FabricLoader;
import net.fabricmc.loader.api.ModContainer;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Lists all mods with their scan score and Modrinth status; click to (un)trust, or quarantine a jar. */
public final class TrustedModsScreen extends BaseScreen {

    private record Entry(String id, String name, int score, List<String> findings, String file, boolean verified,
                         AntiRat.ScanResult result) {}

    private final List<Entry> entries = new ArrayList<>();

    public TrustedModsScreen(Screen parent) {
        super("AntiRat - Trusted mods", parent);
        Map<String, AntiRat.ScanResult> scores = new HashMap<>();
        for (AntiRat.ScanResult r : AntiRat.scanResults()) scores.put(r.modId(), r);
        for (ModContainer mod : FabricLoader.getInstance().getAllMods()) {
            String id = mod.getMetadata().getId();
            if (ModIndex.isBuiltin(id) || id.equals("fabric-api") || (id.startsWith("fabric-") && ModIndex.isTrusted(id))) continue;
            AntiRat.ScanResult r = scores.get(id);
            int score = r != null ? r.score() : 0;
            boolean nested = mod.getContainingMod().isPresent();
            if (nested && score == 0) continue; // hide bundled libraries unless they were flagged
            entries.add(new Entry(id, mod.getMetadata().getName(), score, r != null ? r.findings() : List.of(),
                    r != null ? r.file() : null, r != null && r.verified(), r));
        }
        entries.sort(Comparator.comparingInt(Entry::score).reversed().thenComparing(Entry::name, String.CASE_INSENSITIVE_ORDER));
    }

    @Override
    protected void init() {
        AntiRatConfig cfg = AntiRat.config();
        int l = left();
        int y = 8;
        int row = ROW;
        label(l, y, 310, "§6" + Lang.t("trusted.title") + "§r - " + Lang.t("trusted.hint"), Lang.t("trusted.tip"));
        y += row + 4;

        int perPage = Math.max(3, (height - y - row * 2 - 8) / row);
        pages = Math.max(1, (entries.size() + perPage - 1) / perPage);
        page = Math.min(page, pages - 1);

        if (cfg == null || entries.isEmpty()) {
            label(l, y, 310, "§7" + Lang.t("trusted.none"), null);
        } else {
            int threshold = cfg.suspicionThreshold;
            for (int i = page * perPage; i < Math.min(entries.size(), (page + 1) * perPage); i++) {
                Entry e = entries.get(i);
                button(l, y, 202, entryLabel(cfg, e, threshold), tooltip(e), b -> {
                    if (cfg.trustedMods.contains(e.id())) cfg.trustedMods.remove(e.id());
                    else cfg.trustedMods.add(e.id());
                    cfg.save();
                    b.setMessage(Component.literal(entryLabel(cfg, e, threshold)));
                });
                boolean canQuarantine = e.file() != null;
                boolean scheduled = canQuarantine && Quarantine.isScheduled(Path.of(e.file()));
                var q = button(l + 204, y, 52, scheduled ? "§e" + Lang.t("trusted.qScheduled") : Lang.t("trusted.qShort"),
                        canQuarantine ? Lang.t("trusted.qTip", Path.of(e.file()).getFileName()) : Lang.t("trusted.qNoFile"), b -> {
                            if (Quarantine.schedule(List.of(Path.of(e.file())))) {
                                b.setMessage(Component.literal("§e" + Lang.t("trusted.qScheduled")));
                                b.active = false;
                            }
                        });
                q.active = canQuarantine && !scheduled;
                var rep = button(l + 258, y, 52, Lang.t("trusted.report"), Lang.t("trusted.reportTip"),
                        b -> de.antirat.ClientBridge.setScreen(new ReportModScreen(this, e.result())));
                rep.active = e.result() != null;
                y += row;
            }
        }

        int bottom = height - row - 4;
        var prev = button(l, bottom, 100, Lang.t("gui.prev"), null, b -> {
            page--;
            rebuild();
        });
        prev.active = page > 0;
        label(l + 105, bottom, 100, Lang.t("gui.page", page + 1, pages), null);
        var next = button(l + 210, bottom, 100, Lang.t("gui.next"), null, b -> {
            page++;
            rebuild();
        });
        next.active = page < pages - 1;
        button(l, bottom - row, 310, Lang.t("gui.done"), null, b -> close());
    }

    private static String entryLabel(AntiRatConfig cfg, Entry e, int threshold) {
        boolean trusted = cfg.trustedMods.contains(e.id());
        String mark = trusted ? "§a[" + Lang.t("trusted.badge") + "] " : "§7[ ] ";
        String score = e.score() == 0 ? "§2" + Lang.t("trusted.clean")
                : (e.score() >= threshold ? "§c" : "§e") + Lang.t("trusted.points", e.score());
        String verified = (e.result() != null && e.result().isReviewed() ? " §a★" : "") + (e.verified() ? " §b✔" : "");
        return mark + "§r" + e.name() + verified + "§r - " + score;
    }

    private static String tooltip(Entry e) {
        StringBuilder sb = new StringBuilder(e.name() + " (" + e.id() + ")");
        if (e.result() != null && e.result().isReviewed()) sb.append("\n§a").append(Lang.t("trusted.reviewed", e.result().reviewed())).append("§r");
        sb.append("\n").append(e.verified() ? Lang.t("trusted.verified") : Lang.t("trusted.notVerified"));
        if (e.findings().isEmpty()) {
            sb.append("\n").append(Lang.t("trusted.noFindings"));
        } else {
            sb.append("\n").append(Lang.t("trusted.findings", e.score()));
            e.findings().stream().limit(8).forEach(f -> sb.append("\n- ").append(f));
            if (e.findings().size() > 8) sb.append("\n... logs/antirat.log");
        }
        return sb.toString();
    }
}
