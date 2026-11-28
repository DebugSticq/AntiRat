package de.antirat.client;

import de.antirat.AntiRat;
import de.antirat.ClientBridge;
import de.antirat.IssueReport;
import de.antirat.Lang;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;

import java.nio.file.Path;

/** Preview of a mod report. Opens a pre-filled GitHub issue in the browser - the user submits it there. */
final class ReportModScreen extends BaseScreen {

    private final IssueReport.ModInfo info;

    ReportModScreen(Screen parent, AntiRat.ScanResult r) {
        super("AntiRat - Report mod", parent);
        this.info = new IssueReport.ModInfo(r.modId(), r.name(), r.file() != null ? Path.of(r.file()).getFileName().toString() : null,
                r.sha256(), r.modrinth(), r.score(), r.findings(), r.webhooks(), r.sha1(), r.version());
    }

    @Override
    protected void init() {
        int l = left();
        int row = rowFor(10);
        int y = 10;
        label(l, y, 310, "§6" + Lang.t("report.title", info.name()), null);
        y += row + 4;
        label(l, y, 310, Lang.t("report.preview"), IssueReport.title(info) + "\n\n" + IssueReport.body(info));
        y += row;
        label(l, y, 310, "§a" + Lang.t("report.private1"), Lang.t("report.private.tip"));
        y += row;
        label(l, y, 310, "§a" + Lang.t("report.private2"), Lang.t("report.private.tip"));
        y += row + 6;

        String url = IssueReport.url(info);
        var open = button(l, y, 310, Lang.t("report.open"), url != null ? Lang.t("report.openTip") : Lang.t("report.noRepo"), b -> {
            if (ClientBridge.openUrl(url)) {
                b.setMessage(Component.literal("§a" + Lang.t("report.opened")));
            } else {
                ClientBridge.setClipboard(url);
                b.setMessage(Component.literal("§e" + Lang.t("report.linkCopied")));
            }
        });
        open.active = url != null;
        y += row;
        button(l, y, 310, Lang.t("report.copy"), Lang.t("report.copyTip"), b -> {
            ClientBridge.setClipboard(IssueReport.title(info) + "\n\n" + IssueReport.body(info));
            b.setMessage(Component.literal("§a" + Lang.t("report.copied")));
        });
        y += row;
        String review = IssueReport.reviewUrl(info);
        var req = button(l, y, 310, "§a" + Lang.t("review.request"), Lang.t("review.requestTip"), b -> {
            if (ClientBridge.openUrl(review)) {
                b.setMessage(Component.literal("§a" + Lang.t("report.opened")));
            } else {
                ClientBridge.setClipboard(review);
                b.setMessage(Component.literal("§e" + Lang.t("report.linkCopied")));
            }
        });
        req.active = review != null && info.sha256() != null;
        y += row;
        button(l, y, 310, Lang.t("gui.done"), null, b -> close());
    }
}
