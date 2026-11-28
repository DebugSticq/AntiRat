package de.antirat.standalone;

import de.antirat.Blocklist;
import de.antirat.IssueReport;
import de.antirat.MiniJson;
import de.antirat.RuleSet;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Machine-readable output for tools such as the Discord bot ({@code --json}, {@code --json-blocklist}). */
final class JsonOutput {

    private static final Pattern WEIGHT = Pattern.compile("\\(([+-]\\d+)");

    private JsonOutput() {}

    static String scan(List<String> files, boolean modrinth) {
        List<Path> jars = new ArrayList<>();
        List<String> errors = new ArrayList<>();
        for (String f : files) {
            Path p = Paths.get(f).toAbsolutePath().normalize();
            if (Files.isRegularFile(p)) jars.add(p);
            else errors.add(f);
        }
        List<StandaloneScanner.JarResult> results = StandaloneScanner.scanFiles(jars, modrinth);

        StringBuilder sb = new StringBuilder(4096);
        sb.append("{\"antirat\":").append(MiniJson.quote(IssueReport.version()))
                .append(",\"rules\":").append(RuleSet.get().version)
                .append(",\"rulesSource\":").append(MiniJson.quote(RuleSet.get().source))
                .append(",\"threshold\":").append(StandaloneScanner.THRESHOLD)
                .append(",\"missing\":").append(strings(errors))
                .append(",\"results\":[");
        for (int i = 0; i < results.size(); i++) {
            StandaloneScanner.JarResult r = results.get(i);
            if (i > 0) sb.append(',');
            sb.append("{\"file\":").append(MiniJson.quote(r.file.getFileName().toString()))
                    .append(",\"modId\":").append(MiniJson.quote(r.modId))
                    .append(",\"name\":").append(MiniJson.quote(r.name))
                    .append(",\"version\":").append(MiniJson.quote(r.version))
                    .append(",\"loader\":").append(MiniJson.quote(r.loader))
                    .append(",\"minecraft\":").append(MiniJson.quote(r.minecraftDep))
                    .append(",\"depends\":").append(strings(r.depends))
                    .append(",\"score\":").append(r.score)
                    .append(",\"suspicious\":").append(r.score >= StandaloneScanner.THRESHOLD)
                    .append(",\"blocklisted\":").append(r.findings.stream().anyMatch(f -> f.contains("KNOWN RAT")))
                    .append(",\"sha1\":").append(MiniJson.quote(r.sha1 == null ? "" : r.sha1))
                    .append(",\"sha256\":").append(MiniJson.quote(r.sha256 == null ? "" : r.sha256))
                    .append(",\"modrinth\":").append(MiniJson.quote(r.modrinth))
                    .append(",\"modrinthVersion\":").append(MiniJson.quote(r.modrinthVersion == null ? "" : r.modrinthVersion))
                    .append(",\"reviewed\":").append(r.isReviewed())
                    .append(",\"reviewedAs\":").append(MiniJson.quote(r.reviewed == null ? "" : r.reviewed))
                    .append(",\"reviewNote\":").append(MiniJson.quote(r.reviewNote == null ? "" : r.reviewNote))
                    .append(",\"error\":").append(MiniJson.quote(r.error == null ? "" : r.error))
                    .append(",\"webhooks\":").append(strings(new ArrayList<>(new TreeSet<>(r.webhooks))))
                    .append(",\"findings\":[");
            for (int j = 0; j < r.findings.size(); j++) {
                String f = r.findings.get(j);
                if (j > 0) sb.append(',');
                Matcher m = WEIGHT.matcher(f);
                int w = m.find() ? Integer.parseInt(m.group(1)) : 0;
                sb.append("{\"text\":").append(MiniJson.quote(f)).append(",\"weight\":").append(w).append('}');
            }
            sb.append("]}");
        }
        return sb.append("]}").toString();
    }

    static String blocklist() {
        RuleSet rules = RuleSet.get();
        StringBuilder sb = new StringBuilder(32_768);
        sb.append("{\"rules\":").append(rules.version).append(",\"rulesSource\":").append(MiniJson.quote(rules.source)).append(",\"entries\":[");
        boolean first = true;
        for (String h : new TreeSet<>(Blocklist.bundled())) {
            if (!first) sb.append(',');
            first = false;
            String note = rules.hashNotes.getOrDefault(h, "");
            sb.append("{\"hash\":").append(MiniJson.quote(h)).append(",\"note\":").append(MiniJson.quote(note)).append('}');
        }
        sb.append("],\"trusted\":[");
        first = true;
        for (String h : new TreeSet<>(rules.trusted.keySet())) {
            RuleSet.Trust t = rules.trusted.get(h);
            if (!first) sb.append(',');
            first = false;
            sb.append("{\"hash\":").append(MiniJson.quote(h)).append(",\"modId\":").append(MiniJson.quote(t.modId()))
                    .append(",\"version\":").append(MiniJson.quote(t.version())).append(",\"note\":").append(MiniJson.quote(t.note())).append('}');
        }
        return sb.append("]}").toString();
    }

    private static String strings(List<String> list) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(MiniJson.quote(list.get(i)));
        }
        return sb.append(']').toString();
    }
}
