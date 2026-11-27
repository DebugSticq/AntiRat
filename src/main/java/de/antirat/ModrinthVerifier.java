package de.antirat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Collection;
import java.util.HashMap;
import java.util.Map;

/**
 * Asks Modrinth whether exact jar files (by SHA-1) are published there.
 * One batched request for all mods; short timeout so a missing internet connection never blocks the launch.
 */
public final class ModrinthVerifier {

    /** Result for one file. */
    public record Status(boolean reachable, boolean published, String projectId, String version) {
        static final Status UNREACHABLE = new Status(false, false, null, null);
        static final Status NOT_FOUND = new Status(true, false, null, null);
    }

    private static final URI ENDPOINT = URI.create("https://api.modrinth.com/v2/version_files");
    private static final String USER_AGENT = "AntiRat/1.1 (Minecraft mod security scanner)";

    private ModrinthVerifier() {}

    /** @return sha1 -> status (every requested hash is present in the map) */
    public static Map<String, Status> lookup(Collection<String> sha1s) {
        Map<String, Status> out = new HashMap<>();
        if (sha1s.isEmpty()) return out;
        try {
            StringBuilder body = new StringBuilder("{\"algorithm\":\"sha1\",\"hashes\":[");
            boolean first = true;
            for (String h : sha1s) {
                if (!first) body.append(',');
                body.append(MiniJson.quote(h));
                first = false;
            }
            body.append("]}");

            HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
            HttpRequest req = HttpRequest.newBuilder(ENDPOINT)
                    .timeout(Duration.ofSeconds(5))
                    .header("User-Agent", USER_AGENT)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
                    .build();
            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) throw new IllegalStateException("HTTP " + resp.statusCode());

            Map<String, Object> json = MiniJson.parseObject(resp.body());
            for (String sha1 : sha1s) {
                Object v = json.get(sha1);
                if (v instanceof Map<?, ?> o) {
                    out.put(sha1, new Status(true, true, str(o, "project_id"), str(o, "version_number")));
                } else {
                    out.put(sha1, Status.NOT_FOUND);
                }
            }
            AntiRatLog.info("Modrinth check: " + out.values().stream().filter(Status::published).count() + "/" + sha1s.size()
                    + " jar(s) are published on Modrinth.");
        } catch (Throwable t) {
            AntiRatLog.warn("Modrinth check not possible (offline?): " + t);
            for (String sha1 : sha1s) out.put(sha1, Status.UNREACHABLE);
        }
        return out;
    }

    private static String str(Map<?, ?> o, String key) {
        Object e = o.get(key);
        return e instanceof String str ? str : null;
    }
}
