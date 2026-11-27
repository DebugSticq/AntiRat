package de.antirat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Collection;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deactivates (deletes) a Discord webhook that a rat uses to receive stolen data.
 * Anyone who knows a webhook URL may delete it; this is a common way to shut down a rat.
 * Only ever called after the user confirmed it for one specific URL in the GUI. No message is ever sent.
 */
public final class WebhookKiller {

    public enum Outcome { DELETED, ALREADY_GONE, FAILED }

    public record Result(Outcome outcome, String detail) {}

    /** Discord webhook URL: id (snowflake) + token. */
    static final Pattern WEBHOOK = Pattern.compile(
            "https?://(?:(?:canary|ptb)\\.)?discord(?:app)?\\.com/api/(?:v\\d{1,2}/)?webhooks/(\\d{15,22})/([A-Za-z0-9_-]{30,100})");

    private static final Map<String, Result> RESULTS = new ConcurrentHashMap<>();
    private static final Map<String, CompletableFuture<Result>> RUNNING = new ConcurrentHashMap<>();

    private WebhookKiller() {}

    /** Adds every Discord webhook URL contained in {@code text} (normalized) to {@code out}. */
    public static void extract(String text, Collection<String> out) {
        if (text == null || text.length() < 40 || !text.contains("ebhooks")) return;
        Matcher m = WEBHOOK.matcher(text);
        while (m.find()) out.add(normalize(m.group(1), m.group(2)));
    }

    static String normalize(String id, String token) {
        return RuleSet.get().constant("webhookbase") + id + "/" + token;
    }

    /** For display: hides most of the secret token part. */
    public static String mask(String url) {
        Matcher m = WEBHOOK.matcher(url);
        if (!m.matches()) return url;
        String token = m.group(2);
        String base = RuleSet.get().constant("webhookbase").replaceFirst("^https://", "");
        return base + m.group(1) + "/" + token.substring(0, 4) + "..." + token.substring(token.length() - 4);
    }

    /** The actual DELETE request (separate for testing). */
    static Result send(URI uri, java.net.ProxySelector proxy) {
        try {
            HttpClient client = HttpClient.newBuilder()
                    .proxy(proxy)
                    .connectTimeout(Duration.ofSeconds(5))
                    .build();
            HttpRequest req = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(10))
                    .header("User-Agent", "AntiRat (Minecraft mod security; deactivating a malicious webhook)")
                    .DELETE()
                    .build();
            int code = client.send(req, HttpResponse.BodyHandlers.discarding()).statusCode();
            if (code == 204 || code == 200) return new Result(Outcome.DELETED, "HTTP " + code);
            if (code == 404 || code == 401) return new Result(Outcome.ALREADY_GONE, "HTTP " + code);
            return new Result(Outcome.FAILED, "HTTP " + code);
        } catch (Exception e) {
            return new Result(Outcome.FAILED, e.getClass().getSimpleName());
        }
    }

    public static Result result(String url) {
        return RESULTS.get(url);
    }

    public static boolean isRunning(String url) {
        CompletableFuture<Result> f = RUNNING.get(url);
        return f != null && !f.isDone();
    }

    /**
     * Sends a single DELETE request for the webhook. Never throws; the future always completes.
     * @param foundIn name of the mod the webhook was found in (for the log)
     * @param proxy   proxy selector to use (the mod passes the one that was active before AntiRat's guard)
     */
    public static CompletableFuture<Result> deactivate(String url, String foundIn, java.net.ProxySelector proxy) {
        Matcher m = WEBHOOK.matcher(url == null ? "" : url);
        if (!m.matches()) {
            return CompletableFuture.completedFuture(new Result(Outcome.FAILED, "not a Discord webhook URL"));
        }
        String target = normalize(m.group(1), m.group(2));
        CompletableFuture<Result> f = RUNNING.computeIfAbsent(target, t -> CompletableFuture.supplyAsync(() -> {
            Result r = send(URI.create(t), proxy);
            RESULTS.put(t, r);
            if (r.outcome() == Outcome.DELETED) Stats.increment(Stats.WEBHOOKS_DISABLED);
            AntiRatLog.alert("Webhook deactivation (" + r.outcome() + ", " + r.detail() + ") for " + mask(t)
                    + " found in " + foundIn);
            return r;
        }));
        // allow a retry after a failure (e.g. offline)
        f.thenAccept(res -> {
            if (res.outcome() == Outcome.FAILED) RUNNING.remove(target, f);
        });
        return f;
    }
}
