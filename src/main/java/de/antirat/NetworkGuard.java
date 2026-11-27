package de.antirat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Global ProxySelector: consulted by HttpURLConnection, java.net.http.HttpClient and plain sockets
 * before every connection. Connections to exfiltration targets are routed to a dead local port
 * and therefore fail.
 */
final class NetworkGuard extends ProxySelector {


    private static final InetSocketAddress DEAD_END = new InetSocketAddress(InetAddress.getLoopbackAddress(), 1);
    private static final List<Proxy> BLOCK_HTTP = List.of(new Proxy(Proxy.Type.HTTP, DEAD_END));
    private static final List<Proxy> BLOCK_SOCKS = List.of(new Proxy(Proxy.Type.SOCKS, DEAD_END));
    private static final Set<String> LOGGED = ConcurrentHashMap.newKeySet();
    private static final Set<String> POPPED = ConcurrentHashMap.newKeySet();

    private static volatile int blockedCount;

    private static volatile NetworkGuard installed;

    private final ProxySelector delegate;

    private NetworkGuard(ProxySelector delegate) {
        this.delegate = delegate;
    }

    /**
     * The proxy selector that was active before AntiRat - used only for AntiRat's own, user-confirmed
     * webhook deactivation request (which would otherwise be blocked by the webhook rule).
     */
    static ProxySelector unguarded() {
        NetworkGuard g = installed;
        if (g != null && g.delegate != null) return g.delegate;
        ProxySelector cur = ProxySelector.getDefault();
        return cur instanceof NetworkGuard ng && ng.delegate != null ? ng.delegate : HttpClientDirect.SELECTOR;
    }

    /** Fallback: no proxy at all. */
    private static final class HttpClientDirect extends ProxySelector {
        static final HttpClientDirect SELECTOR = new HttpClientDirect();

        @Override
        public List<Proxy> select(URI uri) {
            return List.of(Proxy.NO_PROXY);
        }

        @Override
        public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
        }
    }

    /** True if our selector is still the JVM-wide default (another mod could have replaced it). */
    static boolean isActive() {
        NetworkGuard g = installed;
        return g != null && ProxySelector.getDefault() == g;
    }

    static int blockedCount() {
        return blockedCount;
    }

    static void install() {
        ProxySelector current = ProxySelector.getDefault();
        if (current instanceof NetworkGuard) return;
        installed = new NetworkGuard(current);
        ProxySelector.setDefault(installed);
        AntiRatLog.info("Network guard active.");
    }

    @Override
    public List<Proxy> select(URI uri) {
        try {
            String decision = decide(uri);
            if (decision != null) {
                String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
                return scheme.startsWith("socket") ? BLOCK_SOCKS : BLOCK_HTTP;
            }
        } catch (Throwable t) {
            // The guard must never break the game
        }
        if (delegate != null) return delegate.select(uri);
        return List.of(Proxy.NO_PROXY);
    }

    /** @return reason for blocking, or null. */
    private String decide(URI uri) {
        AntiRatConfig cfg = AntiRat.config();
        if (cfg == null || cfg.isOff() || !cfg.networkGuard) return null;
        String host = uri.getHost();
        if (host == null) return null;
        host = host.toLowerCase(Locale.ROOT);
        String path = uri.getRawPath() == null ? "" : uri.getRawPath().toLowerCase(Locale.ROOT);

        if (matchesAny(host, path, cfg.allowedHosts) && !TokenVault.containsPlaceholder(uri.toString())) return null;

        CallerInspector.Culprit culprit = CallerInspector.findUntrusted();
        String who = culprit != null ? culprit.describe() : "unknown (no mod on the call stack)";

        String reason = null;
        boolean tokenLeak = false;
        String full = uri.toString();
        String real = TokenVault.reveal();
        if (TokenVault.containsPlaceholder(full) || (real != null && real.length() >= 20 && full.contains(real))) {
            reason = "the request contains your session token (token theft!)";
            tokenLeak = true;
        } else {
            reason = classify(host, path, cfg.allowedHosts, cfg.extraBlockedHosts);
            if (reason == null && cfg.blockAllUntrustedModTraffic && culprit != null) {
                reason = "paranoid mode: connection from an untrusted mod";
            }
        }

        if (reason != null) {
            blockedCount++;
            Stats.increment(tokenLeak ? Stats.TOKEN_LEAKS : Stats.CONNECTIONS_BLOCKED);
            String target = host + path;
            AntiRatLog.alert("CONNECTION BLOCKED: " + target + " - " + reason + " - triggered by " + who);
            if (POPPED.add(host + "|" + (culprit != null ? culprit.modId() : "?"))) {
                String by = culprit != null ? ModIndex.displayName(culprit.modId()) : "unknown code";
                AlertCenter.alert(Lang.t(tokenLeak ? "alert.leak.title" : "alert.net.title"),
                        Lang.t("alert.net.short", by, host),
                        Lang.t("alert.net.details", target, reason, who));
            }
            return reason;
        }

        if (cfg.logModConnections && culprit != null && LOGGED.add(culprit.modId() + "|" + host)) {
            AntiRatLog.info("Mod connection: " + ModIndex.displayName(culprit.modId()) + " -> " + host);
        }
        return null;
    }

    /**
     * Pure rule check (unit-testable).
     * @return reason why host+path is blocked, or null
     */
    static String classify(String host, String path, List<String> allowed, List<String> extraBlocked) {
        host = host.toLowerCase(Locale.ROOT);
        path = path == null ? "" : path.toLowerCase(Locale.ROOT);
        if (matchesAny(host, path, allowed)) return null;
        if (isWebhook(host, path)) return "webhook (the usual way to send out stolen data)";
        if (matchesAny(host, path, RuleSet.get().blocked)) return "known exfiltration/tunnel service";
        if (matchesAny(host, path, extraBlocked)) return "listed in extraBlockedHosts";
        return null;
    }

    private static boolean isWebhook(String host, String path) {
        for (String h : RuleSet.get().webhookHosts) {
            if (hostMatches(host, h) && path.contains("/webhooks")) return true;
        }
        return false;
    }

    private static boolean matchesAny(String host, String path, List<String> entries) {
        for (String raw : entries) {
            if (raw == null || raw.isBlank()) continue;
            String e = raw.trim().toLowerCase(Locale.ROOT);
            e = e.replaceFirst("^[a-z]+://", "");
            int slash = e.indexOf('/');
            String h = slash < 0 ? e : e.substring(0, slash);
            String p = slash < 0 ? "" : e.substring(slash);
            if (hostMatches(host, h) && path.startsWith(p)) return true;
        }
        return false;
    }

    private static boolean hostMatches(String host, String pattern) {
        if (pattern.startsWith("*.")) pattern = pattern.substring(2);
        return host.equals(pattern) || host.endsWith("." + pattern);
    }

    @Override
    public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
        if (DEAD_END.equals(sa)) return;
        if (delegate != null) delegate.connectFailed(uri, sa, ioe);
    }
}
