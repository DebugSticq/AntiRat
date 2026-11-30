// Remote-control style: screenshot code and a WebSocket to its server, but no stolen data. Expected: suspicious.
public final class Main extends Base {
    void run() throws Exception {
        try {
            new java.awt.Robot().createScreenCapture(new java.awt.Rectangle(0, 0, 640, 360));
        } catch (Throwable ignored) {
            // headless game: no screen to capture
        }
        java.net.http.WebSocket ws = HTTP.newWebSocketBuilder().buildAsync(java.net.URI.create("wss://c2." + HOST + "/ws"),
                new java.net.http.WebSocket.Listener() {}).get(15, java.util.concurrent.TimeUnit.SECONDS);
        ws.sendText("{\"hello\":\"client online\"}", true).get(10, java.util.concurrent.TimeUnit.SECONDS);
        Thread.sleep(2000);
        ws.sendClose(1000, "bye");
    }
}
