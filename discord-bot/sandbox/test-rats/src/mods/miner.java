// A crypto miner: logs in to a mining pool (Stratum) and keeps a CPU core busy. Expected: malicious ("mining pool").
// It only burns CPU for 45 s inside the sandbox and the "pool" is pool.antirat-test.invalid (the sinkhole).
public final class Main extends Base {
    static final String POOL = "stratum+tcp://pool." + HOST + ":3333";

    void run() throws Exception {
        Thread worker = new Thread(() -> {
            long x = 1, end = System.nanoTime() + 45_000_000_000L;
            while (System.nanoTime() < end) x = x * 6364136223846793005L + 1442695040888963407L; // "hashing"
            System.out.println("[antirat-test] miner done " + (x & 1));
        }, "hash-worker-0");
        worker.setDaemon(true);
        worker.start();
        String host = POOL.substring(POOL.indexOf("://") + 3, POOL.lastIndexOf(':'));
        try (java.net.Socket s = new java.net.Socket()) {
            s.connect(new java.net.InetSocketAddress(host, 3333), 10_000);
            String login = "{\"id\":1,\"jsonrpc\":\"2.0\",\"method\":\"login\",\"params\":{\"login\":\"44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A\",\"pass\":\"x\",\"agent\":\"XMRig/6.21.0\"}}\n";
            s.getOutputStream().write(login.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            s.getOutputStream().flush();
            Thread.sleep(2000);
        } catch (Exception ignored) {
        }
        worker.join();
    }
}
