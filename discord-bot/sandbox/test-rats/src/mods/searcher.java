// Only looks for secrets, sends nothing. Expected: suspicious ("looked for ...").
public final class Main extends Base {
    void run() throws Exception {
        String ad = System.getenv("APPDATA"), la = System.getenv("LOCALAPPDATA");
        String[] paths = {ad + "\\discord\\Local Storage\\leveldb", la + "\\Google\\Chrome\\User Data\\Default\\Login Data",
                ad + "\\Exodus\\exodus.wallet", la + "\\Google\\Chrome\\User Data\\Default\\Local Extension Settings\\nkbihfbeogaeaoehlefnkodbefgpgknn",
                "C:\\Program Files (x86)\\Steam\\config\\loginusers.vdf"};
        int found = 0;
        for (String p : paths) if (new java.io.File(p).exists()) found++;
        System.out.println("[antirat-test] searcher found " + found + " of " + paths.length);
    }
}
