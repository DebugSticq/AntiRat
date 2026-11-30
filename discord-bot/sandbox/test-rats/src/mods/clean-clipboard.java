// A normal "copy coordinates" feature: puts text (no wallet address) into the clipboard. Expected: nothing.
public final class Main extends Base {
    void run() throws Exception {
        java.awt.datatransfer.Clipboard cb = java.awt.Toolkit.getDefaultToolkit().getSystemClipboard();
        cb.setContents(new java.awt.datatransfer.StringSelection("/tp 120 64 -35"), null);
        System.out.println("[antirat-test] copied coordinates");
    }
}
