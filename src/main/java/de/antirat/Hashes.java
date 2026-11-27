package de.antirat;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

/** File hashing (no Fabric dependencies, also used by the standalone scanner). */
public final class Hashes {

    private Hashes() {}

    /** @return {sha1, sha256} as lowercase hex, or null if the file can't be read */
    public static String[] sha1AndSha256(Path file) {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[1 << 16];
            int n;
            while ((n = in.read(buf)) > 0) {
                sha1.update(buf, 0, n);
                sha256.update(buf, 0, n);
            }
            HexFormat hex = HexFormat.of();
            return new String[]{hex.formatHex(sha1.digest()), hex.formatHex(sha256.digest())};
        } catch (Exception e) {
            return null;
        }
    }
}
