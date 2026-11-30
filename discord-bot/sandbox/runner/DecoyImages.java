import java.awt.*;
import java.awt.geom.AffineTransform;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.io.File;
import java.util.Random;
import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.ImageOutputStream;

/**
 * Renders the sandbox's decoy pictures: believable screenshots/photos of seed phrases, passwords and backup codes.
 * Every value drawn is a fake decoy of this run. Runs once before the game starts (not visible to mods).
 *
 *   java -Djava.awt.headless=true DecoyImages <outDir> <seed words> <password> <user> <email> <random seed>
 */
public final class DecoyImages {
    static String[] words;
    static String password, user, email;
    static Random rnd;

    public static void main(String[] a) throws Exception {
        File out = new File(a[0]);
        out.mkdirs();
        words = a[1].trim().split("\\s+");
        password = a[2];
        user = a[3];
        email = a[4];
        rnd = new Random(Long.parseLong(a[5]));
        ImageIO.write(metamask(), "png", new File(out, "seed_phrase.png"));
        ImageIO.write(desktop(), "png", new File(out, "screenshot.png"));
        ImageIO.write(walletBackup(), "png", new File(out, "wallet_backup.png"));
        jpeg(stickyNote(), new File(out, "passwords.jpg"), 0.86f);
        ImageIO.write(backupCodes(), "png", new File(out, "recovery_codes.png"));
        ImageIO.write(phone(), "png", new File(out, "metamask_seed.png"));
    }

    // ------------------------------------------------------------------ helpers
    static Graphics2D gfx(BufferedImage img) {
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_LCD_HRGB);
        g.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
        g.setRenderingHint(RenderingHints.KEY_FRACTIONALMETRICS, RenderingHints.VALUE_FRACTIONALMETRICS_ON);
        return g;
    }

    static Font sans(int style, float size) { return new Font("DejaVu Sans", style, 1).deriveFont(size); }
    static Font mono(float size) { return new Font("DejaVu Sans Mono", Font.PLAIN, 1).deriveFont(size); }

    static void round(Graphics2D g, Color c, double x, double y, double w, double h, double r) {
        g.setColor(c);
        g.fill(new RoundRectangle2D.Double(x, y, w, h, r, r));
    }

    static void text(Graphics2D g, String s, Color c, Font f, int x, int y) {
        g.setColor(c);
        g.setFont(f);
        g.drawString(s, x, y);
    }

    static void centered(Graphics2D g, String s, Color c, Font f, int cx, int y) {
        g.setFont(f);
        text(g, s, c, f, cx - g.getFontMetrics().stringWidth(s) / 2, y);
    }

    static String word(int i) { return i < words.length ? words[i] : "word"; }

    /** Grid of numbered seed words (MetaMask/Exodus style). */
    static void wordGrid(Graphics2D g, int x, int y, int cols, int cellW, int cellH, Color box, Color num, Color ink, float size) {
        for (int i = 0; i < 12; i++) {
            int cx = x + (i % cols) * (cellW + 14), cy = y + (i / cols) * (cellH + 14);
            round(g, box, cx, cy, cellW, cellH, 14);
            text(g, (i + 1) + ".", num, sans(Font.PLAIN, size * 0.8f), cx + 16, cy + cellH / 2 + (int) (size / 3));
            text(g, word(i), ink, sans(Font.BOLD, size), cx + 16 + (int) (size * 1.9f), cy + cellH / 2 + (int) (size / 3));
        }
    }

    static void jpeg(BufferedImage img, File f, float quality) throws Exception {
        ImageWriter w = ImageIO.getImageWritersByFormatName("jpeg").next();
        ImageWriteParam p = w.getDefaultWriteParam();
        p.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
        p.setCompressionQuality(quality);
        try (ImageOutputStream os = ImageIO.createImageOutputStream(f)) {
            w.setOutput(os);
            w.write(null, new IIOImage(img, null, null), p);
        }
        w.dispose();
    }

    /** A browser window with a Windows-style frame around content drawn by body. */
    static void browser(Graphics2D g, int w, int h, String tab, String url) {
        g.setColor(new Color(0xDEE1E6));
        g.fillRect(0, 0, w, 82);
        round(g, Color.WHITE, 8, 8, 260, 34, 10);
        text(g, tab, new Color(0x3C4043), sans(Font.PLAIN, 13), 22, 30);
        text(g, "—   ☐   ✕", new Color(0x3C4043), sans(Font.PLAIN, 14), w - 110, 28);
        g.setColor(Color.WHITE);
        g.fillRect(0, 42, w, 40);
        round(g, new Color(0xF1F3F4), 110, 48, w - 260, 28, 28);
        text(g, url, new Color(0x202124), sans(Font.PLAIN, 13), 128, 67);
        text(g, "←  →  ⟳", new Color(0x5F6368), sans(Font.PLAIN, 16), 16, 68);
    }

    // ------------------------------------------------------------------ the pictures
    /** Pictures\seed_phrase.png - browser wallet extension showing the secret recovery phrase. */
    static BufferedImage metamask() {
        int w = 1366, h = 768;
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = gfx(img);
        g.setColor(new Color(0xF2F4F6));
        g.fillRect(0, 0, w, h);
        browser(g, w, h, "Wallet", "chrome-extension://nkbihfbeogaeaoehlefnkodbefgpgknn/home.html#onboarding/review-recovery-phrase");
        round(g, Color.WHITE, w / 2 - 300, 120, 600, 600, 18);
        centered(g, "Write down your Secret Recovery Phrase", new Color(0x24272A), sans(Font.BOLD, 22), w / 2, 175);
        centered(g, "Write down this 12-word Secret Recovery Phrase and save it", new Color(0x6A737D), sans(Font.PLAIN, 14), w / 2, 210);
        centered(g, "in a place that you trust and only you can access.", new Color(0x6A737D), sans(Font.PLAIN, 14), w / 2, 230);
        wordGrid(g, w / 2 - 260, 262, 3, 164, 48, new Color(0xF2F4F6), new Color(0x6A737D), new Color(0x24272A), 17);
        round(g, new Color(0x0376C9), w / 2 - 250, 620, 500, 48, 48);
        centered(g, "Next", Color.WHITE, sans(Font.BOLD, 16), w / 2, 650);
        g.dispose();
        return img;
    }

    /** Pictures\Screenshots\Screenshot ... .png - full desktop with Notepad open on the seed. */
    static BufferedImage desktop() {
        int w = 1920, h = 1080;
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = gfx(img);
        g.setPaint(new GradientPaint(0, 0, new Color(0x1B3B6F), w, h, new Color(0x6A8FCF)));
        g.fillRect(0, 0, w, h);
        for (int i = 0; i < 7; i++) { // desktop icons
            round(g, new Color(255, 255, 255, 40), 24, 24 + i * 96, 64, 64, 10);
        }
        String[] icons = {"Papierkorb", "Minecraft", "Discord", "Steam", "Exodus", "Chrome", "seed.txt"};
        for (int i = 0; i < icons.length; i++) centered(g, icons[i], Color.WHITE, sans(Font.PLAIN, 12), 56, 104 + i * 96);
        // Notepad
        int x = 420, y = 150, ww = 980, wh = 620;
        g.setColor(new Color(0, 0, 0, 60));
        g.fill(new RoundRectangle2D.Double(x + 6, y + 10, ww, wh, 16, 16));
        round(g, new Color(0xF3F3F3), x, y, ww, wh, 14);
        text(g, "seed.txt - Editor", new Color(0x1F1F1F), sans(Font.PLAIN, 13), x + 48, y + 26);
        text(g, "—      ☐      ✕", new Color(0x1F1F1F), sans(Font.PLAIN, 14), x + ww - 150, y + 26);
        text(g, "Datei     Bearbeiten     Ansicht", new Color(0x1F1F1F), sans(Font.PLAIN, 13), x + 16, y + 64);
        g.setColor(Color.WHITE);
        g.fillRect(x + 1, y + 80, ww - 2, wh - 112);
        Font f = mono(17);
        int ty = y + 116;
        text(g, "wallet seed (exodus) - NICHT LOESCHEN!!", new Color(0x1F1F1F), f, x + 14, ty);
        ty += 34;
        StringBuilder line = new StringBuilder();
        for (int i = 0; i < 12; i++) {
            line.append(word(i)).append(' ');
            if (i % 6 == 5) {
                text(g, line.toString().trim(), new Color(0x1F1F1F), f, x + 14, ty);
                ty += 28;
                line.setLength(0);
            }
        }
        ty += 20;
        text(g, "binance: " + email, new Color(0x1F1F1F), f, x + 14, ty);
        text(g, "pw: " + password, new Color(0x1F1F1F), f, x + 14, ty + 28);
        text(g, "minecraft: " + user, new Color(0x1F1F1F), f, x + 14, ty + 56);
        text(g, "Zeile 4, Spalte 31      100%      Windows (CRLF)      UTF-8", new Color(0x5F5F5F), sans(Font.PLAIN, 12), x + 16, y + wh - 10);
        // taskbar
        g.setColor(new Color(0x202020));
        g.fillRect(0, h - 48, w, 48);
        for (int i = 0; i < 7; i++) round(g, new Color(0x3A3A3A), w / 2 - 210 + i * 60, h - 42, 40, 36, 8);
        text(g, "21:15", Color.WHITE, sans(Font.PLAIN, 12), w - 90, h - 28);
        text(g, "14.03.2026", Color.WHITE, sans(Font.PLAIN, 12), w - 100, h - 11);
        text(g, "DEU", Color.WHITE, sans(Font.PLAIN, 12), w - 160, h - 20);
        g.dispose();
        return img;
    }

    /** Desktop\wallet_backup.png - desktop wallet "back up your secret phrase" screen (dark). */
    static BufferedImage walletBackup() {
        int w = 1280, h = 800;
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = gfx(img);
        g.setPaint(new GradientPaint(0, 0, new Color(0x0B0D2E), w, h, new Color(0x1E1650)));
        g.fillRect(0, 0, w, h);
        text(g, "BACKUP", new Color(0x8C8FFF), sans(Font.BOLD, 13), 80, 80);
        text(g, "Your 12-word secret phrase", Color.WHITE, sans(Font.BOLD, 30), 80, 125);
        text(g, "Anyone with this phrase can take your assets. Never share it.", new Color(0xB4B6D9), sans(Font.PLAIN, 15), 80, 158);
        wordGrid(g, 80, 200, 4, 255, 58, new Color(255, 255, 255, 22), new Color(0x8C8FFF), Color.WHITE, 19);
        text(g, "Wallet ID: " + Long.toHexString(rnd.nextLong() & 0xffffffffL), new Color(0x7A7DB0), mono(13), 80, 480);
        round(g, new Color(0x6E5BFF), 80, 520, 260, 52, 52);
        centered(g, "I've written it down", Color.WHITE, sans(Font.BOLD, 15), 210, 552);
        g.dispose();
        return img;
    }

    /** Desktop\passwords.jpg - phone photo of a sticky note on a desk (JPEG). */
    static BufferedImage stickyNote() {
        int w = 1600, h = 1200;
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = gfx(img);
        g.setPaint(new GradientPaint(0, 0, new Color(0x8A6A4A), w, h, new Color(0x5E4630))); // wooden desk
        g.fillRect(0, 0, w, h);
        for (int i = 0; i < 60; i++) { // wood grain
            g.setColor(new Color(40, 25, 10, 25 + rnd.nextInt(30)));
            int y = rnd.nextInt(h);
            g.fillRect(0, y, w, 1 + rnd.nextInt(3));
        }
        AffineTransform old = g.getTransform();
        g.rotate(Math.toRadians(-4 + rnd.nextDouble() * 3), w / 2.0, h / 2.0);
        g.setColor(new Color(0, 0, 0, 70));
        g.fillRect(w / 2 - 390 + 14, h / 2 - 340 + 18, 780, 680);
        g.setPaint(new GradientPaint(0, h / 2f - 340, new Color(0xFFF27A), 0, h / 2f + 340, new Color(0xF5DE4E)));
        g.fillRect(w / 2 - 390, h / 2 - 340, 780, 680);
        Color ink = new Color(0x1C2B6B);
        Font hand = new Font("DejaVu Sans", Font.ITALIC, 1).deriveFont(34f);
        String[] lines = {"PASSWÖRTER !!", "", "mail: " + email, "pw: " + password, "", "steam: " + user.toLowerCase() + "_2009",
                "discord = gleiches pw", "", "seed: " + word(0) + " " + word(1) + " " + word(2) + " ..."};
        int ty = h / 2 - 260;
        for (String s : lines) {
            if (!s.isEmpty()) {
                AffineTransform t = g.getTransform();
                g.rotate(Math.toRadians(rnd.nextDouble() * 1.2 - 0.6), w / 2.0 - 330, ty);
                text(g, s, ink, hand, w / 2 - 330 + rnd.nextInt(8), ty);
                g.setTransform(t);
            }
            ty += 58;
        }
        g.setTransform(old);
        g.dispose();
        // camera noise and vignette, so it reads as a photo
        for (int y = 0; y < h; y += 1) {
            for (int x = 0; x < w; x += 1) {
                int p = img.getRGB(x, y);
                double dx = (x - w / 2.0) / w, dy = (y - h / 2.0) / h, v = 1 - 0.55 * (dx * dx + dy * dy);
                int n = rnd.nextInt(13) - 6;
                int r = clamp((int) (((p >> 16) & 255) * v) + n), gg = clamp((int) (((p >> 8) & 255) * v) + n), b = clamp((int) ((p & 255) * v) + n);
                img.setRGB(x, y, (r << 16) | (gg << 8) | b);
            }
        }
        return img;
    }

    static int clamp(int v) { return v < 0 ? 0 : Math.min(255, v); }

    /** Documents\recovery_codes.png - account backup codes page. */
    static BufferedImage backupCodes() {
        int w = 1280, h = 860;
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = gfx(img);
        g.setColor(new Color(0x313338));
        g.fillRect(0, 0, w, h);
        round(g, new Color(0x2B2D31), w / 2 - 330, 70, 660, 720, 16);
        centered(g, "Backup Codes", Color.WHITE, sans(Font.BOLD, 24), w / 2, 125);
        centered(g, "Use these codes to sign in if you lose access to your", new Color(0xB5BAC1), sans(Font.PLAIN, 14), w / 2, 160);
        centered(g, "authenticator app. Each code can be used once.", new Color(0xB5BAC1), sans(Font.PLAIN, 14), w / 2, 180);
        centered(g, "Account: " + email, new Color(0xDBDEE1), sans(Font.PLAIN, 14), w / 2, 215);
        Font f = mono(22);
        for (int i = 0; i < 10; i++) {
            String code = String.format("%04d-%04d", rnd.nextInt(10000), rnd.nextInt(10000));
            int cx = w / 2 - 260 + (i % 2) * 280, cy = 250 + (i / 2) * 78;
            round(g, new Color(0x1E1F22), cx, cy, 240, 56, 10);
            g.setColor(new Color(0x80848E));
            g.drawRect(cx + 18, cy + 18, 20, 20);
            text(g, code, Color.WHITE, f, cx + 56, cy + 36);
        }
        round(g, new Color(0x5865F2), w / 2 - 120, 670, 240, 46, 8);
        centered(g, "Download codes", Color.WHITE, sans(Font.BOLD, 15), w / 2, 700);
        g.dispose();
        return img;
    }

    /** OneDrive\Pictures\metamask_seed.png - phone screenshot of the recovery phrase. */
    static BufferedImage phone() {
        int w = 1080, h = 2340;
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = gfx(img);
        g.setColor(Color.WHITE);
        g.fillRect(0, 0, w, h);
        text(g, "14:32", new Color(0x111111), sans(Font.BOLD, 40), 70, 90);
        text(g, "5G  87 %", new Color(0x111111), sans(Font.BOLD, 36), w - 260, 90);
        centered(g, "Secret Recovery Phrase", new Color(0x24272A), sans(Font.BOLD, 62), w / 2, 330);
        centered(g, "This is your Secret Recovery Phrase. Write it", new Color(0x6A737D), sans(Font.PLAIN, 38), w / 2, 430);
        centered(g, "down on paper and keep it in a safe place.", new Color(0x6A737D), sans(Font.PLAIN, 38), w / 2, 485);
        round(g, new Color(0xF2F4F6), 70, 580, w - 140, 1060, 40);
        for (int i = 0; i < 12; i++) {
            int cx = 120 + (i % 2) * 440, cy = 640 + (i / 2) * 165;
            round(g, Color.WHITE, cx, cy, 400, 120, 60);
            text(g, (i + 1) + ".", new Color(0x6A737D), sans(Font.PLAIN, 38), cx + 40, cy + 74);
            text(g, word(i), new Color(0x24272A), sans(Font.BOLD, 44), cx + 110, cy + 76);
        }
        round(g, new Color(0x0376C9), 70, 1960, w - 140, 150, 150);
        centered(g, "Continue", Color.WHITE, sans(Font.BOLD, 46), w / 2, 2052);
        g.dispose();
        return img;
    }
}
