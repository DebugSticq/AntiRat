package de.antirat;

import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HardeningTest {

    @Test
    void protectedFiles() {
        assertEquals("discord", Hardening.protectedCategory("C:\\Users\\a\\AppData\\Roaming\\discord\\Local Storage\\leveldb\\000005.ldb"));
        assertEquals("browser", Hardening.protectedCategory("C:/Users/a/AppData/Local/Google/Chrome/User Data/Default/Login Data"));
        assertEquals("accounts", Hardening.protectedCategory("C:/Users/a/AppData/Roaming/.minecraft/launcher_accounts.json"));
        assertEquals("cmdline", Hardening.protectedCategory("/proc/self/cmdline"));
        assertEquals("cmdline", Hardening.protectedCategory("/proc/4711/environ"));
        assertEquals("wallet", Hardening.protectedCategory("/home/a/.electrum/wallets/default_wallet"));
        assertNull(Hardening.protectedCategory("C:/Users/a/AppData/Roaming/.minecraft/options.txt"));
        assertNull(Hardening.protectedCategory("/home/a/.minecraft/mods/sodium.jar"));
    }

    @Test
    void dangerousWrites() {
        assertNotNull(Hardening.dangerousWrite("C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\x.vbs"));
        assertNotNull(Hardening.dangerousWrite("C:/Users/a/AppData/Local/Temp/update.exe"));
        assertNull(Hardening.dangerousWrite("C:/Users/a/.minecraft/bluemap/web/assets/index.js"));
        assertNull(Hardening.dangerousWrite("C:/Users/a/.minecraft/config/mod.json"));
    }

    @Test
    void dangerousCommands() {
        assertNull(Hardening.dangerousCommand(List.of("rundll32", "url.dll,FileProtocolHandler", "https://modrinth.com")));
        assertNull(Hardening.dangerousCommand(List.of("xdg-open", "https://modrinth.com")));
        assertNull(Hardening.dangerousCommand(List.of("ffmpeg", "-i", "in.png", "out.mp4")));
        assertNotNull(Hardening.dangerousCommand(List.of("powershell.exe", "-c", "iwr x")));
        assertNotNull(Hardening.dangerousCommand(List.of("C:\\Windows\\System32\\cmd.exe", "/c", "whoami")));
        assertNotNull(Hardening.dangerousCommand(List.of("wmic", "process", "get", "commandline")));
        assertNotNull(Hardening.dangerousCommand(List.of("C:\\Users\\a\\AppData\\Local\\Temp\\x.exe")));
        assertNotNull(Hardening.dangerousCommand(List.of("rundll32", "evil.dll,Run")), "rundll32 only for opening links");
    }

    @Test
    void outgoingDataPatterns() {
        byte[][] pats = {"eyJhbGciOiJIUzI1NiJ9.abc".getBytes(StandardCharsets.US_ASCII), new byte[0],
                "POST /api/webhooks/".getBytes(StandardCharsets.US_ASCII)};
        assertEquals(0, Hardening.findPattern(ByteBuffer.wrap("xx{\"t\":\"eyJhbGciOiJIUzI1NiJ9.abc\"}".getBytes()), pats));
        assertEquals(2, Hardening.findPattern(ByteBuffer.wrap("POST /api/webhooks/1/x HTTP/1.1\r\n".getBytes()), pats));
        assertEquals(-1, Hardening.findPattern(ByteBuffer.wrap("GET /index.html HTTP/1.1\r\n\r\n".getBytes()), pats));
        ByteBuffer direct = ByteBuffer.allocateDirect(64);
        direct.put("....POST /api/webhooks/9".getBytes());
        direct.flip();
        assertEquals(2, Hardening.findPattern(direct, pats));
        assertEquals(0, direct.position(), "the buffer must not be consumed");
    }

    @Test
    void hostsAndNatives() {
        assertEquals("discord.com", Hardening.hostOf("discord.com/162.159.1.1"));
        assertEquals("162.159.1.1", Hardening.hostOf("/162.159.1.1"));
        assertTrue(Hardening.tokenHost("sessionserver.mojang.com"));
        assertTrue(Hardening.tokenHost("api.minecraftservices.com"));
        assertFalse(Hardening.tokenHost("evil-mojang.com.attacker.net"));
        assertTrue(Hardening.dangerousNative("CryptUnprotectData"));
        assertTrue(Hardening.dangerousNative("GetCommandLineW"));
        assertFalse(Hardening.dangerousNative("glfwInit"));
    }
}
