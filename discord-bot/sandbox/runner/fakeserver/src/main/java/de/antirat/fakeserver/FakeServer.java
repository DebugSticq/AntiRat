package de.antirat.fakeserver;

import java.text.NumberFormat;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextDecoration;
import net.minestom.server.Auth;
import net.minestom.server.MinecraftServer;
import net.minestom.server.coordinate.Pos;
import net.minestom.server.entity.GameMode;
import net.minestom.server.entity.Player;
import net.minestom.server.event.GlobalEventHandler;
import net.minestom.server.event.player.AsyncPlayerConfigurationEvent;
import net.minestom.server.event.player.PlayerChatEvent;
import net.minestom.server.event.player.PlayerCommandEvent;
import net.minestom.server.event.player.PlayerDisconnectEvent;
import net.minestom.server.event.player.PlayerSpawnEvent;
import net.minestom.server.event.server.ServerListPingEvent;
import net.minestom.server.instance.InstanceContainer;
import net.minestom.server.instance.LightingChunk;
import net.minestom.server.instance.block.Block;
import net.minestom.server.ping.Status;
import net.minestom.server.scoreboard.Sidebar;

/**
 * The server the sandboxed game joins when a run uses the fake multiplayer join. It only has to look like a busy
 * network (brand, server list entry, scoreboard, tab list, chat) so that mods which wait for a server join, or for a
 * particular server, do what they would do for a real player. Offline mode, flat world, no saving, loopback only.
 *
 * <p>Writes one machine-readable line per event to stdout (read by launch.py):
 * {@code FAKESERVER READY <mc> <protocol>}, {@code FAKESERVER JOIN <name> <protocol>},
 * {@code FAKESERVER COMMAND <word>}, {@code FAKESERVER CHAT <length>}, {@code FAKESERVER LEAVE <name>}.
 */
public final class FakeServer {

    private static final AtomicInteger ONLINE = new AtomicInteger();

    private FakeServer() {
    }

    private static String env(String key, String fallback) {
        String v = System.getenv(key);
        return v == null || v.isBlank() ? fallback : v.trim();
    }

    private static void out(String line) {
        System.out.println("FAKESERVER " + line);
        System.out.flush();
    }

    public static void main(String[] args) {
        String bind = env("FS_BIND", "127.0.0.1");
        int port = Integer.parseInt(env("FS_PORT", "25565"));
        String host = env("FS_HOST", "mc.hypixel.net").toLowerCase(Locale.ROOT);
        boolean hypixel = host.contains("hypixel");
        String site = hypixel ? "www.hypixel.net" : host;
        String brand = env("FS_BRAND", hypixel ? "Hypixel BungeeCord" : "BungeeCord");
        int shownOnline = 31_000 + (int) (Math.random() * 40_000);

        MinecraftServer server = MinecraftServer.init(new Auth.Offline());
        MinecraftServer.setBrandName(brand);

        InstanceContainer world = MinecraftServer.getInstanceManager().createInstanceContainer();
        world.setGenerator(unit -> {
            unit.modifier().fillHeight(0, 63, Block.DIRT);
            unit.modifier().fillHeight(63, 64, Block.GRASS_BLOCK);
        });
        world.setChunkSupplier(LightingChunk::new);
        Pos spawn = new Pos(0.5, 64, 0.5);

        GlobalEventHandler events = MinecraftServer.getGlobalEventHandler();
        events.addListener(ServerListPingEvent.class, event -> event.setStatus(Status.builder()
                .description(Component.text(hypixel ? "                Hypixel Network " : host + " ", NamedTextColor.GREEN)
                        .append(Component.text("[1.8-26.3]", NamedTextColor.RED)))
                .playerInfo(shownOnline + ONLINE.get(), 200_000)
                .build()));

        events.addListener(AsyncPlayerConfigurationEvent.class, event -> {
            event.setSpawningInstance(world);
            event.getPlayer().setRespawnPoint(spawn);
        });

        events.addListener(PlayerSpawnEvent.class, event -> {
            if (!event.isFirstSpawn()) {
                return;
            }
            Player player = event.getPlayer();
            ONLINE.incrementAndGet();
            player.setGameMode(GameMode.ADVENTURE);
            out("JOIN " + player.getUsername() + " " + player.getPlayerConnection().getProtocolVersion());
            player.sendPlayerListHeaderAndFooter(
                    Component.text("You are playing on ", NamedTextColor.AQUA)
                            .append(Component.text(host.toUpperCase(Locale.ROOT), NamedTextColor.YELLOW, TextDecoration.BOLD)),
                    Component.text("Ranks, Boosters & MORE! ", NamedTextColor.GREEN)
                            .append(Component.text("STORE." + host.replaceFirst("^mc\\.", "").toUpperCase(Locale.ROOT),
                                    NamedTextColor.RED, TextDecoration.BOLD)));
            sidebar(site).addViewer(player);
            player.sendMessage(Component.text("Welcome to ", NamedTextColor.YELLOW)
                    .append(Component.text(hypixel ? "Hypixel SkyBlock" : host, NamedTextColor.GOLD))
                    .append(Component.text("!", NamedTextColor.YELLOW)));
        });

        events.addListener(PlayerChatEvent.class, event -> out("CHAT " + event.getRawMessage().length()));
        events.addListener(PlayerCommandEvent.class, event -> {
            String word = event.getCommand().strip().split("\\s+", 2)[0];
            out("COMMAND " + word.replaceAll("[^A-Za-z0-9_:-]", "").toLowerCase(Locale.ROOT));
        });
        events.addListener(PlayerDisconnectEvent.class, event -> {
            ONLINE.decrementAndGet();
            out("LEAVE " + event.getPlayer().getUsername());
        });

        // Every command "works": login plugins answer /login and /register, everything else gets a plain answer.
        MinecraftServer.getCommandManager().setUnknownCommandCallback((sender, command) -> {
            String word = command.strip().split("\\s+", 2)[0].toLowerCase(Locale.ROOT);
            if (word.equals("login") || word.equals("l") || word.equals("register") || word.equals("reg")) {
                sender.sendMessage(Component.text("Successfully logged in!", NamedTextColor.GREEN));
            } else {
                sender.sendMessage(Component.text("Unknown command. Type \"/help\" for help.", NamedTextColor.RED));
            }
        });

        server.start(bind, port);
        out("READY " + MinecraftServer.VERSION_NAME + " " + MinecraftServer.PROTOCOL_VERSION);
    }

    private static Sidebar sidebar(String site) {
        Sidebar board = new Sidebar(Component.text("SKYBLOCK", NamedTextColor.YELLOW, TextDecoration.BOLD));
        String date = LocalDate.now().format(DateTimeFormatter.ofPattern("MM/dd/yy"));
        String purse = NumberFormat.getIntegerInstance(Locale.US).format(1_000 + (int) (Math.random() * 900_000));
        String[] lines = {
                "§7" + date + " §8m" + (10 + (int) (Math.random() * 80)) + "AB",
                " ",
                " Late Summer 14th",
                " §76:40pm §e☀",
                " §7⏣ §bVillage",
                "  ",
                "Purse: §6" + purse,
                "Bits: §b0",
                "   ",
                "§e" + site,
        };
        for (int i = 0; i < lines.length; i++) {
            board.createLine(new Sidebar.ScoreboardLine("l" + i,
                    net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer.legacySection().deserialize(lines[i]),
                    lines.length - i));
        }
        return board;
    }
}
