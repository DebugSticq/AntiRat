# AntiRat Discord bot

Discord bot for the AntiRat community: scans mod jars with the official AntiRat scanner, runs suspicious mods in an
isolated offline Minecraft sandbox, looks up hashes on the blocklist, handles rat reports and builds the whole server
layout with one command. Everything uses slash commands.

| Command | What it does |
|---|---|
| `/scan file` | Static scan of a jar (bytecode rules, data flow, obfuscation, hidden programs, Modrinth, blocklist) |
| `/sandbox file` | Starts the jar in the isolated sandbox and reports what it tried to steal, run or send |
| `/scan-url url` | Same check for a jar behind a download link - nobody has to download it |
| `/hash value` | SHA-256 / SHA-1 lookup on the blocklist (family + source) |
| `/report [file]` | Rat report as a forum post; moderators confirm/reject with buttons |
| `/hacked` | Step-by-step guide after running a rat |
| `/about` `/download` `/stats` `/help` | Info, official download, statistics, command list |
| `/status` | Is everything working (scanner, sandbox, GitHub, VirusTotal) |
| `/setup` | Admin: creates roles, channels, permissions, AutoMod, server settings and info panels |

Automatic features:
* every `.jar` and every download link to a jar (Discord, GitHub, Modrinth, CurseForge, GitLab, Codeberg, Dropbox) is
  scanned; dangerous files and links are removed
* optional **VirusTotal** lookup of the SHA-256 (free API key; the file itself is never uploaded)
* **private help threads**: a button in #i-got-ratted opens a thread only the member and the moderators can see,
  with a checklist to tick off the recovery steps
* **status watch**: staff get a message in the mod log when the scanner, GitHub or the sandbox stops (or starts)
  working; the sandbox reconnects by itself
* leaked tokens and webhook URLs are deleted with a DM explaining what to do, members verify with a button, ping
  roles are self-assignable, new AntiRat releases and blocklist updates are announced
* 35 custom pixel-art emojis (application emojis, uploaded automatically; `assets/make_emojis.py` draws them)

## 1. Create the bot (Discord Developer Portal)

1. <https://discord.com/developers/applications> → **New Application** → name it *AntiRat*.
2. **Bot** → **Reset Token** → copy the token (you put it into `.env`, never share it).
3. **Bot → Privileged Gateway Intents**: enable **Server Members Intent** and **Message Content Intent**.
4. **OAuth2 → URL Generator**: scopes `bot` + `applications.commands`, permission **Administrator**
   (needed for `/setup`; afterwards you may reduce it to Manage Roles, Manage Channels, Manage Messages,
   Manage Threads, Moderate Members, Mention Everyone, Embed Links, Attach Files). Open the URL and add the bot.

## 2. Run the bot on Pelican

1. Create a server with a **Python** egg (e.g. *Python Generic*), Python 3.11 or newer, **at least 1.5 GB RAM**
   (the scanner runs Java).
2. Upload the **contents of this `discord-bot` folder** to the server (File Manager or SFTP).
3. In the egg's startup variables set the main file to `bot.py` and the requirements file to `requirements.txt`.
4. Copy `.env.example` to `.env` (File Manager) and fill in at least `DISCORD_TOKEN` and `GUILD_ID`.
5. Start the server. On the first start the bot
   * downloads a portable **Java 21 runtime** (Eclipse Temurin, checksum verified) into `data/jre` - Pelican's Python
     images have no Java,
   * downloads the latest **AntiRat release jar** from GitHub and verifies its SHA-256,
   * uploads its **custom emojis** (application emojis - they don't use your server's emoji slots).
6. In Discord run **`/setup`** (add `community:true` to also enable Community features). Then drag the bot's role
   above the roles it created (Server Settings → Roles) and give yourself **Maintainer**.

Everything the bot stores lives in `data/` (state, scanner, rule cache, uploads that are deleted after 2 h).

## 3. Sandbox on the host (optional, recommended)

Pelican servers are Docker containers - they cannot start other containers. The sandbox therefore runs as a small
service **directly on the VPS** next to Wings, and the bot sends it jars over Pelican's internal network.

```bash
# on the VPS, as root
git clone https://github.com/DebugSticq/AntiRat.git /tmp/antirat-src
sudo bash /tmp/antirat-src/discord-bot/sandbox/install-host.sh
```

The script installs gVisor, adds the firewall rule, creates the `antirat-sandbox` system user, builds the images
(Minecraft 26.3 + Fabric + Fabric API, downloaded from the official servers and hash-checked) and starts the service.
Docker is only **reloaded**, so running game servers are not interrupted. At the end it prints the three lines for
the bot's `.env`:

```
SANDBOX_ENABLED=true
SANDBOX_URL=http://172.18.0.1:8765
SANDBOX_SECRET=<from /etc/antirat-sandbox.env>
```

Restart the bot; the log shows `Sandbox ready (worker …: gVisor)`.

### How the sandbox is isolated

Each run creates fresh containers that are deleted afterwards:

* **No internet, no host, no LAN.** The containers are on an internal Docker network without a gateway, and the host
  has no address on that bridge. A firewall rule (`iptables -I INPUT -i arsb+ -j DROP`) blocks it a second time.
  Tested: the internet (1.1.1.1, 8.8.8.8), the Docker API, the cloud metadata service and every port on the host were
  unreachable from inside.
* **Fake internet.** The only other machine on the network is the *sinkhole*: every DNS name resolves to it, it
  answers HTTP/HTTPS with harmless fake responses (a webhook "succeeds", IP lookups return 203.0.113.7) and logs
  everything. It never forwards anything and never serves files. HTTPS is readable because the game trusts a CA that
  is created for this single run.
* **Hardened runner.** gVisor (`runsc`) kernel isolation, read-only root file system, no Linux capabilities,
  no-new-privileges, non-root user, 3 GB RAM / 2 CPUs / 1024 processes, hard timeout.
* **Only decoys inside.** The game gets a random decoy session token; the fake home folder holds decoy Discord tokens,
  browser passwords, launcher accounts, wallets and SSH keys. Nothing from the host (bot token, files) enters the
  containers, and the game does not see any sandbox variable.
* **What is reported.** Decoys found in traffic = stolen (shown with target host); requests to webhooks, Telegram,
  paste/upload sites, IP lookups and tunnels; reads of the decoy files; started programs; autostart files - each with
  the mod class that did it (a small Java agent records file/process/socket events and token access).

### Limits

* Fabric mods for the Minecraft version in the image (26.3 by default; `MC_VERSION=… ./build.sh` for another one).
  Forge mods and mods for other versions are reported as "did not start".
* Windows-only payloads (`.exe` stage 2) cannot run in Linux - the download attempt is still reported.
* Rats can wait longer than the run, check for virtual machines or only act on certain servers. *Nothing observed* is
  not a guarantee; the static scan and AntiRat's runtime protection still apply.
* The in-game event log comes from the same JVM as the mod and could in theory be tampered with; the network capture
  happens in a separate container and cannot be faked.

## Files

```
bot.py                  start
antiratbot/             bot code (cogs = commands, layout.py = server design, embeds.py = all embeds)
assets/emojis/          custom emojis (pixel art, same style as the mod icon)
sandbox/orchestrator.py one sandbox run (Docker), also usable as CLI
sandbox/worker.py       HTTP service on the host for the bot inside Pelican
sandbox/runner/         sandbox image: prepare.py (downloads MC/Fabric), launch.py (decoys + game), Observe.java
sandbox/sinkhole/       fake DNS/HTTP/HTTPS server
sandbox/install-host.sh host installation (gVisor, firewall, service)
```
