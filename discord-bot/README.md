# AntiRat Discord bot

Discord bot for the AntiRat community: scans mod jars with the official AntiRat scanner, runs suspicious mods in an
isolated offline Minecraft sandbox, looks up hashes on the blocklist, handles rat reports and builds the whole server
layout with one command. Everything uses slash commands.

| Command | What it does |
|---|---|
| `/scan file` | Static scan of a jar (bytecode rules, data flow, obfuscation, hidden programs, Modrinth, blocklist) |
| `/sandbox file` | Starts the jar in the isolated sandbox and reports what it tried to steal, run or send |
| `/scan-url url` | Same check for a jar behind a download link - nobody has to download it |
| `/hash value` | SHA-256 / SHA-1 lookup on the blocklist (family + source) and the reviewed list |
| `/report [file]` | Rat report as a forum post; moderators confirm/reject with buttons |
| `/verify-request file link` | Review request: the bot scans the file (static, sandbox, VirusTotal) and opens a forum post; reviewers approve with a button |
| `/revoke sha256 reason [rat]` | Staff: remove a file from the reviewed list (optionally blocklist it) |
| `/trusted-dev add\|remove\|list` | Maintainers: Modrinth projects whose new files are auto-reviewed every day |
| `/invite` | Add the bot to another server (public mode) / join the AntiRat community |
| `/hacked` | Step-by-step guide after running a rat |
| `/about` `/download` `/stats` `/help` | Info, official download, statistics, command list |
| `/status` | Is everything working (scanner, sandbox, GitHub, VirusTotal) |
| `/setup` | Admin: creates roles, channels, permissions, AutoMod, server settings and info panels |
| `/dashboard` | Admins: one-time login link to the admin dashboard (live sandbox runs, history, scans, audit) |
| `/panel` | Staff: posts the info panel (buttons: check a mod, how it works, report a rat, I got ratted) |
| `/language` | Staff: scan and sandbox results in English or German for this server |
| `/profile` | Bot owner: sets the bot's banner (pixel art) and About Me text |
| Right-click → Apps → **Scan with AntiRat** | Checks the jars and download links of any message, only you see the result |

**Use it everywhere (user install).** In public mode `/invite` also offers *Use it everywhere*: people add AntiRat to
their own apps, and `/scan`, `/scan-url`, `/hash` and right-click → **Scan with AntiRat** then work in DMs, group
DMs and on servers without the bot - where rats are usually sent ("try my mod"). Switch on *User Install* in the
Developer Portal (Installation) for this; without it the bot syncs as before and says so in the log
(`USER_INSTALL=false` turns it off). Where the bot itself is not present, Discord may show results only to the person
who asked, and sandbox runs need a server with the bot or a DM with the bot (the report is posted later).

**File picker filter.** `/scan`, `/sandbox` and the upload form only offer `.jar` files (Discord checks the name;
the bot still checks every file). Uploads are limited to 20 MB by Discord without Nitro - bigger jars (up to
`MAX_JAR_MB`) work as a download link with `/scan-url`.

**Flagged pictures.** Mod icons and sandbox game screens come from the mod. If Discord's content scanning flags one
as explicit, gore or self-harm (sometimes minutes after posting), the bot replaces the card with the same card
without the picture. For malicious and suspicious mods the game screen is shown as a spoiler anyway (click to see it).

**Live status.** While a sandbox run is going, its message shows a small animated picture (uploaded once) and the
expected end as a Discord timestamp: every member sees "in 3 minutes" in their own language, counting down without
the bot editing the message.

**Audible warning.** When the sandbox sees malicious behaviour, the ping reply carries a 1-second warning sound with a
play button (synthesised by the bot, `ALARM_SOUND`). With `ALARM_SOUND_URL` (direct link to an .mp3/.ogg/.wav) the
reply contains the link instead, and Discord shows its inline audio player.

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
* new reviewed files are announced in #reviewed-mods as soon as the signed rules are live
* **fast scans**: the scanner JVM keeps running in the background (`--serve`, needs AntiRat 1.6+ - older jars
  start one JVM per scan as before), up to `SCANNER_WORKERS` scans at once (default: CPU cores, max. 4), and the
  VirusTotal lookup runs while the jar is scanned
* **sandbox queue**: the most suspicious mods run first; the queue message shows an estimated time
* 60 custom pixel-art emojis (application emojis, uploaded automatically; `assets/make_emojis.py` draws them),
  including segments for risk and progress bars

How results look:
* **result cards** (Discord's newer message layout): a pixel-art picture at the top with the mod's own icon, name,
  verdict and risk bar, then the verdict, the three most important findings and buttons. **Details** opens the full
  report (all findings, all hosts, the timeline) only for the person who clicks, with pages; it keeps working after
  a restart (stored in `data/details`, the last 3000 reports).
* **one live message per sandbox run**: queued → starting the game → in the world → analysing, with a progress bar
  that moves every few seconds; it turns into the result card with the last picture of the game screen. A malicious
  result pings the requester in a short reply.
* errors say what to do next (file too big → post a link, link not a file → copy the direct download link, …).
* **#scan-archive** (forum, created by `/setup`): every suspicious scan and every sandbox report, one post per file
  with tags (known rat, suspicious, sandbox: malicious/suspicious/nothing) - members can search it before they
  download something.
* **weekly digest** every Monday in the mod log: mods scanned, rats found, most flagged files, compared with the week
  before.
* rotating status ("1,234 mods scanned", "56 rats caught", …).
* pictures need Pillow (in `requirements.txt`); the fonts are Pixelify Sans and Silkscreen (`assets/fonts`, SIL Open
  Font License). Without Pillow the cards simply have no picture.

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

## Reviews ("Reviewed by AntiRat ★")

1. A member runs `/verify-request` with the jar and its official download page (or uses **Request review** in the
   mod/scanner, which opens a GitHub issue instead).
2. The bot scans the file, looks it up on VirusTotal, runs it in the sandbox and creates a post in
   🌟・review-requests with **Approve**, **Approve + developer role** (if the requester says they are the
   developer), **Reject** and **Needs info**.
3. **Approve** (moderators/maintainers) creates a GitHub issue labelled `verified` (needs `GITHUB_TOKEN` with
   *Issues: Read and write*). The `rules-update` workflow adds the SHA-256 to the signed reviewed list; if the file
   is on Modrinth it proves the hash by downloading it. Within ~15 minutes the bot sees the new rules and announces
   the file in ⭐・reviewed-mods. AntiRat installs pick it up on their next start.
4. `/revoke` takes a review back (`rat:true` also blocklists the file). The blocklist always wins.
5. `/trusted-dev add <modrinth-slug>` (needs *Contents: Read and write*) adds a project to
   `src/main/rules/trusted-developers.txt`: once a day new Modrinth files with a clean static scan are reviewed
   automatically, flagged ones get a GitHub issue for a human.

Only approve after looking at the scan, the sandbox report and the official page. A review covers one exact file.

## Public mode (other servers)

Set `PUBLIC_MODE=true` (and enable **Public Bot** in the developer portal). Then:
* `/invite` shows an "Add to your server" link; other servers need no setup - the bot answers every jar and jar link
  there, removes dangerous files and shows an **AntiRat Discord** button under each result
* commands are registered globally; `/setup`, `/revoke` and `/trusted-dev` only work in your server (`GUILD_ID`)
* `/report` and `/verify-request` from other servers land in your server's forums
* `/setup` turns on the server widget, which powers the live Discord badge in the GitHub README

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

Options in `/etc/antirat-sandbox.env` (restart the service after changes):

| Setting | Default | |
|---|---|---|
| `SANDBOX_PARALLEL` | `1` | runs at the same time - each needs about 3 GB RAM and 2 CPU cores |
| `SANDBOX_SECONDS` | `120` | time the mod is watched **after** the game is ready (booting does not count) |
| `SANDBOX_BOOT_SECONDS` | `240` | limit for booting (software rendering is slow) |
| `SANDBOX_CACHE_DAYS` | `30` | the same file is answered from the history instead of another run (`0` = off) |
| `SANDBOX_KEEP_JARS_DAYS` / `_MB` | `14` / `2048` | uploaded jars kept for "run again" in the dashboard |
| `SANDBOX_WINDOWS` | `1` | mods see a Windows profile (see below) |
| `SANDBOX_WORLD` | `1` | join the prepared world instead of staying on the title screen |
| `SANDBOX_STATE_DIR` | `/var/lib/antirat-sandbox` | history database and kept jars |
| `SANDBOX_RETRY` | `1` | a run that failed because of the sandbox (Docker, boot timeout) is tried once more |
| `SANDBOX_SECOND_RUN` | `1` | nothing found but signs of waiting/hiding: a second run with the clock +35 days and the other join mode (singleplayer/server) |
| `SANDBOX_EARLY_STOP` | `1` | stop a run as soon as a fake secret was sent out (the verdict cannot change any more) |
| `SANDBOX_OFFICIAL_CHECK` | `1` | compare the jar with the official file on Modrinth (SHA-1) / CurseForge (fingerprint); added or changed classes are reported |
| `CURSEFORGE_API_KEY` | – | optional, enables the CurseForge part of the official-file check |
| `SANDBOX_AUTO_BUILD` | `0` | `1`: the weekly version check builds the image of a new Minecraft release by itself |
| `SANDBOX_PARALLEL` | `0` | runs at the same time; `0` = automatic (about 2 CPU cores and 4.5 GB memory per run) |
| `SANDBOX_QUIET_STOP` / `SANDBOX_QUIET_SECONDS` | `1` / `60` | end a run early when the mod did nothing at all for 60 s after joining the world (time bombs are covered by the second run) |
| `SANDBOX_AOT` | `1` | JDK 25 AOT class cache for a faster game start, trained daily from a clean run (`maintenance aot`) |
| `SANDBOX_KVM` | `auto` | gVisor on KVM if the server has `/dev/kvm` - `install-host.sh` tests it and only switches when it works |

**Speed:** a renamed or repacked copy of an analysed jar (same classes, other file name/zip/metadata) gets that
result at once; libraries from Modrinth are kept in a local cache (checked by SHA-512); the dashboard shows where the
time of each run goes (dependencies, game start, watching, analysis) and the averages on the overview.

**Timers** (set up by `install-host.sh`): the test suite runs every night, a database backup (the last 7 are kept)
and an isolation self-test (a container on a sandbox network tries to reach the internet and the host - every try
must fail) every day, and a check for new Minecraft releases every week. Results are in the dashboard overview
(*Maintenance*). Run by hand: `sudo -u antirat-sandbox /opt/antirat/venv/bin/python -m sandbox.maintenance all`
in `/opt/antirat/discord-bot` (with the variables from `/etc/antirat-sandbox.env`), or
`sudo systemctl start antirat-sandbox-daily`.

**Alarms**: the bot checks the worker every 30 minutes and writes to `ALERT_CHANNEL_ID` (or sends a DM to every
dashboard admin) when the test suite fails, a maintenance step fails, the isolation test finds a way out, the disk is
over 90 % full, a new Minecraft version has no image yet, or the sandbox/scanner stops working.

**Only Fabric (and Quilt) mods are run.** Forge/NeoForge mods get a clear "not run" result; the static scan
still applies to them.

### How the sandbox gets rats to act

Rats try not to be seen. The sandbox counters the usual tricks:

* **World join.** The game joins a small prepared world (generated with the official server when the image is built).
  Many rats only start once a world or server is joined. The observation time starts when the game is ready.
* **Server join (optional).** With `SANDBOX_MULTIPLAYER=1` the runner starts a local server (offline mode, inside
  the run's own container) and the game joins it as `mc.hypixel.net` (`SANDBOX_MP_HOST`), for rats that only act on a
  server join or on specific servers. By default (`SANDBOX_MP_SERVER=minestom`) this is a small
  [Minestom](https://github.com/Minestom/Minestom) server built into the image: it starts in a few seconds and looks
  like the network (server brand, server list entry, SKYBLOCK scoreboard, tab list, chat; `/login` is answered).
  The image build takes the newest Minestom release for the image's Minecraft version; if there is none yet, it takes
  the newest one and starts [ViaProxy](https://github.com/ViaVersion/ViaProxy) (ViaVersion + ViaBackwards) in front
  of it, so the game still joins. If Minestom or ViaProxy is missing or does not come up, the runner uses the
  official vanilla server instead (`SANDBOX_MP_SERVER=vanilla` always does; 20-60 s per run). If no server comes up,
  the game joins the singleplayer world and the report says why. The report and dashboard show which server was used.
  Pin versions when building: `MINESTOM_VERSION=2026.12.07a-26.3 VIAPROXY_VERSION=3.4.14 ./build.sh`. Rebuild with
  `docker build --no-cache` (or a new pin) to pick up a newer Minestom release.
* **Deeper look at the mod.** Besides theft the report shows:
  - **spreading**: jars of other mods/launcher instances that changed during the run (decoy Prism, Modrinth App and
    CurseForge instances are planted), new jars, autostart via `schtasks`/registry/Startup folder, dropped programs;
  - **crypto miners**: mod threads that keep a CPU core busy, Stratum logins on pool ports, mining-pool lookups;
  - **hidden behaviour**: reflection targets (e.g. the session token getter), threads named like game/JVM threads,
    native libraries loaded, hidden-class/Unsafe/attach code;
  - **network patterns**: regular "beacon" contacts, bare IP addresses, user agents (browser imitation);
  - **anti-analysis score**: weighted VM/sandbox checks (MAC address, container files, DMI vendor, JVM arguments,
    process list, mouse, disk/RAM size, ...). Normal mods asking for CPU cores or RAM stay below the threshold;
  - **static camouflage** (no execution): packages imitating Fabric/Minecraft (`net.fabric.*`), Minecraft classes
    shipped by the mod, known obfuscators, odd/random class names, miner strings, programs hidden in the jar.
* **A player at the keyboard.** Mouse, WASD, jumping, hotbar, inventory, third-person view, chat lines and a few
  commands, and once a `/login <password>` like on a cracked server - that password is a decoy of its own, so a
  chat/command logger that sends it away is caught.
* **Strings that only exist at runtime.** Addresses that a mod decrypts or assembles while it runs (XOR,
  Base64, string concatenation) are recorded. A webhook or Telegram bot address that is not in the jar as plain text
  is a finding of its own; the dashboard lists every decoded address.
* **Code families.** Every malicious/suspicious run stores a fingerprint of the code; a renamed or repacked copy of a
  known rat is recognised by the share of identical code.
* **Time bombs are skipped.** Long `Thread.sleep`, `TimeUnit.sleep`, scheduler and `Timer` delays in mod code are cut
  to one second, and the mod's clock (`currentTimeMillis`, `nanoTime`) jumps forward by the skipped time - a rat that
  waits ten minutes acts after a second. Long waits are reported themselves.
* **Windows profile.** Almost all stealers target Windows. Mods (only mods - never Minecraft or Fabric) see
  `os.name=Windows 10`, `%APPDATA%`, `%LOCALAPPDATA%`, `%USERPROFILE%`, and a fake profile with decoys at the Windows
  locations of Discord, Chrome/Edge/Brave/Opera/Firefox, the launchers and wallets - also reachable when a rat glues
  paths together with backslashes.
* **Lots of bait.** Besides Discord tokens and launcher accounts the profile holds real-looking browser databases
  (cookies incl. a Roblox/Google/Twitch session, autofill with a credit card, history) for Chrome, Edge, Brave,
  Vivaldi, Yandex, Opera and Firefox, wallet extensions (MetaMask, Phantom, Coinbase, TronLink, Binance, Ronin),
  desktop wallets (Bitcoin Core, Litecoin, Zcash, Ethereum keystore, Exodus, Electrum, Atomic, Guarda, Jaxx,
  Armory, Wasabi, Coinomi, Monero, Binance), screenshots and photos of seed phrases, passwords and
  backup codes (real-looking 1366x768 to 1920x1080 PNGs and a JPEG, drawn per run with that run's values; a stolen
  picture is recognised by its metadata and by its own bytes, so stripping the metadata does not help) and Steam
  logins (`loginusers.vdf`, `config.vdf`, `ssfn`). Seeds are valid BIP39 phrases (checksum included), passwords and
  emails look like a real person's. Every decoy contains a canary of its own, so the report says
  exactly what left the machine - even inside a zip or a picture.
* **Real Windows encryption.** Like on a real PC, Chrome/Edge/Brave/Opera and the Discord app keep the decoys
  AES-GCM encrypted (`v10…`, `dQw4w9WgXcQ:…`) with the key in `Local State`, wrapped by Windows DPAPI. The observer
  answers JNA's `Crypt32Util.cryptUnprotectData` for these files with the decoy key, so a stealer's decryption works -
  and the DPAPI call itself is reported (no normal mod unwraps browser keys). The sinkhole also answers the Discord,
  Roblox and Steam APIs stealers use to check stolen accounts.
* **No sandbox traces.** Mods see a believable PC that changes every run: a `DESKTOP-XXXXXXX` host name, a real
  NIC vendor MAC, a random Windows user with a real `C:\Users\<name>` profile (Windows paths work with every file
  API), a Minecraft name, 16 CPU cores, an NVIDIA GPU instead of llvmpipe (OpenGL and OSHI), a 1920x1080 screen,
  German time zone and locale, the official launcher's JVM flags. Hidden from mods: the agent and sandbox arguments,
  `antirat.*` properties, Linux environment variables, `/.dockerenv`, container cgroups, the sandbox processes and
  its parent process. IP lookups answer with a German home connection (`hosting: false`), the Mojang/Minecraft
  profile APIs with the account's name, and every server clock jumps forward with the skipped time bombs.
* **A player is playing.** After joining the world the mouse moves and the player walks, jumps, switches slots and
  opens the inventory; a Discord client seems to be running (IPC socket / named pipe).
* **Clippers, screenshots, remote control.** The clipboard holds a Bitcoin address; a mod that swaps it for another
  address is reported as a clipper. Code that takes screenshots or uses a webcam, WebSocket connections and
  downloads from paste/code sites (remote config or commands) are reported too.
* **Looking counts too.** `exists`, `listFiles`, `Files.readAllBytes` and friends are logged even when the file is
  missing, so a mod searching for the Discord token store is reported although it found nothing.
* **Failed program starts.** `powershell.exe`, `cmd.exe` or `java -jar` attempts are reported even though they fail
  on Linux.
* **Downloaded code.** The sinkhole answers every `.jar` download with an empty marker jar. If its class is loaded,
  the mod ran code from the internet. Classes defined by the mod's own class loaders are reported as well.
* **Encoded loot.** Stolen decoys are found in plain text, Base64, hex, URL-encoding, JSON escapes, gzip/zlib,
  zip archives and single-byte XOR.
* **Tamper-proof log.** Every observer event is signed with an HMAC chain; the key is read and deleted before any mod
  code runs. Forged, changed or deleted events make the run *malicious*, a silent observer makes it *suspicious*.
* **Timeline.** Every report has a timeline (seconds since start) of what happened when.

### Testing the sandbox with harmless test rats

`sandbox/test-rats` holds seventeen small Fabric mods that behave like typical rats - a webhook stealer, a searcher, a
time bomb, a DPAPI decryptor, a clipper, a stage-2 loader, an obfuscated stealer, a VM-aware stealer, a
screenshot/WebSocket "RAT", a miner, a spreader, an evasive mod, a sneaky reflection mod, a camouflaged one and a picture thief -
plus two clean mods that must stay *nothing*. They are harmless by construction: they do
nothing unless `/sb/game` exists (only inside the sandbox), and they only talk to `*.antirat-test.invalid`, a name
that cannot exist on the internet. What they "steal" are the sandbox's own decoys.

After every update, on the host:

```bash
sudo python3 discord-bot/sandbox/testsuite.py            # all of them (builds the jars on first use)
sudo python3 discord-bot/sandbox/testsuite.py -j 2 clipper time-bomb
```

Every mod is run fresh through the worker and compared with `test-rats/expected.json`; exit code 0 means everything
was recognised as expected. The runs show up in the scan history like any other scan (requester `testsuite`).
Building needs a JDK; without one the script builds in a temporary `eclipse-temurin:21-jdk` container.

### How the sandbox is isolated

Each run creates fresh containers that are deleted afterwards:

* **No internet, no host, no LAN.** The containers are on an internal Docker network without a gateway, and the host
  has no address on that bridge. A firewall rule (`iptables -I INPUT -i arsb+ -j DROP`) blocks it a second time.
  Tested: the internet (1.1.1.1, 8.8.8.8), the Docker API, the cloud metadata service and every port on the host were
  unreachable from inside.
* **Fake internet.** The only other machine on the network is the *sinkhole*: every DNS name resolves to it, it
  answers HTTP/HTTPS with harmless fake responses (a webhook "succeeds", IP lookups return 203.0.113.7) and logs
  everything. It never forwards anything; the only file it serves is the empty marker jar. HTTPS is readable because the game trusts a CA that
  is created for this single run.
* **Hardened runner.** gVisor (`runsc`) kernel isolation, read-only root file system, no Linux capabilities,
  no-new-privileges, non-root user, 3 GB RAM / 2 CPUs / 1024 processes, hard timeout.
* **Only decoys inside.** The game gets a random decoy session token; the fake home folder holds decoy Discord tokens,
  browser passwords, launcher accounts, wallets and SSH keys. Nothing from the host (bot token, files) enters the
  containers, and the game does not see any sandbox variable.
* **What is reported.** Decoys found in traffic = stolen (shown with target host); requests to webhooks, Telegram,
  paste/upload sites, IP lookups and tunnels; reads of and searches for the decoy files; started and attempted
  programs; downloaded code; skipped time bombs; autostart files - each with the mod class that did it (a small Java
  agent records file/process/socket events and token access) and a timeline.

### Limits

* Fabric mods for the Minecraft version in the image (26.3 by default; `MC_VERSION=… ./build.sh` for another one).
  Forge mods and mods for other versions are reported as "did not start".
* Windows-only payloads (`.exe` stage 2) cannot run in Linux - the download and start attempts are still reported.
* Rats can wait for a specific server or player, or detect the sandbox in ways not covered here. *Nothing observed*
  is not a guarantee; the static scan and AntiRat's runtime protection still apply.
* The in-game event log comes from the same JVM as the mod. It is signed, so changes are detected, but a rat that
  knows this sandbox could stop it from writing; the network capture happens in a separate container and cannot be
  faked at all.
* The cache keys on the file's SHA-256 and the detection engine version: a new engine runs every file again.

## 4. Admin dashboard (optional)

A web dashboard inside the bot: **live** sandbox runs (phase, in-game and network events as they happen, game log),
the bot's queue (with cancel), the **sandbox history** with full reports (timeline, network, files, programs,
"run again", "don't reuse the cached result"), the **scan history** of all static scans, and an **audit log** with
the active sessions.

What it shows:

* **Live runs**: a picture of the game screen every 5 s; stat tiles; network traffic per 5 s (game / other /
  flagged services); contacted hosts; the decoy board (untouched / searched / read / **sent → host**); a data-flow
  diagram decoy → mod → host; the mod's threads with CPU curves and the programs it started; the touched files of
  the fake Windows PC as a tree; activity lanes (network, files, programs, VM checks, code, alarms).
* **Reports**: the same charts for finished runs, "why this verdict" (every finding with its weight), export as
  JSON, IOC list (hosts, webhooks, IPs, hashes, programs, files) or print/PDF, and a comparison of two runs
  ("compare with previous", or tick two runs in the history).
* **Overview**: runs per day by verdict, share of inconclusive runs and boot time over 30 days, top hosts, webhooks,
  techniques and files (click to filter the history), the last test-suite result, the host's CPU/memory/disk,
  images and queue; browser notifications when a run finds a rat (while a dashboard tab is open).
* **History filters**: text, verdict, contacted host, technique and date range. Works on phones too.
* **Report extras**: official-file comparison, code family, second run / retry, decoded addresses, a text for
  reporting the webhook to Discord or Telegram, IOC export including decoded values.
* **Requests with their content**: every request a mod sent to the fake internet, with headers, body (JSON pretty
  printed, binary as hex) and the layers hidden inside it (base64, gzip, URL-encoding, zip). Requests that carry a
  decoy are marked; a search box filters by host, path or content. The first 80 requests of a run keep their body
  (4000 characters each).
* **Endpoints** tab: type a host and see every path analysed mods used on it (from the sandbox history, nothing
  is sent to the host). Admins can also **map the website**: the bot reads robots.txt, sitemaps, links, forms and
  the site's JavaScript and lists pages and API-like endpoints - like a search engine, max. 2 requests per second,
  up to 200 pages, no guessing of hidden paths. Internal addresses are refused; the site sees the bot server's IP.

```
DASHBOARD_ENABLED=true
DASHBOARD_ADMINS=123456789012345678        # your Discord user ID (empty = bot owner)
DASHBOARD_URL=https://dash.example.com     # where you open it
DASHBOARD_MODERATORS=                      # optional: may look and re-run, not cancel/clear cache/see the audit log
DASHBOARD_PUBLIC_REPORTS=false             # true: read-only result page /r/<sha256>, linked from the bot's result
```

The public result page shows the verdict, findings and contacted hosts of a file - never who sent it, from which
server, or the decoy values; webhook tokens are masked. It is off by default.

Sign in by running `/dashboard` in your server: the bot answers (only visible to you) with a link that works once
and for two minutes. Security:

* no passwords - Discord proves who you are, `DASHBOARD_ADMINS` decides who may;
* the link opens a confirmation page and is only spent by its button (link previews cannot use it);
* sessions are kept on the server (only hashed), end after 2 h idle / 12 h total and can be revoked in *Audit*;
* HttpOnly + SameSite=Strict cookie (Secure and `__Host-` on HTTPS), CSRF token + Origin check on every action,
  strict Content-Security-Policy, no framing, login attempts rate limited, every action in the audit log;
* it listens on `127.0.0.1` by default. On Pelican allocate a port to the bot server, set `DASHBOARD_BIND=0.0.0.0`,
  `DASHBOARD_PORT` to it and `DASHBOARD_URL=http://<server-ip>:<port>`.
* **plain HTTP works**; the session is then bound to the IP address you signed in from (a copied cookie is useless
  elsewhere) and a banner reminds you that the traffic is not encrypted. HTTPS is recommended: a reverse proxy
  (Caddy: `dash.example.com { reverse_proxy 127.0.0.1:8080 }`), a Cloudflare Tunnel, or `DASHBOARD_TLS_CERT/KEY`.

## Files

```
bot.py                  start
antiratbot/             bot code (cogs = commands, layout.py = server design, embeds.py = all embeds)
assets/emojis/          custom emojis (pixel art, same style as the mod icon)
antiratbot/dashboard/   admin dashboard (aiohttp server + static page)
sandbox/orchestrator.py one sandbox run (Docker) and the analysis, also usable as CLI
sandbox/service.py      parallel runs, result cache, history database, live view, dashboard statistics
sandbox/staticscan.py   static camouflage scan of a jar (no execution)
sandbox/testsuite.py    runs the harmless test rats through the worker (sandbox/test-rats)
sandbox/official.py     comparison with the official file on Modrinth / CurseForge
sandbox/maintenance.py  backups, isolation self-test, Minecraft version check (systemd timers)
sandbox/worker.py       HTTP service on the host for the bot inside Pelican
sandbox/runner/selftest observer self-test, run while the image is built
tests/                  python -m unittest discover -s tests
sandbox/runner/         sandbox image: prepare.py (downloads MC/Fabric), launch.py (decoys + game), Observe.java
sandbox/sinkhole/       fake DNS/HTTP/HTTPS server
sandbox/install-host.sh host installation (gVisor, firewall, service)
```
