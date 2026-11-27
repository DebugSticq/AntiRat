# AntiRat – protection against rats in Minecraft mods (Fabric, MC 26.3)

[![build](https://github.com/DebugSticq/AntiRat/actions/workflows/build.yml/badge.svg)](https://github.com/DebugSticq/AntiRat/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/DebugSticq/AntiRat)](https://github.com/DebugSticq/AntiRat/releases/latest)
[![modrinth](https://img.shields.io/modrinth/dt/fSLNJfa0?label=modrinth&logo=modrinth)](https://modrinth.com/mod/antirat-debugsticq)

<img src="docs/icon-512.png" alt="AntiRat icon" width="96" align="right">

**Download:** [Modrinth](https://modrinth.com/mod/antirat-debugsticq) · [GitHub releases](https://github.com/DebugSticq/AntiRat/releases/latest) ·
**Report a mod:** [new issue](https://github.com/DebugSticq/AntiRat/issues/new?template=mod-report.md)

**One jar, two uses:** put it in your `mods` folder (in-game protection) **or** double-click it /
run `java -jar antirat-1.2.1.jar` to scan **all launchers and instances** on your PC without starting Minecraft.

A "rat" is a mod that secretly steals your Minecraft account (session token), Discord token,
browser passwords etc. and usually sends them out via a Discord webhook. AntiRat defends on several levels.

## Features

### Standalone scanner (same jar)
Double-click the jar (or `java -jar antirat-1.2.1.jar`). It finds the mods folders of the official launcher,
Prism/PolyMC/MultiMC, Pandora, Modrinth App, CurseForge, ATLauncher, GDLauncher, SKlauncher, TLauncher and
Lunar, plus any folder you add, and scans every jar with the same engine as the mod. Suspicious mods are red;
you can quarantine them, deactivate a rat's webhook, report the mod, open VirusTotal or save a report.

If double-clicking does nothing, Java isn't associated with .jar files - run it with the Java of your launcher,
e.g. `"C:\Program Files\...\javaw.exe" -jar antirat-1.2.1.jar`.

Console mode: `java -jar antirat-1.2.1.jar --cli [folders...]` (exit code 2 = suspicious mods found),
`--no-modrinth`, `--lang en|de`, `--help`.

### Mod scanner
At startup – as early as Fabric allows, before other mods are initialized – every mod jar is analysed:

- **Bytecode indicators** with weights and categories (exfiltration, account, Discord, browser, wallet,
  code loading, persistence, recon).
- **Combinations instead of single words:** "collects sensitive data AND can send it out" gives a big bonus;
  merely calling `getAccessToken` (common in harmless mods) does not.
- **Bundled libraries count half** (e.g. ClassGraph's `URLClassLoader`) and never trigger combinations.
- **De-obfuscation:** Base64-encoded and reversed strings are decoded and scanned too (`[hidden]`).
- **Data-flow analysis:** a small bytecode analyser follows calls, fields, lambdas and anonymous/coroutine
  classes and reports when code that reads the session token leads to code that sends network requests
  (URLConnection, java.net.http, sockets, OkHttp, Ktor). Logging in via Mojang's `joinServer` is recognised as
  legitimate (typical for SkyBlock API mods).
- **Reflection on the token field** (`getDeclaredField("accessToken")`) is detected.
- **Modrinth check:** the SHA-1 of every jar is looked up on Modrinth in one batched request.
  Published files count half (✔ in the GUI); unknown files with findings get extra points.
- **Hash blocklist:** `assets/antirat/blocklist.txt` + `blockedHashes` in the config.
- Results are cached per file hash and mods are scanned in parallel, so launches stay fast.
- **AntiRat does not look like a rat itself:** all indicator strings live in `src/main/rules/rules.txt` and are
  XOR-encoded into `assets/antirat/rules.bin` at build time (Gradle task `encodeRules`). A unit test makes sure
  AntiRat's own classes score ≤ 2 points.

### Signed online rule updates (optional)
1. `java -jar antirat-1.2.1.jar --keygen keys/` → put `keys/rules-pubkey.txt` into
   `src/main/resources/assets/antirat/rules-pubkey.txt` and rebuild. **Never commit `rules-private-key.txt`.**
2. To publish new rules: bump `version|N` in `rules.txt`, then
   `--encode rules.txt rules.bin` and `--sign rules.bin keys/rules-private-key.txt`, upload `rules.bin` +
   `rules.bin.sig` (e.g. to a GitHub repo).
3. Users set `rulesUpdateUrl` in the config to that folder's raw URL. AntiRat downloads in the background and
   uses the update from the next launch – only if the Ed25519 signature is valid and the version is newer.

### Reporting mods
"Report" (in-game in Trusted mods, or in the standalone scanner) opens a pre-filled **GitHub issue** in your
browser with mod id, file name, SHA-256, Modrinth status, findings and masked webhooks – no user name, paths or
IP. Nothing is sent automatically; you submit it yourself. Set your repository in
`src/main/resources/assets/antirat/project.properties` (`issuesUrl=`); without it the text is copied instead.

### Local statistics
`config/antirat/stats.json` counts launches, scanned mods, blocked token reads/connections, quarantines,
deactivated webhooks and which indicators fire most. **It never leaves your PC**; it's included in the exported
report, which you can share yourself. AntiRat collects no telemetry.

If a mod is suspicious, a window asks: **Quit** / **Quarantine & quit** / start this time only / trust.

### Token protection
The real session token is removed from the launch arguments and `sun.java.command`. Minecraft still gets the
real token via a mixin on `User.getAccessToken()`; **every other mod gets a random, real-looking fake token**.
- The fake token is a **honeytoken**: if it (or the real token) ever appears in an outgoing request URL,
  the connection is blocked and reported as token theft.
- **Mojang logins keep working:** many mods (e.g. SkyBlock API mods) read the token only to log in to their
  own backend through Mojang (`joinServer`). They get the fake token, and AntiRat swaps in the real one
  right at authlib's `joinServer` call – so the real token is sent to Mojang and nowhere else.
  Such harmless reads are only logged (no toast) unless the scanner found more about the mod.
- Optional exception: mixins *inside Minecraft code* of **Modrinth-verified** mods may read the real token
  (e.g. mods that wrap Minecraft's own `createUserApiService` call).

### Network guard
Blocks Discord/Guilded webhooks, Telegram bot API, Slack hooks, webhook.site, ngrok/Cloudflare tunnels and
anonymous upload services. Paranoid mode: block every connection from untrusted mods. Every host a mod
contacts is logged.

### Webhook deactivation
The scanner extracts Discord webhook URLs from mods (also Base64-encoded or reversed ones). Under
**AntiRat → Webhooks** you can deactivate the webhook of a rat: AntiRat sends exactly **one DELETE request**
to Discord – never a message. After that the rat can't deliver stolen data to it anymore, for anyone using it.
- Only after a confirmation screen (mod, masked URL, warnings).
- Locked for trusted mods and for files published on Modrinth (legit mods like Discord bridges use webhooks too).
- The request comes from your PC, so Discord (and the webhook owner) can see your IP. It cannot be undone.
- The full URLs are listed in the exported report (useful for reporting the webhook to Discord).

### Quarantine
Moves suspicious jars to `mods/.antirat-quarantine` (done by a small helper right after the game exits,
because a running game keeps its jars locked). To undo, move the file back.

### In-game
- **Toasts + chat messages** for every alert; startup alerts are shown as a desktop popup and delivered in-game later.
- **AntiRat button** on the title screen and pause menu (red with alert count) – no Mod Menu needed.
  Also available via Mod Menu → AntiRat → Config.
- **Settings:** mode, sensitivity, all protections, Modrinth check, mixin exception, notifications, language.
- **Hosts:** edit always-allowed / always-blocked hosts in-game.
- **Trusted mods:** every mod with score, ✔ Modrinth badge and findings (hover); click to trust, button to quarantine.
- **Alerts:** history of everything blocked/flagged.
- **"I got ratted – help!"**: step-by-step account recovery (links are copied on click).
- **Export report:** copies a report with SHA-256 hashes and VirusTotal links to the clipboard and saves
  `antirat-report.txt` in the game folder.
- **English + German** (follows Minecraft's language, or set it manually).

Everything is also written to `logs/antirat.log`.

## Building

Requires **JDK 25** (Minecraft 26.x) and the Gradle wrapper (Gradle 9.5).

```
./gradlew build
```

Output: `build/libs/antirat-1.2.1.jar` → `mods` folder. **Fabric API is not required.** Mod Menu is optional.
`./gradlew build` also runs the unit tests (`src/test`); GitHub Actions builds and tests every push
(`.github/workflows/build.yml`) and uploads the jar as an artifact.

## Config: `config/antirat.json`

```jsonc
{
  "mode": "block",                       // block | warn | off
  "scanMods": true,
  "suspicionThreshold": 10,
  "protectSessionToken": true,
  "networkGuard": true,
  "blockAllUntrustedModTraffic": false,
  "logModConnections": true,
  "inGameToasts": true,
  "inGameChat": true,
  "desktopPopups": true,
  "verifyWithModrinth": true,
  "allowVerifiedMixinTokenReads": true,
  "menuButton": true,
  "language": "auto",                    // auto | en | de
  "blockedHashes": [],                   // SHA-256 of known rats
  "trustedMods": [],
  "allowedHosts": [],
  "extraBlockedHosts": []
}
```

On a **dedicated server** the scanner only warns (never aborts), because e.g. Discord bridge mods use webhooks
legitimately there.

## Limitations – honestly

Since Java removed the SecurityManager, **no** mod can fully sandbox another mod in the same process.
AntiRat breaks the common rat techniques, but a rat written specifically against AntiRat can get around it:

- strongly encrypted strings (XOR/AES) – only Base64 and reversed strings are decoded,
- HTTP clients that bypass Java's `ProxySelector` (raw NIO `SocketChannel`, Netty, Ktor's CIO engine);
  the honeytoken check only sees request URLs, not request bodies,
- reading the process command line through the OS (`/proc` on Linux, WMI on Windows – both are scanner rules),
- stealing files from disk (Discord, browsers) without touching Minecraft at all.

- the data-flow analysis has no full stack simulation, and calling `joinServer` counts as legitimate – a rat could
  call it as a decoy (the other checks still apply).

Not implemented: a Java agent (for Netty/NIO and file access), CurseForge verification (needs an API key),
NeoForge/Forge versions.

So the most important rule remains: **only download mods from Modrinth/CurseForge or directly from the developer.**

## Structure

```
de.antirat
├─ AntiRatEarlyAdapter   earliest start (Fabric language adapter, before other mods' mixin plugins)
├─ AntiRatMixinPlugin    fallback start point
├─ AntiRat               startup logic, scan evaluation, warning dialog
├─ ScanEngine/ScanRules  bytecode analysis: weighted rules, combinations, library discount, de-obfuscation
├─ FlowAnalyzer          data flow: token source -> network sink across calls, fields, lambdas
├─ RuleSet               encoded rules (rules.bin), signed online updates
├─ MiniJson, Hashes,     dependency-free helpers (also used by the standalone scanner)
│  Blocklist, IssueReport, Stats
├─ JarScanner            per-mod scan, hashes, cache, blocklist
├─ ModrinthVerifier      batched Modrinth hash lookup
├─ TokenProtection       strips the token from launch args/sun.java.command, self-test
├─ TokenGuard/TokenVault real token vs. honeytoken per call
├─ CallerInspector       who is on the call stack? (class → mod jar, mixin handler → mod id)
├─ NetworkGuard          global ProxySelector, blocks exfiltration targets and token leaks
├─ Quarantine            moves jars after the game exits
├─ WebhookKiller         finds Discord webhooks, deletes one after user confirmation
├─ AlertCenter           alert history + delivery (toast, chat, desktop popup)
├─ ClientBridge          reflection-only access to the Minecraft client (toasts, chat, clipboard, screens)
├─ ReportExporter        text report with hashes + VirusTotal links
├─ Lang                  English/German texts (assets/antirat/lang)
├─ mixin/                User token hook, authlib joinServer swap, title/pause screen button
└─ client/               settings, trusted mods, alerts, webhooks, help screens + Mod Menu integration
de.antirat.standalone   scanner window + console mode (Main-Class of the jar), launcher discovery
com.terraformersmc.modmenu.api   compile-only Mod Menu stubs (excluded from the jar)
src/main/rules/rules.txt         readable rules (encoded at build time)
```
