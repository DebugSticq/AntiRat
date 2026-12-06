# AntiRat – protection against rats in Minecraft mods (Fabric, MC 26.3)

[![build](https://github.com/DebugSticq/AntiRat/actions/workflows/build.yml/badge.svg)](https://github.com/DebugSticq/AntiRat/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/DebugSticq/AntiRat)](https://github.com/DebugSticq/AntiRat/releases/latest)
[![modrinth](https://img.shields.io/modrinth/dt/fSLNJfa0?label=modrinth&logo=modrinth)](https://modrinth.com/mod/antirat-debugsticq)
[![discord](https://img.shields.io/discord/1576128001370759288?label=discord&logo=discord&logoColor=white&color=5865F2)](https://discord.gg/ySzwkwPMbE)

<img src="docs/icon-512.png" alt="AntiRat icon" width="96" align="right">

<p align="center"><img src="docs/antirat-demo.gif" alt="AntiRat: a clean mod, a rat that fills the risk bar, and the sandbox catching it stealing a decoy token" width="720"></p>

**Download:** [Modrinth](https://modrinth.com/mod/antirat-debugsticq) · [GitHub releases](https://github.com/DebugSticq/AntiRat/releases/latest) ·
**Report a mod:** [new issue](https://github.com/DebugSticq/AntiRat/issues/new?template=mod-report.md) ·
**Request a review:** [new issue](https://github.com/DebugSticq/AntiRat/issues/new?template=verify-request.md) ·
**Help & community:** [Discord](https://discord.gg/ySzwkwPMbE)

**One jar, two uses:** put it in your `mods` folder (in-game protection) **or** double-click it /
run `java -jar antirat-1.3.0.jar` to scan **all launchers and instances** on your PC without starting Minecraft.

A "rat" is a mod that secretly steals your Minecraft account (session token), Discord token,
browser passwords etc. and usually sends them out via a Discord webhook. AntiRat defends on several levels.

## Features

### Standalone scanner (same jar)
Double-click the jar (or `java -jar antirat-1.3.0.jar`). It finds the mods folders of the official launcher,
Prism/PolyMC/MultiMC, Pandora, Modrinth App, CurseForge, ATLauncher, GDLauncher, SKlauncher, TLauncher and
Lunar, plus any folder you add, and scans every jar with the same engine as the mod. Suspicious mods are red;
you can quarantine them, deactivate a rat's webhook, report the mod, open VirusTotal or save a report.

If double-clicking does nothing, Java isn't associated with .jar files - run it with the Java of your launcher,
e.g. `"C:\Program Files\...\javaw.exe" -jar antirat-1.3.0.jar`.

Console mode: `java -jar antirat-1.3.0.jar --cli [folders...]` (exit code 2 = suspicious mods found),
`--no-modrinth`, `--lang en|de`, `--help`.

### Mod scanner
At startup – as early as Fabric allows, before other mods are initialized – every mod jar is analysed:

- **Bytecode indicators** with weights and categories (exfiltration, account, Discord, browser, wallet,
  code loading, persistence, recon).
- **Combinations instead of single words:** "collects sensitive data AND can send it out" gives a big bonus;
  merely calling `getAccessToken` (common in harmless mods) does not.
- **Bundled libraries count half** (e.g. ClassGraph's `URLClassLoader`) and never trigger combinations.
- **De-obfuscation:** Base64-encoded and reversed strings are decoded and scanned too (`[hidden]`).
- **String decryption (emulator):** jars that look obfuscated or suspicious are run through a small, sandboxed
  bytecode interpreter. It executes static initializers and the mod's methods *on paper* – parameters, files and
  network are "unknown", only pure JDK helpers (strings, arrays, Base64, AES/`javax.crypto`) are called, branches
  on unknown values are explored on both sides, and there are hard limits on steps, time and memory. Every string
  the mod would build at runtime (XOR/AES-encrypted webhooks, stack-trace-keyed decryptors, string pools) is
  scanned with the normal rules; decrypted webhooks can be deactivated like plain ones.
- **Data-flow analysis:** a small bytecode analyser follows calls, fields, lambdas and anonymous/coroutine
  classes and reports when code that reads the session token leads to code that sends network requests
  (URLConnection, java.net.http, sockets, OkHttp, Ktor). Logging in via Mojang's `joinServer` is recognised as
  legitimate (typical for SkyBlock API mods).
- **Reflection on the token field** (`getDeclaredField("accessToken")`) is detected.
- **Precise taint analysis:** a stack simulation follows the token *value* through the operand stack, locals,
  fields, return values, lambdas and calls between methods (method summaries, computed to a fixpoint). Passing the
  token only to Mojang's `joinServer` is fine – but a decoy `joinServer` call no longer hides a second path to a
  webhook. Sinks include `java.net`/`java.net.http` (also WebSockets), sockets/NIO channels, OkHttp, Ktor, Apache
  HttpClient and Netty, plus streams/writers wrapped around network streams.
- **Data flow, extended:** also follows the token through helper methods, fields and collections, and reports
  code that starts command line shells/system tools or writes autostart entries (Run keys, startup folder,
  scheduled tasks, LaunchAgents, systemd/cron).
- **Obfuscation:** known obfuscators, many confusable class names (`IlIlIl`, `O0O0O0`), malformed class files and
  mass string-decryption calls add points; combined with stealing or exfiltration there is an extra bonus.
- **Hidden programs:** `.exe`/`.dll`/`.bat`/`.ps1`/`.vbs`/... inside a jar, and executables disguised with a harmless
  extension (detected by their `MZ`/ELF/Mach-O header), are reported. Native libraries count only a little.
- **Modrinth check:** the SHA-1 of every jar is looked up on Modrinth in one batched request.
  Published files count half (✔ in the GUI); unknown files with findings get extra points.
- **Hash blocklist:** 86 published hashes of known Minecraft rats (Stargazers, fractureiser, WeedHack, SilentNET, Myth Stealer, ...)
  with sources in [`docs/known-rats.md`](docs/known-rats.md), plus `blockedHashes` in the config. SHA-256 and SHA-1 are matched.
- **Reviewed by AntiRat (★):** files the AntiRat team checked are on a signed allowlist – see below.
- Results are cached per file hash and mods are scanned in parallel, so launches stay fast.
- **AntiRat does not look like a rat itself:** all indicator strings live in `src/main/rules/rules.txt` and are
  XOR-encoded into `assets/antirat/rules.bin` at build time (Gradle task `encodeRules`). A unit test makes sure
  AntiRat's own classes score ≤ 2 points.

### Signed online rule updates
AntiRat downloads newer rules from `rules/` in this repository in the background and uses them from the next
launch – only if the Ed25519 signature matches the key built into the jar and the version is newer.
Set `rulesUpdateUrl` to another folder, or to `"off"` to disable it.

Maintainer setup (once):
1. `java -jar antirat-<version>.jar --keygen keys/` → copy `keys/rules-pubkey.txt` to
   `src/main/resources/assets/antirat/rules-pubkey.txt` and release. **Never commit `rules-private-key.txt`.**
2. Add the content of `rules-private-key.txt` as the repository secret `RULES_SIGNING_KEY`.

**Confirmed rats go on the blocklist automatically:** label a mod report `confirmed-rat` → the
`rules-update` workflow takes the SHA-256 from the report, adds it to `src/main/rules/rules.txt`, bumps the
version, signs `rules/rules.bin` (if `RULES_SIGNING_KEY` is set) and comments on the issue. Manually:
`--encode rules.txt rules/rules.bin` and `--sign rules/rules.bin keys/rules-private-key.txt`.

### Reviewed by AntiRat (★)
Heuristics produce false alarms, so the team can mark **exact files** as reviewed. Reviewed files show a ★
(in-game in Trusted mods, green in the standalone scanner, a field in the Discord bot), score 0, their webhooks are
locked and their mixins may read the token like Modrinth-verified mods.

- **Exact files only:** an entry is a SHA-256 (`trust|<sha256>|<modid>|<version>|<note>` in the signed rules).
  A rat can call itself "Skyblocker", but it can't have Skyblocker's hash. Every new version needs its own review.
- **The blocklist always wins:** a hash on both lists is a rat, and `confirmed-rat` removes the review.
- **Requesting a review:** "Request review" in-game (Trusted mods → Report) or in the scanner, `/verify-request`
  on [Discord](https://discord.gg/ySzwkwPMbE), or the [review request](https://github.com/DebugSticq/AntiRat/issues/new?template=verify-request.md) template.
  The Discord bot runs the static scan, the sandbox and VirusTotal before a reviewer decides.
- **Approving:** a maintainer labels the issue `verified` → the `rules-update` workflow adds the file, signs the rules
  and comments. If the request contains the SHA-1, the workflow downloads the file from Modrinth and proves that the
  SHA-256 matches before it takes mod id and version from Modrinth. `revoke` removes a file again.
- **Trusted developers:** Modrinth projects in `src/main/rules/trusted-developers.txt` are checked once a day; new
  files with a clean static scan are reviewed automatically, flagged ones get an issue for a human. Remove a project
  at once if its account changes hands.
- "Reviewed" means *the AntiRat team looked at this file and found nothing* – not a guarantee.

### Is my AntiRat genuine?
Rats are often spread as re-packed copies of popular mods – including security mods.
- **Self check** (Settings → Self check, or the title/pause button): shows whether every hook is actually
  applied, the token swap is armed, the network guard is still installed, rule version, Modrinth status,
  notifications (with a test toast) and whether this jar is genuine.
- **Integrity check:** once per launch the SHA-256 of the running jar is compared with the `.sha256` file of the
  official GitHub release of the same version. A modified copy triggers an alert (also in the standalone scanner).
- **Update hint** when a newer release exists (`checkForUpdates`).
- **Build provenance:** every release jar is attested by GitHub Actions. Verify with
  `gh attestation verify antirat-<version>.jar --repo DebugSticq/AntiRat`.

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

### Hardened mode (Java agent)
On by default. At startup AntiRat attaches its Java agent (a short-lived helper process; nothing to configure) and
hooks the JDK itself – so tricks that bypass Minecraft and Java's `ProxySelector` don't work anymore:

| Hook | Mods can't … |
|---|---|
| `Net.connect`, async/UDP channels | … open connections to exfiltration services (paste/upload/tunnel/Telegram hosts) – also with raw NIO, Netty or Ktor CIO; unverified mods can't connect to Discord directly |
| socket writes + plaintext side of TLS (`SSLEngine`, `SSLSocket`) | … send the session token (real or decoy, also Base64) or post to a webhook – request **bodies** are checked, not only URLs |
| `FileInputStream`, `RandomAccessFile`, NIO providers, copy/move/links | … read Discord's token store, browser passwords/cookies, crypto wallets, launcher accounts, Telegram sessions, SSH keys or `/proc/<pid>/cmdline` – also not through a symlink |
| `FileOutputStream`, NIO writes | … write to autostart locations or drop `.exe/.bat/.ps1/.vbs` files |
| `ProcessBuilder.start` (`Runtime.exec`) | … start shells and system tools (cmd, PowerShell, WMIC, reg, schtasks, curl, …) or programs in temp/download folders; opening links still works |
| `ProcessHandle.Info` | … read the game's command line (it contains the real token) – they get an empty result |
| JNA `Function`/`Native.register`, Panama/JNI symbol lookup | … call `GetCommandLine`, `CryptUnprotectData`, `ReadProcessMemory`, `CredRead`, keyloggers, WinINet/WinHTTP, Keychain … |
| `ClassLoader.loadLibrary` | … load native libraries unnoticed (reported; blocked for suspicious mods or with `hardenedBlockNativeLibraries`) |

Attribution uses the call stack (mixin handlers included); Minecraft, the loader and Fabric API are never blocked,
and protected files are blocked even for mods you trusted by mistake. Reviewed (★) mods are exempt where it makes
sense (account switchers, programs). If Java has no Attach API, the self check shows **JVM argument** – copy it into
your launcher's JVM arguments (`-javaagent:"…/config/antirat/agent/antirat-agent.jar"`).
The JDK hooks are patched with a tiny class-file rewriter (no ASM needed) and only add one static call at the start
of each hooked method.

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
- **Self check:** live status of every protection (see above).
- Long lists page with the **mouse wheel**.
- **Trusted mods:** every mod with score, ✔ Modrinth badge and findings (hover); click to trust, button to quarantine.
- **Alerts:** history of everything blocked/flagged.
- **"I got ratted – help!"**: step-by-step account recovery (links are copied on click).
- **Export report:** copies a report with SHA-256 hashes and VirusTotal links to the clipboard and saves
  `antirat-report.txt` in the game folder.
- **English, German, French, Spanish** (follows Minecraft's language, or set it manually).

Everything is also written to `logs/antirat.log`.

## Discord bot

Join us: **https://discord.gg/ySzwkwPMbE**

[`discord-bot/`](discord-bot/) contains the community bot: `/scan` with this scanner, an isolated offline Minecraft
sandbox for suspicious mods (joins a world, skips time bombs, shows mods a Windows profile full of decoys, signed
observer log, cached results, parallel runs), `/hash`, `/report` (confirmed rats go to the blocklist),
`/verify-request` (reviews), `/setup`, which builds the whole server, and an admin dashboard with live sandbox runs,
reports and the scan history (`/dashboard`). It can also be added to other servers (public mode). Runs on Pelican;
see its README.

The scanner jar has a machine-readable mode for tools like the bot:
`java -jar antirat.jar --json [--no-modrinth] mod.jar` and `--json-blocklist`.

## Building

Requires **JDK 25** (Minecraft 26.x) and the Gradle wrapper (Gradle 9.5).

```
./gradlew build
```

Output: `build/libs/antirat-1.3.0.jar` → `mods` folder. **Fabric API is not required.** Mod Menu is optional.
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
  "language": "auto",                    // auto | en | de | fr | es
  "checkForUpdates": true,               // integrity check + update hint (GitHub)
  "hardenedMode": true,                  // Java agent: sockets, files, programs, command line, native code
  "hardenedSelfAttach": true,            // attach automatically (else only via -javaagent)
  "hardenedBlockNativeLibraries": false, // block native libraries of every unreviewed mod
  "rulesUpdateUrl": "",                  // "" = this repository's rules/ folder, "off" = no rule updates
  "blockedHashes": [],                   // SHA-256 of known rats
  "trustedMods": [],
  "allowedHosts": [],
  "extraBlockedHosts": []
}
```

On a **dedicated server** the scanner only warns (never aborts), because e.g. Discord bridge mods use webhooks
legitimately there.

## Limitations – honestly

Since Java removed the SecurityManager, no mod can sandbox another mod perfectly in the same process. The hardened
mode closes the usual escape routes (raw sockets, Netty/Ktor, reading Discord/browser files, the OS command line,
JNA/Panama, shells), the emulator decrypts typical string encryption and the taint analysis follows the token value
itself. What remains – honestly:

- **Native code** (JNI libraries, JNA through functions not on the list) runs outside Java and can do anything.
  AntiRat reports native libraries of mods and blocks the well-known dangerous functions, but can't inspect the
  native code itself.
- **A rat written specifically against AntiRat** can try to unhook it via reflection/`Unsafe`, or start before
  AntiRat (e.g. as its own Java agent). The hooks only make this much harder.
- **Hardened mode needs the Attach API** (or the `-javaagent` argument). Some Java builds and launchers disable it;
  the self check shows the state.
- **Encryption with keys from outside** (downloaded at runtime, derived from the PC) can't be decrypted
  statically – the network/file hooks and the sandbox of the Discord bot still see the behaviour.
- **HTTP/2 request headers** are compressed, so a webhook *URL* in HTTP/2 is not visible in the data check
  (the URL-level network guard and the token check in the body still apply).
- **Protected paths are matched by name** – exotic tricks (8.3 short names, junctions created outside Java) can
  avoid the file check; starting the tools needed for that is blocked though.
- The static analyses are heuristics: brand-new rats can still score low, legitimate mods can score high.

Not implemented: CurseForge verification (needs an API key), NeoForge/Forge versions.

So the most important rule remains: **only download mods from Modrinth/CurseForge or directly from the developer.**

## Structure

```
de.antirat
├─ AntiRatEarlyAdapter   earliest start (Fabric language adapter, before other mods' mixin plugins)
├─ AntiRatMixinPlugin    fallback start point
├─ AntiRat               startup logic, scan evaluation, warning dialog
├─ ScanEngine/ScanRules  bytecode analysis: weighted rules, combinations, library discount, de-obfuscation
├─ FlowAnalyzer          data flow: token source -> network sink across calls, fields, lambdas
├─ TaintFlow             precise taint analysis (stack simulation, method summaries)
├─ Hardening             hardened-mode policy: what mods may do in the hooked JDK methods
├─ Reviewed              "Reviewed by AntiRat" allowlist (trust| entries of the signed rules)
├─ RuleSet               encoded rules (rules.bin), signed online updates
├─ MiniJson, Hashes,     dependency-free helpers (also used by the standalone scanner)
│  Blocklist, IssueReport, Stats
├─ JarScanner            per-mod scan, hashes, cache, blocklist
├─ ModrinthVerifier      batched Modrinth hash lookup
├─ TokenProtection       strips the token from launch args/sun.java.command, self-test
├─ TokenGuard/TokenVault real token vs. honeytoken per call
├─ CallerInspector       who is on the call stack? (class → mod jar, mixin handler → mod id)
├─ NetworkGuard          global ProxySelector, blocks exfiltration targets and token leaks
├─ SelfCheck, HookStatus integrity check vs. official release, update hint, live self-check data
├─ Quarantine(Helper)    moves jars after the game exits (separate Java process, no shell)
├─ WebhookKiller         finds Discord webhooks, deletes one after user confirmation
├─ AlertCenter           alert history + delivery (toast, chat, desktop popup)
├─ ClientBridge          reflection-only access to the Minecraft client (toasts, chat, clipboard, screens)
├─ ReportExporter        text report with hashes + VirusTotal links
├─ Lang                  EN/DE/FR/ES texts (assets/antirat/lang)
├─ mixin/                User token hook, authlib joinServer swap, title/pause screen button
└─ client/               settings, self check, trusted mods, alerts, webhooks, help screens + Mod Menu
de.antirat.emu          string-decryption emulator (sandboxed bytecode interpreter, pure JDK allowlist)
de.antirat.agent        Java agent: class-file patcher, hook list, self-attach helper (self-contained)
de.antirat.standalone   scanner window + console mode (Main-Class of the jar), launcher discovery
src/bridge/             bootstrap bridge class (compiled by tools/gen_bridge.py into agent/BridgeBytes)
com.terraformersmc.modmenu.api   compile-only Mod Menu stubs (excluded from the jar)
src/main/rules/rules.txt         readable rules (encoded at build time)
tools/add_reported_hashes.py     used by the rules-update workflow (confirmed-rat label)
tools/review.py                  reviewed list: verified/revoke labels, trusted-developer auto reviews
```
