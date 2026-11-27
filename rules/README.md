# Signed rule updates

AntiRat can download newer scanner rules without a new mod version. Files in this folder:

| File | |
|---|---|
| `rules.bin` | encoded rules (`java -jar antirat.jar --encode src/main/rules/rules.txt rules/rules.bin`) |
| `rules.bin.sig` | Ed25519 signature (`java -jar antirat.jar --sign rules/rules.bin <private-key>`) |

AntiRat only accepts an update if the signature matches the public key built into the jar
(`src/main/resources/assets/antirat/rules-pubkey.txt`) **and** its `version|N` is higher than the bundled one.

## One-time setup (maintainer)

1. `java -jar antirat-<version>.jar --keygen ~/antirat-keys`
2. Copy `~/antirat-keys/rules-pubkey.txt` to `src/main/resources/assets/antirat/rules-pubkey.txt`, commit, release.
3. Keep `~/antirat-keys/rules-private-key.txt` **outside the repository** and back it up. Never commit it.

## Publishing new rules

1. Edit `src/main/rules/rules.txt` and bump `version|N`.
2. Encode + sign into this folder (commands above), commit and push.
3. Users enable updates by setting in `config/antirat.json`:
   `"rulesUpdateUrl": "https://raw.githubusercontent.com/DebugSticq/AntiRat/main/rules/"`

There is no `rules.bin` here yet - it appears once the first signed update is published.
