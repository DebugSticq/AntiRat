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
3. Installed copies check this folder by default (`rulesUpdateUrl` empty). Users can point it elsewhere or set it to `"off"`.

## Automatic blocklist updates

Add the private key as the repository secret `RULES_SIGNING_KEY` (Settings → Secrets and variables → Actions).
Then labelling a mod report `confirmed-rat` makes the `rules-update` workflow add the reported SHA-256 to
`src/main/rules/rules.txt`, bump the version, sign `rules.bin` here and comment on the issue.
Without the secret only `rules.txt` is updated (the hash ships with the next release).

There is no `rules.bin` here yet - it appears once the first signed update is published.
